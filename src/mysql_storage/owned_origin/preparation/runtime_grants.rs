//! Exact grants of the execution account of a MySQL owned source.
//!
//! The account reads, inserts and updates rows: DML without DELETE. Seeing
//! the triggers and events of its schema requires the TRIGGER and EVENT
//! privileges on that schema, which also allow creating them; each opening
//! refuses any it finds. Seeing routines requires the global SHOW_ROUTINE
//! privilege. Only the preparation account holds table, index and catalogue
//! DDL.
//!
//! DELETE is refused: the Store never deletes a row, and the history is
//! append-only. Without DELETE, a leaked execution credential cannot remove
//! the tail of the chain, which a replay of the remaining prefix alone would
//! not reveal.

use super::{decode_row, driver_error};
use anyhow::{Context, Result, ensure};
use mysql_async::{Row, prelude::Queryable};
use std::fmt;

const REQUIRED_SCHEMA: [&str; 5] = ["SELECT", "INSERT", "UPDATE", "TRIGGER", "EVENT"];
const PERMITTED_GLOBAL: [&str; 2] = ["USAGE", "SHOW_ROUTINE"];
const MAX_GRANT_ROWS: usize = 16;
const MAX_GRANT_BYTES: usize = 8_192;

/// The execution account lacks the exact privileges that make the owned
/// catalogue observable, or it holds privileges reserved to preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MysqlOwnedRuntimeGrantsRefused;

impl fmt::Display for MysqlOwnedRuntimeGrantsRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "MySQL owned execution account requires exactly SELECT, INSERT, UPDATE, TRIGGER and EVENT on its schema and SHOW_ROUTINE globally, without DELETE, roles, or table and catalogue DDL",
        )
    }
}

impl std::error::Error for MysqlOwnedRuntimeGrantsRefused {}

/// Prove, on the session that holds the source lock, that its catalogue is
/// fully visible to this account and that the account cannot run DDL.
pub(in crate::mysql_storage) async fn require_runtime_visibility(
    conn: &mut impl Queryable,
    database: &str,
) -> Result<()> {
    let row = conn
        .query_first::<Row, _>("SELECT CURRENT_ROLE()")
        .await
        .map_err(driver_error)?
        .context("MySQL owned execution role is unavailable")?;
    let role: String = decode_row(row)?;
    ensure!(role == "NONE", MysqlOwnedRuntimeGrantsRefused);
    let mut result = conn
        .query_iter("SHOW GRANTS FOR CURRENT_USER()")
        .await
        .map_err(driver_error)?;
    let mut grants = Vec::new();
    let read = async {
        while let Some(row) = result.next().await.map_err(driver_error)? {
            let grant: String = decode_row(row)?;
            ensure!(
                grants.len() < MAX_GRANT_ROWS && grant.len() <= MAX_GRANT_BYTES,
                MysqlOwnedRuntimeGrantsRefused
            );
            grants.push(grant);
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let drained = result.drop_result().await.map_err(driver_error);
    read?;
    drained?;
    ensure!(
        runtime_grants_match(grants.iter().map(String::as_str), database),
        MysqlOwnedRuntimeGrantsRefused
    );
    Ok(())
}

/// The schema as SHOW GRANTS renders a literal schema-level grant: wildcard
/// characters escaped and the name quoted with backticks.
fn literal_schema(database: &str) -> String {
    let mut quoted = String::with_capacity(database.len() + 4);
    quoted.push('`');
    for character in database.chars() {
        match character {
            '_' | '%' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            '`' => quoted.push_str("``"),
            _ => quoted.push(character),
        }
    }
    quoted.push_str("`.*");
    quoted
}

fn privileges(list: &str) -> Option<Vec<&str>> {
    // Column lists and quoted names cannot appear in an accepted line.
    list.bytes()
        .all(|byte| byte.is_ascii_uppercase() || matches!(byte, b' ' | b',' | b'_'))
        .then(|| list.split(", ").collect())
}

fn runtime_grants_match<'a>(grants: impl IntoIterator<Item = &'a str>, database: &str) -> bool {
    let schema = literal_schema(database);
    let mut schema_lines = 0;
    let mut show_routine = false;
    for grant in grants {
        if grant.ends_with(" WITH GRANT OPTION") {
            return false;
        }
        let Some((list, scope)) = grant
            .strip_prefix("GRANT ")
            .and_then(|rest| rest.split_once(" ON "))
        else {
            // REVOKE, roles and proxies are refused.
            return false;
        };
        let Some((object, _account)) = scope.split_once(" TO ") else {
            return false;
        };
        let Some(list) = privileges(list) else {
            return false;
        };
        if object == "*.*" {
            if !list
                .iter()
                .all(|privilege| PERMITTED_GLOBAL.contains(privilege))
            {
                return false;
            }
            show_routine |= list.contains(&"SHOW_ROUTINE");
        } else if object == schema {
            if !list
                .iter()
                .all(|privilege| REQUIRED_SCHEMA.contains(privilege))
                || !REQUIRED_SCHEMA
                    .iter()
                    .all(|required| list.contains(required))
            {
                return false;
            }
            schema_lines += 1;
        } else {
            // Another schema, table, column or routine grant can overlap
            // the selected schema or widen the account.
            return false;
        }
    }
    show_routine && schema_lines == 1
}

#[cfg(test)]
mod tests {
    use super::{literal_schema, runtime_grants_match};

    const USAGE: &str = "GRANT USAGE ON *.* TO `run14`@`%`";
    const ROUTINES: &str = "GRANT SHOW_ROUTINE ON *.* TO `run14`@`%`";
    const SCHEMA: &str =
        "GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON `qa\\_g06\\_14`.* TO `run14`@`%`";

    #[test]
    fn the_execution_account_holds_exactly_the_observable_dml_profile() {
        assert_eq!(literal_schema("qa_g06_14"), "`qa\\_g06\\_14`.*");
        assert!(runtime_grants_match([USAGE, ROUTINES, SCHEMA], "qa_g06_14"));
        // The Store never deletes; DELETE would let a leaked credential cut
        // the tail of the chain.
        let with_delete = "GRANT SELECT, INSERT, UPDATE, DELETE, EVENT, TRIGGER ON `qa\\_g06\\_14`.* TO `run14`@`%`";
        assert!(!runtime_grants_match(
            [USAGE, ROUTINES, with_delete],
            "qa_g06_14"
        ));
    }

    #[test]
    fn missing_visibility_or_reserved_privileges_are_refused() {
        let no_trigger = "GRANT SELECT, INSERT, UPDATE, EVENT ON `qa\\_g06\\_14`.* TO `run14`@`%`";
        let no_event = "GRANT SELECT, INSERT, UPDATE, TRIGGER ON `qa\\_g06\\_14`.* TO `run14`@`%`";
        let ddl = "GRANT SELECT, INSERT, UPDATE, CREATE, EVENT, TRIGGER ON `qa\\_g06\\_14`.* TO `run14`@`%`";
        let wildcard =
            "GRANT SELECT, INSERT, UPDATE, EVENT, TRIGGER ON `qa_g06_14`.* TO `run14`@`%`";
        let global_select = "GRANT SELECT ON *.* TO `run14`@`%`";
        let table = "GRANT SELECT ON `qa\\_g06\\_14`.`ai_guard_audit_event` TO `run14`@`%`";
        let column =
            "GRANT SELECT (`seq`) ON `qa\\_g06\\_14`.`ai_guard_audit_event` TO `run14`@`%`";
        let role = "GRANT `qa_role`@`%` TO `run14`@`%`";
        let revoke = "REVOKE DELETE ON `qa\\_g06\\_14`.* FROM `run14`@`%`";
        let delegated = format!("{SCHEMA} WITH GRANT OPTION");
        for grants in [
            vec![USAGE, SCHEMA],
            vec![USAGE, ROUTINES, no_trigger],
            vec![USAGE, ROUTINES, no_event],
            vec![USAGE, ROUTINES, ddl],
            vec![USAGE, ROUTINES, wildcard],
            vec![USAGE, ROUTINES, SCHEMA, wildcard],
            vec![USAGE, ROUTINES, SCHEMA, SCHEMA],
            vec![global_select, ROUTINES, SCHEMA],
            vec![USAGE, ROUTINES, SCHEMA, table],
            vec![USAGE, ROUTINES, SCHEMA, column],
            vec![USAGE, ROUTINES, SCHEMA, role],
            vec![USAGE, ROUTINES, SCHEMA, revoke],
            vec![USAGE, ROUTINES, delegated.as_str()],
        ] {
            assert!(
                !runtime_grants_match(grants.clone(), "qa_g06_14"),
                "{grants:?}"
            );
        }
        assert!(!runtime_grants_match(
            [USAGE, ROUTINES, SCHEMA],
            "qa_g06_15"
        ));
    }
}
