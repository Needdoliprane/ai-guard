use anyhow::{Result, bail, ensure};

const PREFIX_ENV: &str = "AGENTSANDBOX_TEST_RESOURCE_PREFIX";

fn validate_prefix(prefix: &str) -> Result<()> {
    ensure!(
        !prefix.is_empty()
            && prefix.len() <= 24
            && prefix
                .bytes()
                .all(|byte| { byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' })
            && prefix
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && prefix
                .as_bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_alphanumeric()),
        "resource prefix must be 1-24 lowercase ASCII letters, digits, or interior hyphens"
    );
    Ok(())
}

pub fn prefix_name(name: &str) -> Result<String> {
    match std::env::var(PREFIX_ENV) {
        Ok(prefix) => {
            validate_prefix(&prefix)?;
            Ok(format!("{prefix}-{name}"))
        }
        Err(std::env::VarError::NotPresent) => Ok(name.to_owned()),
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("resource prefix environment variable must be UTF-8")
        }
    }
}
