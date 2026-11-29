use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

pub(crate) fn check(path: &Path, max_bytes: u64) -> io::Result<()> {
    let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("expected a regular file"));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("expected a regular file"));
    }
    if metadata.len() > max_bytes {
        return Err(invalid("file exceeds the size limit"));
    }
    let mut text = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut text)?;
    if text.len() as u64 > max_bytes {
        return Err(invalid("file exceeds the size limit"));
    }
    validate(&text).map_err(invalid)
}

fn validate(text: &str) -> Result<(), &'static str> {
    if text.trim().is_empty() {
        return Err("file is empty");
    }
    if text.to_ascii_lowercase().contains("todo-maintainer") {
        return Err("unresolved TODO-maintainer copyright placeholder");
    }
    if !text.lines().any(has_named_copyright) {
        return Err("expected a copyright declaration with a year and a named holder");
    }
    Ok(())
}

fn has_named_copyright(line: &str) -> bool {
    let Some((label, rest)) = line.trim().split_once(char::is_whitespace) else {
        return false;
    };
    if !label.eq_ignore_ascii_case("copyright") && label != "©" {
        return false;
    }
    let rest = rest.trim_start();
    let rest = rest
        .strip_prefix("(c)")
        .or_else(|| rest.strip_prefix("(C)"))
        .or_else(|| rest.strip_prefix('©'))
        .unwrap_or(rest)
        .trim_start();
    let Some((years, holder)) = rest.split_once(char::is_whitespace) else {
        return false;
    };
    let years_are_valid = years
        .trim_end_matches(',')
        .split(['-', '–', '—', ','])
        .all(|year| year.len() == 4 && year != "0000" && year.bytes().all(|b| b.is_ascii_digit()));
    let holder = holder.trim_start_matches(|ch: char| {
        ch.is_whitespace() || ch.is_ascii_digit() || matches!(ch, ',' | '-' | '–' | '—')
    });
    let lower = holder.to_ascii_lowercase();
    years_are_valid
        && holder.chars().any(char::is_alphabetic)
        && !holder.starts_with(['[', '<', '{'])
        && !matches!(
            lower.trim_end_matches('.'),
            "all rights reserved"
                | "copyright owner"
                | "copyright holder"
                | "name of copyright owner"
                | "your name"
        )
        && !lower
            .split(|ch: char| !ch.is_alphanumeric())
            .any(|word| matches!(word, "todo" | "tbd" | "fixme" | "placeholder"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_a_bounded_regular_file_and_the_repository_notice() -> io::Result<()> {
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let directory = std::env::temp_dir();
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = directory.join(format!(
            "ai-guard-project-notice-{}-{id}",
            std::process::id()
        ));
        let named = "Copyright 2026 Synthetic Test Holder";
        File::create_new(&path)?.write_all(named.as_bytes())?;
        let accepted = check(&path, named.len() as u64);
        let oversized = check(&path, named.len() as u64 - 1);
        #[cfg(unix)]
        {
            let alias = path.with_extension("link");
            std::os::unix::fs::symlink(&path, &alias)?;
            let linked = check(&alias, named.len() as u64);
            fs::remove_file(&alias)?;
            assert_eq!(linked.unwrap_err().to_string(), "expected a regular file");
        }
        let current = include_str!("../../NOTICE");
        fs::write(&path, current)?;
        let repository = check(&path, 256 * 1024);
        fs::remove_file(&path)?;

        accepted?;
        assert_eq!(
            oversized.unwrap_err().to_string(),
            "file exceeds the size limit"
        );
        assert_eq!(
            check(&directory, 256).unwrap_err().to_string(),
            "expected a regular file"
        );
        assert_eq!(
            check(&path, 256).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        if current.to_ascii_lowercase().contains("todo-maintainer") {
            assert_eq!(
                repository.unwrap_err().to_string(),
                "unresolved TODO-maintainer copyright placeholder"
            );
        } else {
            repository?;
        }
        Ok(())
    }

    #[test]
    fn requires_a_named_holder_and_refuses_the_maintainer_placeholder() {
        let pending = "Copyright [TODO-maintainer: insert the copyright year and the legal name of\nthe copyright owner before publication.]";
        let named = "Copyright (c) 2024–2026 Société de test";
        assert!(validate(named).is_ok());
        assert!(validate("Copyright 2026 Synthetic Test Holder").is_ok());
        assert_eq!(
            validate(pending),
            Err("unresolved TODO-maintainer copyright placeholder")
        );
        assert_eq!(validate(&format!("{named}\n{pending}")), validate(pending));
        for incomplete in [
            " \n",
            "Apache License, Version 2.0",
            "Copyright 2026",
            "Copyright 2026 All rights reserved.",
            "Copyright 2026 [name of copyright owner]",
            "Copyright 2026 TBD",
        ] {
            assert!(validate(incomplete).is_err(), "{incomplete:?}");
        }
    }
}
