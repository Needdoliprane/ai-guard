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
    if text.contains("TODO-maintainer") {
        return Err("unresolved TODO-maintainer copyright placeholder");
    }
    Ok(())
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
        fs::write(&path, [0xff])?;
        let invalid_utf8 = check(&path, 1);
        let current = include_str!("../../NOTICE");
        fs::write(&path, current)?;
        let repository = check(&path, 256 * 1024);
        fs::remove_file(&path)?;

        accepted?;
        assert_eq!(invalid_utf8.unwrap_err().kind(), io::ErrorKind::InvalidData);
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
        if current.contains("TODO-maintainer") {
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
    fn accepts_free_form_notices_and_refuses_the_maintainer_placeholder() {
        let pending = "Copyright [TODO-maintainer: insert the copyright year and the legal name of\nthe copyright owner before publication.]";
        let named = "©2026 Société de test";
        assert_eq!(validate(named), Ok(()));
        assert_eq!(validate("Copyright 2026\nSociété de test"), Ok(()));
        assert_eq!(validate(" \n"), Err("file is empty"));
        assert_eq!(
            validate(pending),
            Err("unresolved TODO-maintainer copyright placeholder")
        );
        assert_eq!(validate(&format!("{named}\n{pending}")), validate(pending));
    }
}
