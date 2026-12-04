//! Exclusive publication of prepared private records and configuration directories.
//! No existing file/directory is repaired, overwritten or removed on failure.
use super::*;
#[cfg(test)]
thread_local! {pub(crate) static FAIL_AFTER_RENAME:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationFailure {
    NotPublished,
    DurabilityUnknown,
}

fn rename_exclusive(
    source_parent: &File,
    source: &std::ffi::CStr,
    target_parent: &File,
    target: &std::ffi::CStr,
) -> std::io::Result<()> {
    // SAFETY: retained parent FDs and checked single components. Both native
    // operations refuse to replace any entry already present under the final name.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            source_parent.as_raw_fd(),
            source.as_ptr(),
            target_parent.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            source_parent.as_raw_fd(),
            source.as_ptr(),
            target_parent.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result = -1;
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

impl Directory {
    pub(crate) fn require_absent_child(&self, name: &str) -> Result<()> {
        self.revalidate()?;
        let name = child_name(OsStr::new(name))?;
        let mut facts = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: checked parent FD, one component and writable metadata.
        let result = unsafe {
            libc::fstatat(
                self.0.file.as_raw_fd(),
                name.as_ptr(),
                facts.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        ensure!(
            result != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT),
            "exclusive final destination must be absent"
        );
        self.revalidate()
    }
    pub(crate) fn exclusive_child(&self, name: &str) -> Result<Self> {
        self.revalidate()?;
        let encoded = child_name(OsStr::new(name))?;
        // SAFETY: retained checked parent and one validated component. EEXIST
        // is always refusal; no existing staging namespace is adopted.
        ensure!(
            unsafe { libc::mkdirat(self.0.file.as_raw_fd(), encoded.as_ptr(), 0o700) } == 0,
            "new private directory creation refused"
        );
        let file = open_child_directory(&self.0.file, &encoded, false)?;
        let facts = check_directory(&file, true)?;
        let mut chain = self.0.chain.clone();
        chain.push(Identity::of(&facts));
        let child = Self(Arc::new(Anchor {
            file,
            path: self.path().join(name),
            chain,
            private: true,
        }));
        child.revalidate()?;
        child.sync()?;
        self.sync()?;
        Ok(child)
    }

    pub(crate) fn publish_child_exclusive(
        &self,
        staged: &Directory,
        target: &str,
    ) -> std::result::Result<(), PublicationFailure> {
        let before = || -> Result<()> {
            self.revalidate()?;
            staged.revalidate()?;
            ensure!(
                staged.path().parent() == Some(self.path()),
                "publication staging parent differs"
            );
            staged.sync()?;
            Ok(())
        };
        before().map_err(|_| PublicationFailure::NotPublished)?;
        let source = child_name(
            staged
                .path()
                .file_name()
                .ok_or(PublicationFailure::NotPublished)?,
        )
        .map_err(|_| PublicationFailure::NotPublished)?;
        let target =
            child_name(OsStr::new(target)).map_err(|_| PublicationFailure::NotPublished)?;
        rename_exclusive(&self.0.file, &source, &self.0.file, &target)
            .map_err(|_| PublicationFailure::NotPublished)?;
        #[cfg(test)]
        if FAIL_AFTER_RENAME.with(|flag| flag.replace(false)) {
            return Err(PublicationFailure::DurabilityUnknown);
        }
        let validate_final = || -> Result<()> {
            self.revalidate()?;
            let current = open_child_directory(&self.0.file, &target, false)?;
            let facts = check_directory(&current, true)?;
            ensure!(
                Identity::of(&facts) == Identity::of(&staged.0.file.metadata()?),
                "published directory identity changed"
            );
            Ok(())
        };
        validate_final().map_err(|_| PublicationFailure::DurabilityUnknown)?;
        // From this point onward an error is never called rollback. The final
        // namespace remains present and normal activation must be refused.
        self.sync()
            .map_err(|_| PublicationFailure::DurabilityUnknown)?;
        Ok(())
    }

    /// Publish an immutable record from a retained staging directory. After
    /// the rename a sync or validation failure leaves the final entry intact.
    pub(crate) fn publish_record_exclusive(
        &self,
        staged: &PrivateFile,
        target: &str,
    ) -> Result<()> {
        let source = child_name(&staged.0.name)?;
        let target_name = child_name(OsStr::new(target))?;
        self.revalidate()?;
        staged.persistent_sync()?;
        rename_exclusive(&staged.0.parent.file, &source, &self.0.file, &target_name)
            .context("exclusive record publication failed")?;
        let published = self
            .persistent_read(target, staged.bytes().len() as u64, &[])?
            .context("published record is unavailable")?;
        ensure!(
            Identity::of(&published.0.facts) == Identity::of(&staged.0.facts)
                && published.bytes() == staged.bytes(),
            "published record identity or bytes changed"
        );
        self.sync()?;
        Directory(staged.0.parent.clone()).sync()
    }
}
