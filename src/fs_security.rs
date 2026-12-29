use crate::error::{Result, ZecliError};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Reject any existing path that is a symlink.
pub fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ZecliError::Storage(format!(
                    "refusing to follow symlink at '{}'",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ZecliError::Storage(format!(
            "failed to inspect path '{}': {e}",
            path.display()
        ))),
    }
}

/// Ensure a directory exists with private owner-only permissions (0700 on Unix created atomically
/// with DirBuilder::mode(0o700)), rejecting symlinks on the target and its intermediate segments.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        reject_if_symlink(cur)?;
        if cur.exists() {
            break;
        }
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
            _ => break,
        }
    }

    // Create each missing segment top-down with 0700 mode from creation (no 0755 -> 0700 race window).
    for dir in missing.into_iter().rev() {
        create_private_dir_exclusive(&dir).or_else(|e| {
            // Handle benign concurrent creation of the same real directory while still rejecting symlinks.
            reject_if_symlink(&dir)?;
            let meta = fs::symlink_metadata(&dir).map_err(|_| e)?;
            if meta.is_dir() {
                Ok(())
            } else {
                Err(ZecliError::Storage(format!(
                    "expected directory at '{}', found non-directory",
                    dir.display()
                )))
            }
        })?;
    }

    reject_if_symlink(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ZecliError::Storage(format!(
            "failed to verify directory '{}': {e}",
            path.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(ZecliError::Storage(format!(
            "expected directory at '{}', found non-directory",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            ZecliError::Storage(format!(
                "failed to set 0700 permissions on '{}': {e}",
                path.display()
            ))
        })?;
    }

    exclude_from_backups(path);
    Ok(())
}

/// Create a brand-new private directory atomically (fails if already exists or symlinked).
pub fn create_private_dir_exclusive(path: &Path) -> Result<()> {
    reject_if_symlink(path)?;
    if let Some(parent) = path.parent() {
        reject_if_symlink(parent)?;
    }
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|e| {
        ZecliError::Storage(format!(
            "failed to create private directory '{}': {e}",
            path.display()
        ))
    })?;
    exclude_from_backups(path);
    Ok(())
}

/// Verify every path component under `root` up to `target` is non-symlinked.
pub fn reject_intermediate_symlinks(root: &Path, target: &Path) -> Result<()> {
    reject_if_symlink(root)?;
    let Ok(rel) = target.strip_prefix(root) else {
        return reject_if_symlink(target);
    };
    let mut current = PathBuf::from(root);
    for comp in rel.components() {
        current.push(comp);
        reject_if_symlink(&current)?;
    }
    Ok(())
}

/// Enforce 0600 permissions on sensitive files (DB, -wal, -shm, vault, lock) while refusing symlinks.
pub fn tighten_private_file(path: &Path) -> Result<()> {
    reject_if_symlink(path)?;
    if !path.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            ZecliError::Storage(format!(
                "failed to set 0600 permissions on '{}': {e}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

/// Atomically write a private file with 0600 creation mode on Unix, rejecting symlink targets.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    reject_if_symlink(path)?;
    let parent = path.parent().ok_or_else(|| {
        ZecliError::Storage(format!("path '{}' has no parent directory", path.display()))
    })?;
    ensure_private_dir(parent)?;

    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("zecli"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|e| {
        ZecliError::Storage(format!(
            "failed to create temp file '{}': {e}",
            tmp_path.display()
        ))
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ZecliError::Storage(format!(
            "failed to write '{}': {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    reject_if_symlink(path)?;
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        ZecliError::Storage(format!("failed to replace '{}': {e}", path.display()))
    })?;
    tighten_private_file(path)?;
    Ok(())
}

/// Mark sensitive wallet directories excluded from macOS Time Machine backups.
pub fn exclude_from_backups(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        const TM_XATTR: &str = "com.apple.metadata:com_apple_backup_excludeItem";
        const TM_PLIST: &[u8] = b"bplist00_\x10\x11com.apple.backupd\x08\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1c";
        let _ = xattr::set(path, TM_XATTR, TM_PLIST);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}
