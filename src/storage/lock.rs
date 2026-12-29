use crate::error::{Result, ZecliError};
use crate::fs_security::{ensure_private_dir, reject_if_symlink, tighten_private_file};
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockKind {
    Shared,
    Exclusive,
}

/// Cross-process advisory OS file lock per wallet database.
pub struct WalletLock {
    file: File,
    kind: LockKind,
}

impl WalletLock {
    pub fn acquire(lock_path: &Path, kind: LockKind, timeout: Duration) -> Result<Self> {
        reject_if_symlink(lock_path)?;
        if let Some(parent) = lock_path.parent() {
            ensure_private_dir(parent)?;
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(lock_path).map_err(|e| {
            ZecliError::Lock(format!(
                "failed to open wallet lock file '{}': {e}",
                lock_path.display()
            ))
        })?;
        tighten_private_file(lock_path)?;

        let deadline = Instant::now() + timeout;
        loop {
            let res = match kind {
                LockKind::Exclusive => file.try_lock(),
                LockKind::Shared => file.try_lock_shared(),
            };
            match res {
                Ok(()) => return Ok(Self { file, kind }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        let mode = match kind {
                            LockKind::Exclusive => "exclusive",
                            LockKind::Shared => "shared",
                        };
                        return Err(ZecliError::Lock(format!(
                            "wallet is busy: could not acquire {mode} lock at '{}'",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(ZecliError::Lock(format!(
                        "OS file lock error on '{}': {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    pub fn kind(&self) -> LockKind {
        self.kind
    }
}

impl Drop for WalletLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
