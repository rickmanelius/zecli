pub mod db;
pub mod index;
pub mod lock;
pub mod migrations;

use std::path::{Path, PathBuf};

/// Canonical per-wallet file paths inside `<data_dir>/wallets/<name>/`.
#[derive(Debug, Clone)]
pub struct WalletPaths {
    pub dir: PathBuf,
    pub db_path: PathBuf,
    pub wal_path: PathBuf,
    pub shm_path: PathBuf,
    pub vault_path: PathBuf,
    pub lock_path: PathBuf,
}

impl WalletPaths {
    pub fn for_wallet(data_dir: &Path, wallet_name: &str) -> Self {
        let dir = data_dir.join("wallets").join(wallet_name);
        let db_path = dir.join("wallet.db");
        let wal_path = dir.join("wallet.db-wal");
        let shm_path = dir.join("wallet.db-shm");
        let vault_path = dir.join("wallet.vault");
        let lock_path = dir.join("wallet.db.lock");
        Self {
            dir,
            db_path,
            wal_path,
            shm_path,
            vault_path,
            lock_path,
        }
    }
}
