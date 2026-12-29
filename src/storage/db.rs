use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::fs_security::{ensure_private_dir, reject_if_symlink, tighten_private_file};
use crate::storage::WalletPaths;
use crate::storage::migrations::init_extension_tables;
use rand::rngs::SysRng;
use rusqlite::Connection;
use std::path::Path;
use zcash_client_sqlite::WalletDb;
use zcash_client_sqlite::util::SystemClock;
use zcash_client_sqlite::wallet::init::init_wallet_db;
use zcash_protocol::consensus;
use zeroize::Zeroizing;

/// Runtime Zcash consensus parameters mapped from WalletNetwork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkParams {
    Main,
    Test,
    Regtest,
}

impl From<WalletNetwork> for NetworkParams {
    fn from(net: WalletNetwork) -> Self {
        match net {
            WalletNetwork::Main => NetworkParams::Main,
            WalletNetwork::Test => NetworkParams::Test,
            WalletNetwork::Regtest => NetworkParams::Regtest,
        }
    }
}

impl consensus::Parameters for NetworkParams {
    fn network_type(&self) -> consensus::NetworkType {
        match self {
            NetworkParams::Main => consensus::NetworkType::Main,
            NetworkParams::Test => consensus::NetworkType::Test,
            NetworkParams::Regtest => consensus::NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: consensus::NetworkUpgrade) -> Option<consensus::BlockHeight> {
        match self {
            NetworkParams::Main => consensus::MAIN_NETWORK.activation_height(nu),
            NetworkParams::Test => consensus::TEST_NETWORK.activation_height(nu),
            NetworkParams::Regtest => Some(consensus::BlockHeight::from_u32(1)),
        }
    }
}

/// Thin Rand adapter over SysRng implementing `rand::RngCore` / `rand_core::Rng` for `WalletDb`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCsprng;

impl rand::TryRng for OsCsprng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        SysRng
            .try_fill_bytes(&mut b)
            .expect("OS CSPRNG unavailable");
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        SysRng
            .try_fill_bytes(&mut b)
            .expect("OS CSPRNG unavailable");
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        SysRng.try_fill_bytes(dst).expect("OS CSPRNG unavailable");
        Ok(())
    }
}

impl rand::TryCryptoRng for OsCsprng {}

pub type ZecliWalletDb = WalletDb<Connection, NetworkParams, SystemClock, OsCsprng>;

/// Open a SQLCipher-encrypted SQLite connection using a raw 32-byte key.
pub fn open_encrypted_connection(db_path: &Path, db_key: &[u8; 32]) -> Result<Connection> {
    reject_if_symlink(db_path)?;
    if let Some(parent) = db_path.parent() {
        ensure_private_dir(parent)?;
    }

    let wal_path = sidecar_path(db_path, "-wal");
    let shm_path = sidecar_path(db_path, "-shm");
    reject_if_symlink(&wal_path)?;
    reject_if_symlink(&shm_path)?;

    let conn = Connection::open(db_path).map_err(|e| {
        ZecliError::Storage(format!(
            "failed to open wallet database '{}': {e}",
            db_path.display()
        ))
    })?;

    // Must be the very first statement on the SQLCipher connection.
    let key_pragma = Zeroizing::new(format!("x'{}'", hex::encode(db_key)));
    conn.pragma_update(None, "key", key_pragma.as_str())
        .map_err(|e| ZecliError::Auth(format!("failed to apply SQLCipher key: {e}")))?;

    conn.execute_batch(
        "PRAGMA cipher_compatibility = 4; PRAGMA cipher_memory_security = ON; PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| ZecliError::Auth(format!("failed to configure SQLCipher pragmas: {e}")))?;

    // Fail closed if SQLCipher is somehow inactive.
    let cipher_ver: String = conn
        .pragma_query_value(None, "cipher_version", |row| row.get(0))
        .map_err(|e| {
            ZecliError::Storage(format!(
                "SQLCipher is unavailable (refusing unencrypted SQLite): {e}"
            ))
        })?;
    if cipher_ver.trim().is_empty() {
        return Err(ZecliError::Storage(
            "SQLCipher cipher_version is empty; refusing unencrypted wallet database".into(),
        ));
    }

    // Trigger page decryption immediately so wrong keys fail with ExitCode::Auth.
    let _: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .map_err(|_| {
            ZecliError::Auth(
                "failed to decrypt wallet database: invalid key or corrupted database".into(),
            )
        })?;

    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| ZecliError::Storage(format!("failed to enable WAL mode: {e}")))?;

    // Required by WalletDb::from_connection.
    rusqlite::vtab::array::load_module(&conn).map_err(|e| {
        ZecliError::Storage(format!("failed to load rusqlite array virtual table: {e}"))
    })?;

    tighten_private_file(db_path)?;
    tighten_private_file(&wal_path)?;
    tighten_private_file(&shm_path)?;

    Ok(conn)
}

/// Open and migrate an encrypted Zcash WalletDb plus `ext_zecli_*` extension tables.
pub fn open_wallet_db(
    paths: &WalletPaths,
    network: WalletNetwork,
    db_key: &[u8; 32],
) -> Result<ZecliWalletDb> {
    let conn = open_encrypted_connection(&paths.db_path, db_key)?;
    init_extension_tables(&conn)?;

    let params = NetworkParams::from(network);
    let mut wdb = WalletDb::from_connection(conn, params, SystemClock, OsCsprng);
    init_wallet_db(&mut wdb, None)
        .map_err(|e| ZecliError::Storage(format!("failed to migrate Zcash wallet schema: {e}")))?;

    tighten_private_file(&paths.db_path)?;
    tighten_private_file(&paths.wal_path)?;
    tighten_private_file(&paths.shm_path)?;
    Ok(wdb)
}

fn sidecar_path(db_path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}
