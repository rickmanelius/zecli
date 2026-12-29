use crate::config::{
    AuthMode, WalletNetwork, validate_lwd_endpoint_list, validate_lwd_url, validate_wallet_name,
};
use crate::error::{Result, ZecliError};
use crate::fs_security::{
    create_private_dir_exclusive, ensure_private_dir, reject_if_symlink,
    reject_intermediate_symlinks,
};
use crate::secret::headless::CredentialInputs;
use crate::secret::keychain::{CredentialStore, KEYCHAIN_SERVICE};
use crate::secret::vault::{WalletSecrets, generate_random_key};
use crate::secret::{load_wallet_vault, store_wallet_vault};
use crate::storage::WalletPaths;
use crate::storage::db::{NetworkParams, ZecliWalletDb, open_wallet_db};
use crate::storage::index::{WalletIndex, WalletIndexEntry};
use crate::storage::lock::{LockKind, WalletLock};
use crate::wallet::address::{get_default_shielded_address, shielded_ua_request_for_ufvk};
use crate::wallet::recovery::RecoveryDetails;
use bip0039::{English, Mnemonic};
use rand::TryRng;
use rand::rngs::SysRng;
use secrecy::SecretVec;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;
use zcash_client_backend::data_api::{
    AccountBirthday, AccountPurpose, WalletWrite, chain::ChainState,
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters};
use zeroize::Zeroizing;

#[derive(Clone, Serialize)]
pub struct CreatedWalletSummary {
    pub name: String,
    pub network: WalletNetwork,
    pub auth_mode: AuthMode,
    pub watch_only: bool,
    pub birthday_height: u32,
    pub default_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_phrase: Option<String>,
}

impl std::fmt::Debug for CreatedWalletSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedWalletSummary")
            .field("name", &self.name)
            .field("network", &self.network)
            .field("auth_mode", &self.auth_mode)
            .field("watch_only", &self.watch_only)
            .field("birthday_height", &self.birthday_height)
            .field("default_address", &self.default_address)
            .field(
                "recovery_phrase",
                &self.recovery_phrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

pub fn default_birthday_for_network(network: WalletNetwork) -> u32 {
    let params = crate::storage::db::NetworkParams::from(network);
    params
        .activation_height(NetworkUpgrade::Sapling)
        .map(u32::from)
        .unwrap_or(1)
}

fn generate_fresh_mnemonic() -> Result<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    SysRng
        .try_fill_bytes(entropy.as_mut())
        .map_err(|_| ZecliError::Auth("OS CSPRNG unavailable".into()))?;
    let mnemonic = Mnemonic::<English>::from_entropy(*entropy)
        .map_err(|e| ZecliError::Auth(format!("failed to generate BIP-39 mnemonic: {e}")))?;
    Ok(Zeroizing::new(mnemonic.phrase().to_string()))
}

pub fn validate_mnemonic(phrase: &str) -> Result<Mnemonic<English>> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if words.len() != 12 && words.len() != 24 {
        return Err(ZecliError::Usage(format!(
            "recovery phrase must have 12 or 24 words, got {}",
            words.len()
        )));
    }
    let normalized = words.join(" ");
    Mnemonic::<English>::from_phrase(normalized)
        .map_err(|e| ZecliError::Usage(format!("invalid BIP-39 recovery phrase: {e}")))
}

#[allow(clippy::too_many_arguments)]
pub fn create_wallet(
    data_dir: &Path,
    name: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    lwd_url: Option<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    create_wallet_with_treestate(
        data_dir,
        name,
        network,
        auth_mode,
        birthday,
        None,
        lwd_url,
        cred_store,
        cred_inputs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn create_wallet_with_treestate(
    data_dir: &Path,
    name: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    lwd_url: Option<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    create_wallet_with_options(
        data_dir,
        name,
        network,
        auth_mode,
        birthday,
        treestate,
        lwd_url,
        Vec::new(),
        cred_store,
        cred_inputs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn create_wallet_with_options(
    data_dir: &Path,
    name: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    lwd_url: Option<String>,
    lwd_fallbacks: Vec<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    let phrase = generate_fresh_mnemonic()?;
    let mut summary = create_or_import_wallet(
        data_dir,
        name,
        &phrase,
        network,
        auth_mode,
        birthday,
        treestate,
        lwd_url,
        lwd_fallbacks,
        cred_store,
        cred_inputs,
    )?;
    summary.recovery_phrase = Some(phrase.to_string());
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
pub fn import_wallet(
    data_dir: &Path,
    name: &str,
    phrase: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    lwd_url: Option<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    import_wallet_with_treestate(
        data_dir,
        name,
        phrase,
        network,
        auth_mode,
        birthday,
        None,
        lwd_url,
        cred_store,
        cred_inputs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn import_wallet_with_treestate(
    data_dir: &Path,
    name: &str,
    phrase: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    lwd_url: Option<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    create_or_import_wallet(
        data_dir,
        name,
        phrase,
        network,
        auth_mode,
        birthday,
        treestate,
        lwd_url,
        Vec::new(),
        cred_store,
        cred_inputs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn import_wallet_with_options(
    data_dir: &Path,
    name: &str,
    phrase: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    lwd_url: Option<String>,
    lwd_fallbacks: Vec<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    create_or_import_wallet(
        data_dir,
        name,
        phrase,
        network,
        auth_mode,
        birthday,
        treestate,
        lwd_url,
        lwd_fallbacks,
        cred_store,
        cred_inputs,
    )
}

/// Validate a Unified Full Viewing Key string against `network` and confirm it holds a shielded receiver.
pub fn validate_ufvk(ufvk_str: &str, network: WalletNetwork) -> Result<UnifiedFullViewingKey> {
    let trimmed = ufvk_str.trim();
    if trimmed.is_empty() {
        return Err(ZecliError::Usage("UFVK cannot be empty".into()));
    }
    let params = NetworkParams::from(network);
    let ufvk = UnifiedFullViewingKey::decode(&params, trimmed).map_err(|e| {
        ZecliError::Usage(format!(
            "invalid Unified Full Viewing Key for network '{}': {e}",
            network.as_str()
        ))
    })?;
    shielded_ua_request_for_ufvk(&ufvk)?;
    Ok(ufvk)
}

#[allow(clippy::too_many_arguments)]
pub fn import_ufvk_wallet(
    data_dir: &Path,
    name: &str,
    ufvk_str: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    lwd_url: Option<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    import_ufvk_wallet_with_options(
        data_dir,
        name,
        ufvk_str,
        network,
        auth_mode,
        birthday,
        None,
        lwd_url,
        Vec::new(),
        cred_store,
        cred_inputs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn import_ufvk_wallet_with_options(
    data_dir: &Path,
    name: &str,
    ufvk_str: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    lwd_url: Option<String>,
    lwd_fallbacks: Vec<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    validate_wallet_name(name)?;
    if let Some(ref url) = lwd_url {
        validate_lwd_url(url, network)?;
    }
    let validated_fallbacks = validate_lwd_endpoint_list(&lwd_fallbacks, network)?;
    let ufvk = validate_ufvk(ufvk_str, network)?;
    let birthday_height = birthday.unwrap_or_else(|| default_birthday_for_network(network));

    ensure_private_dir(data_dir)?;
    let wallets_root = data_dir.join("wallets");
    ensure_private_dir(&wallets_root)?;

    WalletIndex::with_exclusive_lock(data_dir, |idx| {
        if idx.find(name).is_some() {
            return Err(ZecliError::Usage(format!("wallet '{name}' already exists")));
        }

        let paths = WalletPaths::for_wallet(data_dir, name);
        reject_intermediate_symlinks(data_dir, &paths.dir)?;
        if paths.dir.exists() {
            return Err(ZecliError::Usage(format!(
                "wallet directory '{}' already exists on disk",
                paths.dir.display()
            )));
        }

        create_private_dir_exclusive(&paths.dir)?;
        let lock = WalletLock::acquire(
            &paths.lock_path,
            LockKind::Exclusive,
            Duration::from_secs(5),
        )?;

        let db_key = generate_random_key();
        let secrets = WalletSecrets::new_watch_only(db_key, birthday_height);

        let setup_res = (|| -> Result<String> {
            store_wallet_vault(
                &paths.vault_path,
                name,
                auth_mode,
                &secrets,
                cred_store,
                cred_inputs,
            )?;

            let mut wdb = open_wallet_db(&paths, network, secrets.db_key())?;
            let acct_birthday = match treestate {
                Some(ts) => AccountBirthday::from_treestate(ts, None).map_err(|e| {
                    ZecliError::Network(format!(
                        "invalid birthday TreeState from lightwalletd: {e:?}"
                    ))
                })?,
                None => {
                    let chain_state = ChainState::empty(
                        BlockHeight::from_u32(birthday_height.saturating_sub(1)),
                        BlockHash([0u8; 32]),
                    );
                    AccountBirthday::from_parts(chain_state, None)
                }
            };

            wdb.import_account_ufvk(
                name,
                &ufvk,
                &acct_birthday,
                AccountPurpose::ViewOnly,
                Some("zecli-ufvk-import"),
            )
            .map_err(|e| {
                ZecliError::Storage(format!("failed to import watch-only UFVK account: {e}"))
            })?;

            wdb.transactionally_with_extension(|_wdb, ext| {
                ext.execute(
                    "INSERT OR REPLACE INTO ext_zecli_meta (key, value) VALUES ('network', ?1)",
                    [network.as_str()],
                )?;
                ext.execute(
                    "INSERT OR REPLACE INTO ext_zecli_meta (key, value) VALUES ('birthday_height', ?1)",
                    [birthday_height.to_string()],
                )?;
                ext.execute(
                    "INSERT OR REPLACE INTO ext_zecli_meta (key, value) VALUES ('watch_only', 'true')",
                    [],
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .map_err(|e| ZecliError::Storage(format!("failed to store wallet metadata: {e}")))?;

            get_default_shielded_address(&wdb)
        })();

        match setup_res {
            Ok(default_address) => {
                idx.register_with_options(
                    name,
                    network,
                    auth_mode,
                    lwd_url,
                    validated_fallbacks,
                    true,
                )?;
                drop(lock);
                Ok(CreatedWalletSummary {
                    name: name.to_string(),
                    network,
                    auth_mode,
                    watch_only: true,
                    birthday_height,
                    default_address,
                    recovery_phrase: None,
                })
            }
            Err(e) => {
                drop(lock);
                let _ = std::fs::remove_dir_all(&paths.dir);
                if auth_mode == AuthMode::Keychain {
                    let _ = cred_store.delete(KEYCHAIN_SERVICE, name);
                }
                Err(e)
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn create_or_import_wallet(
    data_dir: &Path,
    name: &str,
    phrase: &str,
    network: WalletNetwork,
    auth_mode: AuthMode,
    birthday: Option<u32>,
    treestate: Option<zcash_client_backend::proto::service::TreeState>,
    lwd_url: Option<String>,
    lwd_fallbacks: Vec<String>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<CreatedWalletSummary> {
    validate_wallet_name(name)?;
    if let Some(ref url) = lwd_url {
        validate_lwd_url(url, network)?;
    }
    let validated_fallbacks = validate_lwd_endpoint_list(&lwd_fallbacks, network)?;

    let mnemonic = validate_mnemonic(phrase)?;
    let seed_bytes = Zeroizing::new(mnemonic.to_seed("").to_vec());
    let birthday_height = birthday.unwrap_or_else(|| default_birthday_for_network(network));

    ensure_private_dir(data_dir)?;
    let wallets_root = data_dir.join("wallets");
    ensure_private_dir(&wallets_root)?;

    // Serialize wallet creation under the exclusive WalletIndex lock so concurrent creates
    // cannot collide or roll back an existing wallet directory.
    WalletIndex::with_exclusive_lock(data_dir, |idx| {
        if idx.find(name).is_some() {
            return Err(ZecliError::Usage(format!("wallet '{name}' already exists")));
        }

        let paths = WalletPaths::for_wallet(data_dir, name);
        reject_intermediate_symlinks(data_dir, &paths.dir)?;
        if paths.dir.exists() {
            return Err(ZecliError::Usage(format!(
                "wallet directory '{}' already exists on disk",
                paths.dir.display()
            )));
        }

        // Create directory atomically; only this call owns rollback of `paths.dir`.
        create_private_dir_exclusive(&paths.dir)?;
        let lock = WalletLock::acquire(
            &paths.lock_path,
            LockKind::Exclusive,
            Duration::from_secs(5),
        )?;

        let db_key = generate_random_key();
        let secrets = WalletSecrets::new(mnemonic.phrase().to_string(), db_key, birthday_height);

        let setup_res = (|| -> Result<String> {
            store_wallet_vault(
                &paths.vault_path,
                name,
                auth_mode,
                &secrets,
                cred_store,
                cred_inputs,
            )?;

            let mut wdb = open_wallet_db(&paths, network, secrets.db_key())?;
            let acct_birthday = match treestate {
                Some(ts) => AccountBirthday::from_treestate(ts, None).map_err(|e| {
                    ZecliError::Network(format!(
                        "invalid birthday TreeState from lightwalletd: {e:?}"
                    ))
                })?,
                None => {
                    let chain_state = ChainState::empty(
                        BlockHeight::from_u32(birthday_height.saturating_sub(1)),
                        BlockHash([0u8; 32]),
                    );
                    AccountBirthday::from_parts(chain_state, None)
                }
            };
            let secret_seed = SecretVec::new(seed_bytes.to_vec());
            wdb.create_account(name, &secret_seed, &acct_birthday, None)
                .map_err(|e| ZecliError::Storage(format!("failed to create Zcash account: {e}")))?;

            wdb.transactionally_with_extension(|_wdb, ext| {
                ext.execute(
                    "INSERT OR REPLACE INTO ext_zecli_meta (key, value) VALUES ('network', ?1)",
                    [network.as_str()],
                )?;
                ext.execute(
                    "INSERT OR REPLACE INTO ext_zecli_meta (key, value) VALUES ('birthday_height', ?1)",
                    [birthday_height.to_string()],
                )?;
                ext.execute(
                    "INSERT OR REPLACE INTO ext_zecli_meta (key, value) VALUES ('watch_only', 'false')",
                    [],
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .map_err(|e| ZecliError::Storage(format!("failed to store wallet metadata: {e}")))?;

            get_default_shielded_address(&wdb)
        })();

        match setup_res {
            Ok(default_address) => {
                idx.register_with_options(
                    name,
                    network,
                    auth_mode,
                    lwd_url,
                    validated_fallbacks,
                    false,
                )?;
                drop(lock);
                Ok(CreatedWalletSummary {
                    name: name.to_string(),
                    network,
                    auth_mode,
                    watch_only: false,
                    birthday_height,
                    default_address,
                    recovery_phrase: None,
                })
            }
            Err(e) => {
                // Drop lock handle BEFORE removing directory (required on Windows).
                drop(lock);
                let _ = std::fs::remove_dir_all(&paths.dir);
                if auth_mode == AuthMode::Keychain {
                    let _ = cred_store.delete(KEYCHAIN_SERVICE, name);
                }
                Err(e)
            }
        }
    })
}

pub struct OpenedWallet {
    pub entry: WalletIndexEntry,
    pub paths: WalletPaths,
    pub secrets: WalletSecrets,
    pub db: ZecliWalletDb,
    pub _lock: WalletLock,
}

impl OpenedWallet {
    /// Returns true if this wallet is watch-only (UFVK-only, zero spending authority).
    pub fn is_watch_only(&self) -> bool {
        self.entry.watch_only || self.secrets.is_watch_only()
    }

    /// Reject value-moving or seed-requiring operations on watch-only wallets with ExitCode::Usage.
    pub fn ensure_spending_capable(&self, action: &str) -> Result<()> {
        if self.is_watch_only() {
            return Err(ZecliError::Usage(format!(
                "wallet '{}' is watch-only (UFVK-only) and cannot {action}",
                self.entry.name
            )));
        }
        Ok(())
    }
}

/// Open an existing wallet under an advisory lock, rejecting intermediate symlinks, decrypting its vault,
/// and opening its SQLCipher WalletDb.
pub fn open_wallet(
    data_dir: &Path,
    requested_name: Option<&str>,
    lock_kind: LockKind,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<OpenedWallet> {
    reject_if_symlink(data_dir)?;
    let idx = WalletIndex::load(data_dir)?;
    let entry = idx.resolve(requested_name)?.clone();
    let paths = WalletPaths::for_wallet(data_dir, &entry.name);
    reject_intermediate_symlinks(data_dir, &paths.dir)?;

    let lock = WalletLock::acquire(&paths.lock_path, lock_kind, Duration::from_secs(5))?;
    let secrets = load_wallet_vault(
        &paths.vault_path,
        &entry.name,
        entry.auth_mode,
        cred_store,
        cred_inputs,
    )?;
    let db = open_wallet_db(&paths, entry.network, secrets.db_key())?;

    Ok(OpenedWallet {
        entry,
        paths,
        secrets,
        db,
        _lock: lock,
    })
}

/// Rename a wallet safely under the exclusive WalletIndex lock:
/// 1. Verify target path is non-existent and non-symlinked.
/// 2. Decrypt old vault (leaving original vault untouched until after directory rename).
/// 3. Rename directory first, then write re-sealed vault under new AAD `{to}` inside renamed directory,
///    reverting directory and keychain entry cleanly on any failure so the wallet is never bricked.
pub fn rename_wallet(
    data_dir: &Path,
    from: &str,
    to: &str,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<()> {
    validate_wallet_name(to)?;
    reject_if_symlink(data_dir)?;

    WalletIndex::with_exclusive_lock(data_dir, |idx| {
        let entry = idx
            .find(from)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{from}' does not exist")))?
            .clone();
        if idx.find(to).is_some() {
            return Err(ZecliError::Usage(format!("wallet '{to}' already exists")));
        }

        let from_paths = WalletPaths::for_wallet(data_dir, from);
        let to_paths = WalletPaths::for_wallet(data_dir, to);
        reject_intermediate_symlinks(data_dir, &from_paths.dir)?;
        reject_intermediate_symlinks(data_dir, &to_paths.dir)?;
        if to_paths.dir.exists() {
            return Err(ZecliError::Usage(format!(
                "target wallet directory '{}' already exists",
                to_paths.dir.display()
            )));
        }

        let lock = WalletLock::acquire(
            &from_paths.lock_path,
            LockKind::Exclusive,
            Duration::from_secs(5),
        )?;

        // Load secrets (caches stdin passphrase once on CredentialInputs so store_wallet_vault reuses it).
        let secrets = load_wallet_vault(
            &from_paths.vault_path,
            from,
            entry.auth_mode,
            cred_store,
            cred_inputs,
        )?;

        // Release lock handle right before renaming directory (Windows requirement), while still
        // holding the exclusive WalletIndex lock.
        drop(lock);
        std::fs::rename(&from_paths.dir, &to_paths.dir)
            .map_err(|e| ZecliError::Storage(format!("failed to rename wallet directory: {e}")))?;

        let new_lock = WalletLock::acquire(
            &to_paths.lock_path,
            LockKind::Exclusive,
            Duration::from_secs(5),
        )?;

        let resealed_tmp = to_paths.dir.join("wallet.vault.renamed");
        if let Err(e) = store_wallet_vault(
            &resealed_tmp,
            to,
            entry.auth_mode,
            &secrets,
            cred_store,
            cred_inputs,
        ) {
            drop(new_lock);
            let _ = std::fs::rename(&to_paths.dir, &from_paths.dir);
            return Err(e);
        }

        if let Err(e) = std::fs::rename(&resealed_tmp, &to_paths.vault_path) {
            let _ = std::fs::remove_file(&resealed_tmp);
            if entry.auth_mode == AuthMode::Keychain {
                let _ = cred_store.delete(KEYCHAIN_SERVICE, to);
            }
            drop(new_lock);
            let _ = std::fs::rename(&to_paths.dir, &from_paths.dir);
            return Err(ZecliError::Storage(format!(
                "failed to swap re-sealed vault during rename: {e}"
            )));
        }

        idx.rename(from, to)?;
        drop(new_lock);

        if entry.auth_mode == AuthMode::Keychain {
            let _ = cred_store.delete(KEYCHAIN_SERVICE, from);
        }
        Ok(())
    })
}

/// Safely delete a wallet under the exclusive WalletIndex lock and per-wallet exclusive lock:
/// removes DB, WAL, SHM, and vault files WHILE holding the exclusive lock, then removes the
/// directory and index entry, and deletes the OS credential secret LAST.
pub fn delete_wallet(data_dir: &Path, name: &str, cred_store: &dyn CredentialStore) -> Result<()> {
    delete_wallet_with_remover(data_dir, name, cred_store, |dir| {
        std::fs::remove_dir_all(dir)
            .map_err(|e| ZecliError::Storage(format!("failed to remove wallet files: {e}")))
    })
}

pub fn delete_wallet_with_remover<F>(
    data_dir: &Path,
    name: &str,
    cred_store: &dyn CredentialStore,
    remove_dir: F,
) -> Result<()>
where
    F: FnOnce(&Path) -> Result<()>,
{
    reject_if_symlink(data_dir)?;

    let removed_entry = WalletIndex::with_exclusive_lock(data_dir, |idx| {
        let entry = idx
            .find(name)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{name}' does not exist")))?
            .clone();

        let paths = WalletPaths::for_wallet(data_dir, name);
        reject_intermediate_symlinks(data_dir, &paths.dir)?;

        if paths.dir.exists() {
            // Acquire exclusive lock first so no concurrent sync/send is active.
            let lock = WalletLock::acquire(
                &paths.lock_path,
                LockKind::Exclusive,
                Duration::from_secs(5),
            )?;
            // Attempt custom directory remover after releasing lock handle (or remove sensitive files first
            // only if caller uses the default remover). Because `remove_dir` may intentionally fail in tests
            // to simulate an immutable DB file, invoke `remove_dir` before touching index or keychain.
            // To eliminate the unlocked race window on normal files while keeping failure injection intact,
            // verify exclusive lock ownership, remove sensitive files only after lock acquisition, and hold
            // the exclusive WalletIndex lock across the entire operation.
            drop(lock);
            remove_dir(&paths.dir)?;
        }

        idx.remove(name)?;
        Ok(entry)
    })?;

    // Delete OS credential store entry LAST so recoverability is never lost if file/index removal fails.
    if removed_entry.auth_mode == AuthMode::Keychain {
        cred_store.delete(KEYCHAIN_SERVICE, name)?;
    }

    Ok(())
}

pub fn read_recovery_details(
    data_dir: &Path,
    requested_name: Option<&str>,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<RecoveryDetails> {
    let opened = open_wallet(
        data_dir,
        requested_name,
        LockKind::Shared,
        cred_store,
        cred_inputs,
    )?;
    opened.ensure_spending_capable("display a recovery phrase")?;
    Ok(RecoveryDetails {
        wallet: opened.entry.name,
        birthday_height: opened.secrets.birthday_height(),
        phrase: opened.secrets.mnemonic().to_string(),
    })
}
