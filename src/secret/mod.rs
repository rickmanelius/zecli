pub mod headless;
pub mod keychain;
pub mod vault;

use crate::config::AuthMode;
use crate::error::{Result, ZecliError};
use crate::fs_security::{reject_if_symlink, write_private_file_atomic};
use crate::secret::headless::{CredentialInputs, resolve_passphrase};
use crate::secret::keychain::{CredentialStore, KEYCHAIN_SERVICE};
use crate::secret::vault::{
    VaultFile, WalletSecrets, generate_random_key, open_with_key, open_with_passphrase,
    seal_with_key, seal_with_passphrase,
};
use std::path::Path;
use zeroize::Zeroizing;

pub fn store_wallet_vault(
    vault_path: &Path,
    wallet_name: &str,
    auth_mode: AuthMode,
    secrets: &WalletSecrets,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<()> {
    let vault = match auth_mode {
        AuthMode::Keychain => {
            let wrapping_key = Zeroizing::new(generate_random_key());
            let key_hex = Zeroizing::new(hex::encode(*wrapping_key));
            cred_store.store_new(KEYCHAIN_SERVICE, wallet_name, &key_hex)?;
            match seal_with_key(wallet_name, secrets, &wrapping_key) {
                Ok(v) => v,
                Err(e) => {
                    let _ = cred_store.delete(KEYCHAIN_SERVICE, wallet_name);
                    return Err(e);
                }
            }
        }
        AuthMode::Vault => {
            let passphrase = resolve_passphrase(cred_inputs)?;
            seal_with_passphrase(wallet_name, secrets, &passphrase)?
        }
    };

    let bytes = serde_json::to_vec_pretty(&vault)
        .map_err(|e| ZecliError::Storage(format!("failed to serialize vault file: {e}")))?;
    if let Err(e) = write_private_file_atomic(vault_path, &bytes) {
        if auth_mode == AuthMode::Keychain {
            let _ = cred_store.delete(KEYCHAIN_SERVICE, wallet_name);
        }
        return Err(e);
    }
    Ok(())
}

pub fn load_wallet_vault(
    vault_path: &Path,
    wallet_name: &str,
    auth_mode: AuthMode,
    cred_store: &dyn CredentialStore,
    cred_inputs: &CredentialInputs,
) -> Result<WalletSecrets> {
    reject_if_symlink(vault_path)?;
    let raw = std::fs::read(vault_path).map_err(|e| {
        ZecliError::Auth(format!(
            "failed to read vault file '{}': {e}",
            vault_path.display()
        ))
    })?;
    let vault: VaultFile = serde_json::from_slice(&raw)
        .map_err(|e| ZecliError::Auth(format!("corrupted vault file: {e}")))?;

    match auth_mode {
        AuthMode::Keychain => {
            let key_hex = Zeroizing::new(cred_store.get(KEYCHAIN_SERVICE, wallet_name)?);
            let key_vec = Zeroizing::new(
                hex::decode(key_hex.trim())
                    .map_err(|_| ZecliError::Auth("corrupted wrapping key in keychain".into()))?,
            );
            if key_vec.len() != 32 {
                return Err(ZecliError::Auth(
                    "invalid wrapping key length in keychain".into(),
                ));
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&key_vec);
            open_with_key(wallet_name, &vault, &key)
        }
        AuthMode::Vault => {
            let passphrase = resolve_passphrase(cred_inputs)?;
            open_with_passphrase(wallet_name, &vault, &passphrase)
        }
    }
}
