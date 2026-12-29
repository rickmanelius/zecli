use crate::error::{Result, ZecliError};
use std::collections::HashMap;
use std::sync::Mutex;

pub const KEYCHAIN_SERVICE: &str = "io.zecli.wallet";

/// Abstraction over desktop OS credential stores and in-memory test stores.
pub trait CredentialStore: Send + Sync {
    /// Store a brand-new secret, failing closed if an entry already exists for (service, account).
    fn store_new(&self, service: &str, account: &str, secret: &str) -> Result<()>;
    fn get(&self, service: &str, account: &str) -> Result<String>;
    fn delete(&self, service: &str, account: &str) -> Result<()>;
}

/// Native OS credential store backed by `keyring` v3 across macOS, Windows, and Linux.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringStore;

impl CredentialStore for OsKeyringStore {
    fn store_new(&self, service: &str, account: &str, secret: &str) -> Result<()> {
        let entry = keyring::Entry::new(service, account).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to initialize OS credential store entry: {e}"
            ))
        })?;

        // Fail closed on collision instead of silently overwriting an existing wallet key.
        match entry.get_password() {
            Ok(_) => {
                return Err(ZecliError::Auth(format!(
                    "OS credential store already has an entry for '{account}'; refusing to overwrite"
                )));
            }
            Err(keyring::Error::NoEntry) => {}
            Err(e) => {
                return Err(ZecliError::Auth(format!(
                    "failed to check existing OS credential store entry for '{account}': {e}"
                )));
            }
        }

        entry.set_password(secret).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to save secret to OS credential store for '{account}': {e}"
            ))
        })
    }

    fn get(&self, service: &str, account: &str) -> Result<String> {
        let entry = keyring::Entry::new(service, account).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to initialize OS credential store entry: {e}"
            ))
        })?;
        entry.get_password().map_err(|e| {
            ZecliError::Auth(format!(
                "failed to read secret from OS credential store for '{account}': {e}"
            ))
        })
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        let entry = keyring::Entry::new(service, account).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to initialize OS credential store entry: {e}"
            ))
        })?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(ZecliError::Auth(format!(
                "failed to delete secret from OS credential store for '{account}': {e}"
            ))),
        }
    }
}

/// Deterministic in-memory credential store for unit/integration tests and CI.
#[derive(Default)]
pub struct MemoryCredentialStore {
    entries: Mutex<HashMap<(String, String), String>>,
}

impl MemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn store_new(&self, service: &str, account: &str, secret: &str) -> Result<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| ZecliError::Auth("credential store lock poisoned".into()))?;
        let key = (service.to_string(), account.to_string());
        if guard.contains_key(&key) {
            return Err(ZecliError::Auth(format!(
                "credential entry already exists for '{account}'; refusing to overwrite"
            )));
        }
        guard.insert(key, secret.to_string());
        Ok(())
    }

    fn get(&self, service: &str, account: &str) -> Result<String> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| ZecliError::Auth("credential store lock poisoned".into()))?;
        guard
            .get(&(service.to_string(), account.to_string()))
            .cloned()
            .ok_or_else(|| ZecliError::Auth(format!("no credential entry found for '{account}'")))
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| ZecliError::Auth("credential store lock poisoned".into()))?;
        guard.remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}
