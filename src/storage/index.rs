use crate::config::{AuthMode, WalletNetwork, validate_wallet_name};
use crate::error::{Result, ZecliError};
use crate::fs_security::{ensure_private_dir, reject_if_symlink, write_private_file_atomic};
use crate::storage::lock::{LockKind, WalletLock};
use crate::sync::backend::BackendMode;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Non-secret discovery metadata for a registered wallet (zero seeds, UFVKs, addresses, or balances).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletIndexEntry {
    pub name: String,
    pub network: WalletNetwork,
    pub auth_mode: AuthMode,
    pub is_default: bool,
    #[serde(default)]
    pub watch_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lwd_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lwd_fallbacks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_wallet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_label: Option<String>,
    pub created_at: i64,
}

impl WalletIndexEntry {
    /// Return this wallet's ordered lightwalletd endpoint overrides (primary + fallbacks).
    pub fn configured_lwd_endpoints(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ref primary) = self.lwd_url {
            out.push(primary.clone());
        }
        out.extend(self.lwd_fallbacks.iter().cloned());
        out
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WalletIndex {
    pub version: u8,
    pub wallets: Vec<WalletIndexEntry>,
}

impl WalletIndex {
    pub fn index_path(data_dir: &Path) -> PathBuf {
        data_dir.join("wallets.json")
    }

    fn lock_path(data_dir: &Path) -> PathBuf {
        data_dir.join("wallets.json.lock")
    }

    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = Self::index_path(data_dir);
        reject_if_symlink(&path)?;
        if !path.exists() {
            return Ok(Self {
                version: 1,
                wallets: Vec::new(),
            });
        }
        let raw = std::fs::read(&path).map_err(|e| {
            ZecliError::Storage(format!(
                "failed to read wallet index '{}': {e}",
                path.display()
            ))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|e| ZecliError::Storage(format!("corrupted wallet index: {e}")))
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        ensure_private_dir(data_dir)?;
        let path = Self::index_path(data_dir);
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| ZecliError::Storage(format!("failed to serialize wallet index: {e}")))?;
        write_private_file_atomic(&path, &bytes)
    }

    pub fn with_exclusive_lock<F, T>(data_dir: &Path, f: F) -> Result<T>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        ensure_private_dir(data_dir)?;
        let _lock = WalletLock::acquire(
            &Self::lock_path(data_dir),
            LockKind::Exclusive,
            Duration::from_secs(5),
        )?;
        let mut idx = Self::load(data_dir)?;
        let result = f(&mut idx)?;
        idx.save(data_dir)?;
        Ok(result)
    }

    pub fn find(&self, name: &str) -> Option<&WalletIndexEntry> {
        self.wallets.iter().find(|w| w.name == name)
    }

    pub fn resolve(&self, requested: Option<&str>) -> Result<&WalletIndexEntry> {
        if let Some(name) = requested {
            return self
                .find(name)
                .ok_or_else(|| ZecliError::NotFound(format!("wallet '{name}' does not exist")));
        }
        if let Some(def) = self.wallets.iter().find(|w| w.is_default) {
            return Ok(def);
        }
        if self.wallets.len() == 1 {
            return Ok(&self.wallets[0]);
        }
        if self.wallets.is_empty() {
            return Err(ZecliError::NotFound(
                "no wallets exist yet; create one with `zecli wallet create <name>`".into(),
            ));
        }
        Err(ZecliError::Usage(
            "multiple wallets exist with no default set; specify `--wallet <name>` or set a default".into(),
        ))
    }

    pub fn register(
        &mut self,
        name: &str,
        network: WalletNetwork,
        auth_mode: AuthMode,
        lwd_url: Option<String>,
    ) -> Result<WalletIndexEntry> {
        self.register_with_options(name, network, auth_mode, lwd_url, Vec::new(), false)
    }

    pub fn register_with_options(
        &mut self,
        name: &str,
        network: WalletNetwork,
        auth_mode: AuthMode,
        lwd_url: Option<String>,
        lwd_fallbacks: Vec<String>,
        watch_only: bool,
    ) -> Result<WalletIndexEntry> {
        validate_wallet_name(name)?;
        if self.find(name).is_some() {
            return Err(ZecliError::Usage(format!("wallet '{name}' already exists")));
        }
        let is_default = self.wallets.is_empty();
        let entry = WalletIndexEntry {
            name: name.to_string(),
            network,
            auth_mode,
            is_default,
            watch_only,
            lwd_url,
            lwd_fallbacks,
            backend: None,
            parent_wallet: None,
            envelope_label: None,
            created_at: Utc::now().timestamp(),
        };
        self.wallets.push(entry.clone());
        Ok(entry)
    }

    pub fn set_lwd_endpoints(&mut self, name: &str, endpoints: Vec<String>) -> Result<()> {
        let entry = self
            .wallets
            .iter_mut()
            .find(|w| w.name == name)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{name}' does not exist")))?;
        let mut iter = endpoints.into_iter();
        entry.lwd_url = iter.next();
        entry.lwd_fallbacks = iter.collect();
        Ok(())
    }

    pub fn set_backend(&mut self, name: &str, backend: Option<BackendMode>) -> Result<()> {
        let entry = self
            .wallets
            .iter_mut()
            .find(|w| w.name == name)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{name}' does not exist")))?;
        entry.backend = backend;
        Ok(())
    }

    /// Link a child petty-cash envelope wallet to its parent wallet (validating same network,
    /// spending-capable parent, and acyclic lineage).
    pub fn set_parent_envelope(
        &mut self,
        child_name: &str,
        parent_name: &str,
        label: Option<String>,
    ) -> Result<()> {
        if child_name == parent_name {
            return Err(ZecliError::Usage(
                "a wallet cannot be its own parent envelope".into(),
            ));
        }
        let parent = self
            .find(parent_name)
            .ok_or_else(|| {
                ZecliError::NotFound(format!("parent wallet '{parent_name}' does not exist"))
            })?
            .clone();
        if parent.watch_only {
            return Err(ZecliError::Usage(format!(
                "parent wallet '{parent_name}' is watch-only and cannot sponsor petty-cash envelopes"
            )));
        }
        let child_net = self
            .find(child_name)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{child_name}' does not exist")))?
            .network;
        if child_net != parent.network {
            return Err(ZecliError::Usage(format!(
                "child wallet '{child_name}' ({}) must match parent wallet '{parent_name}' ({})",
                child_net.as_str(),
                parent.network.as_str()
            )));
        }
        // Prevent parent/child cycles by walking ancestors of `parent_name`.
        let mut cursor = parent.parent_wallet.as_deref();
        while let Some(anc) = cursor {
            if anc == child_name {
                return Err(ZecliError::Usage(format!(
                    "parent/child cycle detected linking '{child_name}' under '{parent_name}'"
                )));
            }
            cursor = self.find(anc).and_then(|w| w.parent_wallet.as_deref());
        }

        let entry = self
            .wallets
            .iter_mut()
            .find(|w| w.name == child_name)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{child_name}' does not exist")))?;
        entry.parent_wallet = Some(parent_name.to_string());
        entry.envelope_label = label;
        Ok(())
    }

    pub fn children_of(&self, parent_name: &str) -> Vec<&WalletIndexEntry> {
        self.wallets
            .iter()
            .filter(|w| w.parent_wallet.as_deref() == Some(parent_name))
            .collect()
    }

    pub fn set_default(&mut self, name: &str) -> Result<()> {
        if self.find(name).is_none() {
            return Err(ZecliError::NotFound(format!(
                "wallet '{name}' does not exist"
            )));
        }
        for w in &mut self.wallets {
            w.is_default = w.name == name;
        }
        Ok(())
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        validate_wallet_name(to)?;
        if self.find(to).is_some() {
            return Err(ZecliError::Usage(format!("wallet '{to}' already exists")));
        }
        let entry = self
            .wallets
            .iter_mut()
            .find(|w| w.name == from)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{from}' does not exist")))?;
        entry.name = to.to_string();
        for w in &mut self.wallets {
            if w.parent_wallet.as_deref() == Some(from) {
                w.parent_wallet = Some(to.to_string());
            }
        }
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> Result<WalletIndexEntry> {
        let active_children: Vec<String> = self
            .children_of(name)
            .into_iter()
            .map(|c| c.name.clone())
            .collect();
        if !active_children.is_empty() {
            return Err(ZecliError::Usage(format!(
                "wallet '{name}' still has {} active child envelope(s) ({}); retire them first with `zecli envelope retire`",
                active_children.len(),
                active_children.join(", ")
            )));
        }
        let pos = self
            .wallets
            .iter()
            .position(|w| w.name == name)
            .ok_or_else(|| ZecliError::NotFound(format!("wallet '{name}' does not exist")))?;
        let removed = self.wallets.remove(pos);
        if removed.is_default && !self.wallets.is_empty() {
            self.wallets[0].is_default = true;
        }
        Ok(removed)
    }
}
