use crate::error::{Result, ZecliError};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_VERSION: u8 = 1;
const KDF_NONE: &str = "none";
const KDF_ARGON2ID: &str = "argon2id";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WalletSecrets {
    mnemonic: String,
    db_key: [u8; 32],
    birthday_height: u32,
    watch_only: bool,
}

impl std::fmt::Debug for WalletSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletSecrets")
            .field("mnemonic", &"[REDACTED]")
            .field("db_key", &"[REDACTED]")
            .field("birthday_height", &self.birthday_height)
            .field("watch_only", &self.watch_only)
            .finish()
    }
}

impl WalletSecrets {
    pub fn new(mnemonic: String, db_key: [u8; 32], birthday_height: u32) -> Self {
        Self {
            mnemonic,
            db_key,
            birthday_height,
            watch_only: false,
        }
    }

    pub fn new_watch_only(db_key: [u8; 32], birthday_height: u32) -> Self {
        Self {
            mnemonic: String::new(),
            db_key,
            birthday_height,
            watch_only: true,
        }
    }

    pub fn mnemonic(&self) -> &str {
        &self.mnemonic
    }

    pub fn is_watch_only(&self) -> bool {
        self.watch_only
    }

    pub fn spending_mnemonic(&self, wallet_name: &str) -> Result<&str> {
        if self.watch_only || self.mnemonic.trim().is_empty() {
            return Err(ZecliError::Usage(format!(
                "wallet '{wallet_name}' is watch-only (UFVK-only) and has no spending authority"
            )));
        }
        Ok(&self.mnemonic)
    }

    pub fn db_key(&self) -> &[u8; 32] {
        &self.db_key
    }

    pub fn db_key_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.db_key))
    }

    pub fn birthday_height(&self) -> u32 {
        self.birthday_height
    }
}

#[derive(Serialize, Deserialize)]
struct PlaintextPayload {
    #[serde(default)]
    mnemonic: String,
    db_key_hex: String,
    birthday_height: u32,
    #[serde(default)]
    watch_only: bool,
}

impl Drop for PlaintextPayload {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
        self.db_key_hex.zeroize();
        self.birthday_height.zeroize();
        self.watch_only.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u8,
    pub kdf: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn generate_random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut key)
        .expect("OS CSPRNG unavailable");
    key
}

fn aad_for_wallet(wallet_name: &str) -> String {
    format!("zecli-vault-v{VAULT_VERSION}:{wallet_name}")
}

fn derive_argon2id_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    // 64 MiB memory, 3 iterations, 1 lane (OWASP-aligned Argon2id)
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| ZecliError::Auth(format!("invalid argon2id parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| ZecliError::Auth(format!("key derivation failed: {e}")))?;
    Ok(out)
}

fn encrypt_payload(
    wallet_name: &str,
    secrets: &WalletSecrets,
    key: &[u8; 32],
    kdf: &str,
    salt: &[u8],
) -> Result<VaultFile> {
    let payload_obj = PlaintextPayload {
        mnemonic: secrets.mnemonic.clone(),
        db_key_hex: hex::encode(secrets.db_key),
        birthday_height: secrets.birthday_height,
        watch_only: secrets.watch_only,
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload_obj)
            .map_err(|e| ZecliError::Storage(format!("failed to serialize vault payload: {e}")))?,
    );

    let mut nonce_bytes = [0u8; NONCE_LEN];
    SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|_| ZecliError::Auth("OS CSPRNG unavailable".into()))?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = aad_for_wallet(wallet_name);

    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| ZecliError::Auth("vault encryption failed".into()))?;

    Ok(VaultFile {
        version: VAULT_VERSION,
        kdf: kdf.to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

fn decrypt_payload(wallet_name: &str, vault: &VaultFile, key: &[u8; 32]) -> Result<WalletSecrets> {
    if vault.version != VAULT_VERSION {
        return Err(ZecliError::Auth(format!(
            "unsupported vault version {}",
            vault.version
        )));
    }
    let nonce_vec = B64
        .decode(&vault.nonce_b64)
        .map_err(|_| ZecliError::Auth("malformed vault nonce".into()))?;
    if nonce_vec.len() != NONCE_LEN {
        return Err(ZecliError::Auth("invalid vault nonce length".into()));
    }
    let ciphertext = B64
        .decode(&vault.ciphertext_b64)
        .map_err(|_| ZecliError::Auth("malformed vault ciphertext".into()))?;

    let aad = aad_for_wallet(wallet_name);
    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_vec),
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                ZecliError::Auth(
                    "vault decryption failed: invalid credential or tampered vault".into(),
                )
            })?,
    );

    let payload_obj: PlaintextPayload = serde_json::from_slice(plaintext.as_slice())
        .map_err(|_| ZecliError::Auth("corrupted decrypted vault payload".into()))?;
    let db_key_vec = Zeroizing::new(
        hex::decode(&payload_obj.db_key_hex)
            .map_err(|_| ZecliError::Auth("corrupted database key in vault".into()))?,
    );
    if db_key_vec.len() != 32 {
        return Err(ZecliError::Auth(
            "invalid database key length in vault".into(),
        ));
    }
    let mut db_key = [0u8; 32];
    db_key.copy_from_slice(&db_key_vec);

    if payload_obj.watch_only {
        Ok(WalletSecrets::new_watch_only(
            db_key,
            payload_obj.birthday_height,
        ))
    } else {
        Ok(WalletSecrets::new(
            payload_obj.mnemonic.clone(),
            db_key,
            payload_obj.birthday_height,
        ))
    }
}

pub fn seal_with_key(
    wallet_name: &str,
    secrets: &WalletSecrets,
    key: &[u8; 32],
) -> Result<VaultFile> {
    encrypt_payload(wallet_name, secrets, key, KDF_NONE, &[])
}

pub fn open_with_key(
    wallet_name: &str,
    vault: &VaultFile,
    key: &[u8; 32],
) -> Result<WalletSecrets> {
    if vault.kdf != KDF_NONE {
        return Err(ZecliError::Auth(format!(
            "vault expects '{}' authentication, not direct wrapping key",
            vault.kdf
        )));
    }
    decrypt_payload(wallet_name, vault, key)
}

pub fn seal_with_passphrase(
    wallet_name: &str,
    secrets: &WalletSecrets,
    passphrase: &str,
) -> Result<VaultFile> {
    if passphrase.is_empty() {
        return Err(ZecliError::Auth("vault passphrase cannot be empty".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    SysRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| ZecliError::Auth("OS CSPRNG unavailable".into()))?;
    let key = derive_argon2id_key(passphrase, &salt)?;
    encrypt_payload(wallet_name, secrets, &key, KDF_ARGON2ID, &salt)
}

pub fn open_with_passphrase(
    wallet_name: &str,
    vault: &VaultFile,
    passphrase: &str,
) -> Result<WalletSecrets> {
    if vault.kdf != KDF_ARGON2ID {
        return Err(ZecliError::Auth(format!(
            "vault expects '{}' authentication, not passphrase",
            vault.kdf
        )));
    }
    let salt = B64
        .decode(&vault.salt_b64)
        .map_err(|_| ZecliError::Auth("malformed vault salt".into()))?;
    if salt.len() != SALT_LEN {
        return Err(ZecliError::Auth("invalid vault salt length".into()));
    }
    let key = derive_argon2id_key(passphrase, &salt)?;
    decrypt_payload(wallet_name, vault, &key)
}
