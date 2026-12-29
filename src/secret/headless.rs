use crate::error::{Result, ZecliError};
use crate::fs_security::reject_if_symlink;
use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const ENV_PASSWORD: &str = "ZECLI_PASSWORD";

pub struct CredentialInputs {
    pub password_file: Option<PathBuf>,
    pub password_stdin: bool,
    pub env_password: Option<Zeroizing<String>>,
    pub is_tty: bool,
    cached: Mutex<Option<Zeroizing<String>>>,
}

impl std::fmt::Debug for CredentialInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialInputs")
            .field("password_file", &self.password_file)
            .field("password_stdin", &self.password_stdin)
            .field(
                "env_password",
                &self.env_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("is_tty", &self.is_tty)
            .finish()
    }
}

impl Clone for CredentialInputs {
    fn clone(&self) -> Self {
        let cached_val = self.cached.lock().ok().and_then(|g| g.clone());
        Self {
            password_file: self.password_file.clone(),
            password_stdin: self.password_stdin,
            env_password: self.env_password.clone(),
            is_tty: self.is_tty,
            cached: Mutex::new(cached_val),
        }
    }
}

impl CredentialInputs {
    pub fn new(
        password_file: Option<PathBuf>,
        password_stdin: bool,
        env_password: Option<String>,
        is_tty: bool,
    ) -> Self {
        Self {
            password_file,
            password_stdin,
            env_password: env_password.map(Zeroizing::new),
            is_tty,
            cached: Mutex::new(None),
        }
    }

    pub fn from_cli(password_file: Option<PathBuf>, password_stdin: bool) -> Self {
        let env_password = std::env::var(ENV_PASSWORD).ok().filter(|v| !v.is_empty());
        Self::new(
            password_file,
            password_stdin,
            env_password,
            std::io::stdin().is_terminal(),
        )
    }
}

/// Resolve a vault passphrase according to documented precedence:
/// 1. --password-file
/// 2. --password-stdin (cached per invocation so multi-wallet ops like rename / sync --all never re-read EOF)
/// 3. ZECLI_PASSWORD
/// 4. Interactive hidden TTY prompt (when stdin is a TTY)
///
/// Never hangs in non-TTY scripts or AI agents; fails closed with ExitCode::Auth.
pub fn resolve_passphrase_from<R: BufRead>(
    inputs: &CredentialInputs,
    stdin: &mut R,
) -> Result<Zeroizing<String>> {
    if let Ok(guard) = inputs.cached.lock()
        && let Some(ref cached) = *guard
    {
        return Ok(cached.clone());
    }

    let resolved = if let Some(ref path) = inputs.password_file {
        reject_if_symlink(path)?;
        let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to read password file '{}': {e}",
                path.display()
            ))
        })?);
        let first_line = raw
            .lines()
            .next()
            .unwrap_or("")
            .trim_end_matches(&['\r', '\n'][..]);
        if first_line.is_empty() {
            return Err(ZecliError::Auth(format!(
                "password file '{}' is empty",
                path.display()
            )));
        }
        Zeroizing::new(first_line.to_string())
    } else if inputs.password_stdin {
        let mut line = Zeroizing::new(String::with_capacity(256));
        stdin
            .read_line(&mut line)
            .map_err(|e| ZecliError::Auth(format!("failed to read passphrase from stdin: {e}")))?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Err(ZecliError::Auth(
                "passphrase received on stdin was empty".into(),
            ));
        }
        Zeroizing::new(trimmed.to_string())
    } else if let Some(ref env_pw) = inputs.env_password {
        if env_pw.is_empty() {
            return Err(ZecliError::Auth("ZECLI_PASSWORD is empty".into()));
        }
        env_pw.clone()
    } else if inputs.is_tty {
        let pw = rpassword::prompt_password("Vault passphrase: ").map_err(|e| {
            ZecliError::Auth(format!("failed to read interactive vault passphrase: {e}"))
        })?;
        if pw.is_empty() {
            return Err(ZecliError::Auth("vault passphrase cannot be empty".into()));
        }
        Zeroizing::new(pw)
    } else {
        return Err(ZecliError::Auth(
            "no credential available in non-interactive mode; pass --password-file, --password-stdin, or set ZECLI_PASSWORD".into(),
        ));
    };

    if let Ok(mut guard) = inputs.cached.lock() {
        *guard = Some(resolved.clone());
    }
    Ok(resolved)
}

pub fn resolve_passphrase(inputs: &CredentialInputs) -> Result<Zeroizing<String>> {
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    resolve_passphrase_from(inputs, &mut locked)
}
