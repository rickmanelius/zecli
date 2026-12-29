use crate::error::{Result, ZecliError};
use crate::fs_security::reject_if_symlink;
use serde::Serialize;
use std::io::{BufRead, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const ALT_SCREEN_ENTER: &str = "\x1b[?1049h\x1b[H\x1b[2J";
pub const ALT_SCREEN_EXIT: &str = "\x1b[?1049l";

#[derive(Clone, Serialize)]
pub struct RecoveryDetails {
    pub wallet: String,
    pub birthday_height: u32,
    pub phrase: String,
}

impl std::fmt::Debug for RecoveryDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryDetails")
            .field("wallet", &self.wallet)
            .field("birthday_height", &self.birthday_height)
            .field("phrase", &"[REDACTED]")
            .finish()
    }
}

/// Read a BIP-39 phrase into a pre-allocated zeroized buffer (512 bytes) to avoid
/// heap reallocations leaving unzeroized copies.
pub fn read_mnemonic_from_reader<R: BufRead>(reader: &mut R) -> Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(String::with_capacity(512));
    reader
        .read_line(&mut buf)
        .map_err(|e| ZecliError::Usage(format!("failed to read recovery phrase: {e}")))?;
    let cleaned = buf.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        return Err(ZecliError::Usage("recovery phrase cannot be empty".into()));
    }
    Ok(Zeroizing::new(cleaned))
}

/// Read a Unified Full Viewing Key (UFVK) from a reader into a pre-allocated zeroized buffer.
pub fn read_ufvk_from_reader<R: BufRead>(reader: &mut R) -> Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(String::with_capacity(1024));
    reader
        .read_line(&mut buf)
        .map_err(|e| ZecliError::Usage(format!("failed to read UFVK: {e}")))?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return Err(ZecliError::Usage("UFVK cannot be empty".into()));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Read a Unified Full Viewing Key (UFVK) from a non-symlinked file (first non-empty line).
pub fn read_ufvk_from_file(path: &Path) -> Result<Zeroizing<String>> {
    reject_if_symlink(path)?;
    let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
        ZecliError::Usage(format!(
            "failed to read UFVK file '{}': {e}",
            path.display()
        ))
    })?);
    let line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    if line.is_empty() {
        return Err(ZecliError::Usage(format!(
            "UFVK file '{}' is empty",
            path.display()
        )));
    }
    Ok(Zeroizing::new(line.to_string()))
}

/// Format numbered recovery words cleanly for display.
pub fn format_numbered_phrase(phrase: &str) -> String {
    phrase
        .split_whitespace()
        .enumerate()
        .map(|(idx, word)| format!("{:>2}. {word}", idx + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Display recovery phrase on interactive TTY inside the alternate screen buffer so
/// words never remain in terminal scrollback. Never copies to clipboard.
pub fn display_recovery_alternate_screen<W: Write, R: BufRead>(
    details: &RecoveryDetails,
    out: &mut W,
    input: &mut R,
) -> Result<()> {
    let numbered = format_numbered_phrase(&details.phrase);
    write!(
        out,
        "{ALT_SCREEN_ENTER}zecli recovery phrase for wallet '{}' (birthday: {})\n\n{}\n\nWrite these words down offline. Press Enter to clear screen and exit...",
        details.wallet, details.birthday_height, numbered
    )
    .and_then(|()| out.flush())
    .map_err(|e| ZecliError::Usage(format!("failed to write recovery screen: {e}")))?;

    let mut discard = String::new();
    let _ = input.read_line(&mut discard);

    write!(out, "{ALT_SCREEN_EXIT}")
        .and_then(|()| out.flush())
        .map_err(|e| ZecliError::Usage(format!("failed to exit alternate screen: {e}")))?;
    Ok(())
}
