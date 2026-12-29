use crate::error::{Result, ZecliError};
use crate::output::format_zatoshis;
use crate::sanitize::sanitize_untrusted_text;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct TransactionSummary {
    pub txid: String,
    pub direction: String,
    pub amount_zat: u64,
    pub amount_zec: String,
    pub fee_zat: Option<u64>,
    pub mined_height: Option<u32>,
    pub memos: Vec<String>,
}

/// Read recent decrypted transactions from the encrypted wallet database with ANSI-sanitized memos.
pub fn list_transactions(conn: &Connection, limit: usize) -> Result<Vec<TransactionSummary>> {
    let limit_i64 = i64::try_from(limit).unwrap_or(100);
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
                txid,
                mined_height,
                account_balance_delta,
                fee_paid
            FROM v_transactions
            ORDER BY COALESCE(mined_height, 999999999) DESC, tx_index DESC
            LIMIT ?1
            "#,
        )
        .map_err(|e| ZecliError::Storage(format!("failed to query transaction history: {e}")))?;

    let rows = stmt
        .query_map(params![limit_i64], |r| {
            let txid_bytes: Vec<u8> = r.get(0)?;
            let mined_height: Option<u32> = r.get(1)?;
            let delta: i64 = r.get(2)?;
            let fee_paid: Option<i64> = r.get(3)?;
            Ok((txid_bytes, mined_height, delta, fee_paid))
        })
        .map_err(|e| {
            ZecliError::Storage(format!("failed to read transaction history rows: {e}"))
        })?;

    let mut out = Vec::new();
    for row in rows {
        let (txid_bytes, mined_height, delta, fee_paid) =
            row.map_err(|e| ZecliError::Storage(format!("history row error: {e}")))?;
        let txid_hex = encode_display_txid(&txid_bytes);
        let memos = load_sanitized_memos(conn, &txid_bytes)?;
        let direction = if delta < 0 { "sent" } else { "received" };
        let abs_zat = delta.unsigned_abs();
        out.push(TransactionSummary {
            txid: txid_hex,
            direction: direction.to_string(),
            amount_zat: abs_zat,
            amount_zec: format_zatoshis(abs_zat),
            fee_zat: fee_paid.and_then(|f| u64::try_from(f).ok()),
            mined_height,
            memos,
        });
    }
    Ok(out)
}

/// Inspect a single transaction by display-order hex txid.
pub fn get_transaction(conn: &Connection, txid_hex: &str) -> Result<TransactionSummary> {
    let raw_bytes = decode_display_txid(txid_hex)?;
    let row: Option<(Option<u32>, i64, Option<i64>)> = conn
        .query_row(
            r#"
            SELECT mined_height, account_balance_delta, fee_paid
            FROM v_transactions
            WHERE txid = ?1
            LIMIT 1
            "#,
            params![raw_bytes],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| ZecliError::Storage(format!("failed to inspect transaction: {e}")))?;

    let Some((mined_height, delta, fee_paid)) = row else {
        return Err(ZecliError::NotFound(format!(
            "transaction '{txid_hex}' not found in wallet"
        )));
    };

    let memos = load_sanitized_memos(conn, &raw_bytes)?;
    let direction = if delta < 0 { "sent" } else { "received" };
    let abs_zat = delta.unsigned_abs();
    Ok(TransactionSummary {
        txid: txid_hex.trim().to_lowercase(),
        direction: direction.to_string(),
        amount_zat: abs_zat,
        amount_zec: format_zatoshis(abs_zat),
        fee_zat: fee_paid.and_then(|f| u64::try_from(f).ok()),
        mined_height,
        memos,
    })
}

fn load_sanitized_memos(conn: &Connection, txid_bytes: &[u8]) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT memo
            FROM v_tx_outputs
            WHERE txid = ?1 AND memo IS NOT NULL
            "#,
        )
        .map_err(|e| ZecliError::Storage(format!("failed to query tx memos: {e}")))?;
    let rows = stmt
        .query_map(params![txid_bytes], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| ZecliError::Storage(format!("failed to iterate tx memos: {e}")))?;

    let mut memos = Vec::new();
    for row in rows {
        let bytes = row.map_err(|e| ZecliError::Storage(format!("memo row error: {e}")))?;
        if let Some(text) = decode_utf8_memo(&bytes) {
            memos.push(sanitize_untrusted_text(&text));
        }
    }
    Ok(memos)
}

/// Decode a Zcash 512-byte memo payload into UTF-8 text (ignoring empty 0xF6 memo markers).
pub fn decode_utf8_memo(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes[0] == 0xF6 {
        return None;
    }
    let pos = bytes.iter().rposition(|&b| b != 0)?;
    let trimmed = &bytes[..=pos];
    std::str::from_utf8(trimmed).ok().map(ToString::to_string)
}

fn encode_display_txid(internal_bytes: &[u8]) -> String {
    let mut rev = internal_bytes.to_vec();
    rev.reverse();
    hex::encode(rev)
}

fn decode_display_txid(display_hex: &str) -> Result<Vec<u8>> {
    let trimmed = display_hex.trim();
    if trimmed.len() != 64 {
        return Err(ZecliError::Usage(format!(
            "invalid txid '{trimmed}': expected 64 hex characters"
        )));
    }
    let mut bytes = hex::decode(trimmed)
        .map_err(|e| ZecliError::Usage(format!("invalid hex txid '{trimmed}': {e}")))?;
    bytes.reverse();
    Ok(bytes)
}
