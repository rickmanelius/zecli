use crate::error::{Result, ZecliError};
use rusqlite::{Connection, params};

pub const ROLLING_WINDOW_SECS: i64 = 86_400;

/// Sum committed outbound spends within the rolling 24-hour window using checked integer addition.
pub fn rolling_24h_spend_zatoshis(conn: &Connection, now_ts: i64) -> Result<u64> {
    let cutoff = now_ts.saturating_sub(ROLLING_WINDOW_SECS);
    let mut stmt = conn
        .prepare("SELECT amount_zatoshis FROM ext_zecli_spend_log WHERE created_at > ?1")
        .map_err(|e| ZecliError::Storage(format!("failed to query spend ledger: {e}")))?;
    let rows = stmt
        .query_map(params![cutoff], |row| row.get::<_, i64>(0))
        .map_err(|e| ZecliError::Storage(format!("failed to iterate spend ledger: {e}")))?;

    let mut total: u64 = 0;
    for row in rows {
        let amt = row.map_err(|e| ZecliError::Storage(format!("spend ledger read error: {e}")))?;
        let amt_u64 = u64::try_from(amt)
            .map_err(|_| ZecliError::Storage("negative spend ledger amount encountered".into()))?;
        total = total
            .checked_add(amt_u64)
            .ok_or_else(|| ZecliError::Storage("rolling 24h spend ledger sum overflow".into()))?;
    }
    Ok(total)
}

/// Record a committed outbound send or swap in the encrypted rolling spend ledger.
pub fn record_spend(
    conn: &Connection,
    txid: &str,
    amount_zatoshis: u64,
    destination: &str,
    kind: &str,
    created_at: i64,
) -> Result<()> {
    let amt_i64 = i64::try_from(amount_zatoshis)
        .map_err(|_| ZecliError::Storage("spend amount exceeds i64 zatoshis".into()))?;
    conn.execute(
        "INSERT INTO ext_zecli_spend_log (txid, amount_zatoshis, destination, kind, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![txid, amt_i64, destination, kind, created_at],
    )
    .map_err(|e| ZecliError::Storage(format!("failed to insert spend ledger entry: {e}")))?;
    Ok(())
}
