use crate::error::{Result, ZecliError};
use rusqlite::Connection;

/// Idempotently initialize `ext_zecli_*` extension tables inside the encrypted wallet DB.
pub fn init_extension_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS ext_zecli_meta (
            key TEXT PRIMARY KEY NOT NULL,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ext_zecli_policy (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            max_tx_zatoshis INTEGER,
            max_24h_zatoshis INTEGER,
            allow_destinations_json TEXT NOT NULL DEFAULT '[]',
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ext_zecli_spend_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            txid TEXT NOT NULL,
            amount_zatoshis INTEGER NOT NULL,
            destination TEXT NOT NULL,
            kind TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_ext_zecli_spend_log_created_at
            ON ext_zecli_spend_log (created_at);

        CREATE TABLE IF NOT EXISTS ext_zecli_swaps (
            deposit_address TEXT PRIMARY KEY NOT NULL,
            txid TEXT NOT NULL,
            provider TEXT NOT NULL,
            swap_type TEXT NOT NULL,
            amount_in_zatoshis INTEGER NOT NULL,
            destination_asset TEXT NOT NULL,
            destination_address TEXT NOT NULL,
            expected_amount_out TEXT NOT NULL,
            refund_address TEXT NOT NULL,
            deadline_iso TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        "#,
    )
    .map_err(|e| ZecliError::Storage(format!("failed to initialize ext_zecli_* tables: {e}")))
}
