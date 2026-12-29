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
            updated_at INTEGER NOT NULL,
            direction TEXT NOT NULL DEFAULT 'outbound',
            origin_asset TEXT NOT NULL DEFAULT 'zec:ZEC',
            amount_in_atomic TEXT NOT NULL DEFAULT '',
            expected_amount_out_zatoshis INTEGER
        );
        "#,
    )
    .map_err(|e| ZecliError::Storage(format!("failed to initialize ext_zecli_* tables: {e}")))?;

    // Idempotent column migrations for v0.1 wallet databases upgrading to bidirectional swaps.
    let mut existing_cols = Vec::new();
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info(ext_zecli_swaps)")
            .map_err(|e| {
                ZecliError::Storage(format!("failed to inspect ext_zecli_swaps schema: {e}"))
            })?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| {
                ZecliError::Storage(format!("failed to read ext_zecli_swaps columns: {e}"))
            })?;
        for col in rows {
            existing_cols.push(col.map_err(|e| {
                ZecliError::Storage(format!("failed to decode ext_zecli_swaps column: {e}"))
            })?);
        }
    }

    let migrations: &[(&str, &str)] = &[
        (
            "direction",
            "ALTER TABLE ext_zecli_swaps ADD COLUMN direction TEXT NOT NULL DEFAULT 'outbound'",
        ),
        (
            "origin_asset",
            "ALTER TABLE ext_zecli_swaps ADD COLUMN origin_asset TEXT NOT NULL DEFAULT 'zec:ZEC'",
        ),
        (
            "amount_in_atomic",
            "ALTER TABLE ext_zecli_swaps ADD COLUMN amount_in_atomic TEXT NOT NULL DEFAULT ''",
        ),
        (
            "expected_amount_out_zatoshis",
            "ALTER TABLE ext_zecli_swaps ADD COLUMN expected_amount_out_zatoshis INTEGER",
        ),
    ];
    for (col_name, ddl) in migrations {
        if !existing_cols.iter().any(|c| c == col_name) {
            conn.execute(ddl, []).map_err(|e| {
                ZecliError::Storage(format!(
                    "failed to migrate ext_zecli_swaps column '{col_name}': {e}"
                ))
            })?;
        }
    }

    Ok(())
}
