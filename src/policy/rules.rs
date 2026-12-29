use crate::error::{Result, ZecliError};
use crate::output::format_zatoshis;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletPolicy {
    pub max_tx_zatoshis: Option<u64>,
    pub max_24h_zatoshis: Option<u64>,
    pub allow_destinations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
}

impl WalletPolicy {
    pub fn is_empty(&self) -> bool {
        self.max_tx_zatoshis.is_none()
            && self.max_24h_zatoshis.is_none()
            && self.allow_destinations.is_empty()
    }
}

/// Evaluate a proposed outbound spend (direct ZEC send or Near Intents swap) against soft policy caps
/// using exact checked integer zatoshi arithmetic.
pub fn evaluate_policy(
    policy: &WalletPolicy,
    recent_24h_zatoshis: u64,
    attempted_zatoshis: u64,
    destination: &str,
) -> Result<()> {
    if let Some(max_tx) = policy.max_tx_zatoshis
        && attempted_zatoshis > max_tx
    {
        return Err(ZecliError::Policy {
            rule: "max_tx_zec".into(),
            limit: format!("{} ZEC", format_zatoshis(max_tx)),
            attempted: format!("{} ZEC", format_zatoshis(attempted_zatoshis)),
        });
    }

    if let Some(max_24h) = policy.max_24h_zatoshis {
        let projected = recent_24h_zatoshis
            .checked_add(attempted_zatoshis)
            .ok_or_else(|| ZecliError::Policy {
                rule: "max_24h_zec".into(),
                limit: format!("{} ZEC", format_zatoshis(max_24h)),
                attempted: "overflow".into(),
            })?;
        if projected > max_24h {
            return Err(ZecliError::Policy {
                rule: "max_24h_zec".into(),
                limit: format!("{} ZEC", format_zatoshis(max_24h)),
                attempted: format!("{} ZEC (rolling 24h projected)", format_zatoshis(projected)),
            });
        }
    }

    if !policy.allow_destinations.is_empty() {
        let allowed = policy
            .allow_destinations
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(destination.trim()));
        if !allowed {
            return Err(ZecliError::Policy {
                rule: "allow_destinations".into(),
                limit: format!("{} allowed destination(s)", policy.allow_destinations.len()),
                attempted: destination.to_string(),
            });
        }
    }

    Ok(())
}

pub fn load_policy(conn: &Connection) -> Result<WalletPolicy> {
    let row: Option<(Option<i64>, Option<i64>, String, i64)> = conn
        .query_row(
            "SELECT max_tx_zatoshis, max_24h_zatoshis, allow_destinations_json, updated_at FROM ext_zecli_policy WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| ZecliError::Storage(format!("failed to read wallet policy: {e}")))?;

    let Some((max_tx, max_24h, allow_json, updated_at)) = row else {
        return Ok(WalletPolicy::default());
    };

    let allow_destinations: Vec<String> = serde_json::from_str(&allow_json)
        .map_err(|e| ZecliError::Storage(format!("corrupted policy allowlist JSON: {e}")))?;

    Ok(WalletPolicy {
        max_tx_zatoshis: max_tx.map(|v| u64::try_from(v).unwrap_or(0)),
        max_24h_zatoshis: max_24h.map(|v| u64::try_from(v).unwrap_or(0)),
        allow_destinations,
        updated_at: Some(updated_at),
    })
}

pub fn save_policy(conn: &Connection, policy: &WalletPolicy) -> Result<WalletPolicy> {
    let now = Utc::now().timestamp();
    let max_tx = policy
        .max_tx_zatoshis
        .map(|v| {
            i64::try_from(v)
                .map_err(|_| ZecliError::Usage("max_tx_zec exceeds i64 zatoshis".into()))
        })
        .transpose()?;
    let max_24h = policy
        .max_24h_zatoshis
        .map(|v| {
            i64::try_from(v)
                .map_err(|_| ZecliError::Usage("max_24h_zec exceeds i64 zatoshis".into()))
        })
        .transpose()?;
    let allow_json = serde_json::to_string(&policy.allow_destinations)
        .map_err(|e| ZecliError::Storage(format!("failed to encode allowlist: {e}")))?;

    conn.execute(
        r#"
        INSERT INTO ext_zecli_policy (id, max_tx_zatoshis, max_24h_zatoshis, allow_destinations_json, updated_at)
        VALUES (1, ?1, ?2, ?3, ?4)
        ON CONFLICT(id) DO UPDATE SET
            max_tx_zatoshis = excluded.max_tx_zatoshis,
            max_24h_zatoshis = excluded.max_24h_zatoshis,
            allow_destinations_json = excluded.allow_destinations_json,
            updated_at = excluded.updated_at
        "#,
        params![max_tx, max_24h, allow_json, now],
    )
    .map_err(|e| ZecliError::Storage(format!("failed to save wallet policy: {e}")))?;

    let mut saved = policy.clone();
    saved.updated_at = Some(now);
    Ok(saved)
}

pub fn clear_policy(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM ext_zecli_policy WHERE id = 1", [])
        .map_err(|e| ZecliError::Storage(format!("failed to clear wallet policy: {e}")))?;
    Ok(())
}
