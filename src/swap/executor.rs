use crate::config::WalletNetwork;
use crate::error::{Result, ZecliError};
use crate::output::{format_zatoshis, parse_zec_to_zatoshis};
use crate::send::broadcast::broadcast_and_record_spend;
use crate::send::builder::{
    SendAmount, SendPlanInput, ZIP317_MIN_FEE_ZATOSHIS, build_send_preview,
};
use crate::swap::near_intents::{decimal_to_atomic_string, resolve_token};
use crate::swap::{SwapProvider, SwapQuoteRequest, SwapStatusResponse, SwapType};
use crate::sync::lwd::LwdClient;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{Connection, params};
use serde::Serialize;
use std::time::{Duration, Instant};

pub const PRE_BROADCAST_MIN_EXPIRY_SECS: i64 = 30;

#[derive(Debug, Clone)]
pub struct OutboundSwapInput {
    pub wallet_name: String,
    pub network: WalletNetwork,
    pub allow_non_mainnet_mock: bool,
    pub to_asset: String,
    pub destination_address: String,
    pub amount_zec: Option<String>,
    pub amount_out: Option<String>,
    pub max_zec: Option<String>,
    pub slippage_bps: u32,
    pub min_expiry_secs: u64,
    pub dry_run: bool,
    pub wait: bool,
    pub wait_timeout_secs: u64,
    pub poll_interval: Duration,
    pub refund_address: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutboundSwapResult {
    pub provider: &'static str,
    pub dry_run: bool,
    pub swap_type: SwapType,
    pub destination_asset: String,
    pub destination_address: String,
    pub deposit_address: Option<String>,
    pub refund_address: String,
    pub amount_in_zatoshis: u64,
    pub amount_in_zec: String,
    pub fee_zatoshis: u64,
    pub fee_zec: String,
    pub expected_amount_out_atomic: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_amount_out_formatted: Option<String>,
    pub deadline_iso: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Verify quote deadline leaves at least `min_remaining_secs` before expiry.
pub fn verify_quote_expiry_margin(
    deadline_iso: &str,
    now: DateTime<Utc>,
    min_remaining_secs: i64,
) -> Result<i64> {
    let deadline = DateTime::parse_from_rfc3339(deadline_iso)
        .map_err(|e| {
            ZecliError::Network(format!(
                "invalid Near Intents quote deadline '{deadline_iso}': {e}"
            ))
        })?
        .with_timezone(&Utc);
    let remaining = (deadline - now).num_seconds();
    if remaining < min_remaining_secs {
        return Err(ZecliError::Network(format!(
            "Near Intents quote expires in {remaining}s, below safety margin of {min_remaining_secs}s; aborting before signing"
        )));
    }
    Ok(remaining)
}

/// Execute a full outbound Near Intents swap (dry-run preview or live broadcast + tracking).
#[allow(clippy::too_many_arguments)]
pub async fn execute_outbound_swap<FBuild>(
    provider: &dyn SwapProvider,
    lwd: &mut dyn LwdClient,
    conn: &Connection,
    input: &OutboundSwapInput,
    spendable_zat: u64,
    reported_tip: u64,
    min_target_height: u32,
    build_signed_tx: FBuild,
) -> Result<OutboundSwapResult>
where
    FBuild: FnOnce(&str, u64, u32) -> Result<(String, Vec<u8>)>,
{
    // Mainnet-only guard for Near Intents 1Click unless targeting an explicit local mock server.
    if input.network != WalletNetwork::Main && !input.allow_non_mainnet_mock {
        return Err(ZecliError::Usage(format!(
            "Near Intents 1Click operates on mainnet only (wallet '{}' is bound to {}); pass --1click-url for local mock testing",
            input.wallet_name,
            input.network.as_str()
        )));
    }

    let tokens = provider.list_tokens().await?;
    let origin_zec = tokens
        .iter()
        .find(|t| t.symbol.eq_ignore_ascii_case("ZEC") && t.blockchain.eq_ignore_ascii_case("zec"))
        .or_else(|| tokens.iter().find(|t| t.symbol.eq_ignore_ascii_case("ZEC")))
        .ok_or_else(|| {
            ZecliError::Network("Near Intents token list did not include ZEC origin asset".into())
        })?;
    let dest_token = resolve_token(&tokens, &input.to_asset)?;

    let (swap_type, amount_atomic, requested_in_zat, requested_out_atomic) =
        match (&input.amount_zec, &input.amount_out) {
            (Some(zec_str), None) => {
                let zat = parse_zec_to_zatoshis(zec_str)?;
                if zat == 0 {
                    return Err(ZecliError::Usage(
                        "swap ZEC amount must be greater than zero".into(),
                    ));
                }
                (SwapType::ExactInput, zat.to_string(), Some(zat), None)
            }
            (None, Some(out_str)) => {
                let atomic = decimal_to_atomic_string(out_str, dest_token.decimals)?;
                let atomic_u128: u128 = atomic.parse().map_err(|_| {
                    ZecliError::Usage("destination atomic amount overflows u128".into())
                })?;
                (SwapType::ExactOutput, atomic, None, Some(atomic_u128))
            }
            _ => {
                return Err(ZecliError::Usage(
                    "specify exactly one of --amount-zec or --amount-out".into(),
                ));
            }
        };

    let deadline_iso = (Utc::now() + ChronoDuration::minutes(30)).to_rfc3339();
    let quote = provider
        .request_quote(SwapQuoteRequest {
            dry: input.dry_run,
            swap_type,
            slippage_tolerance_bps: input.slippage_bps,
            origin_asset: origin_zec.asset_id.clone(),
            destination_asset: dest_token.asset_id.clone(),
            amount_atomic,
            recipient: input.destination_address.clone(),
            refund_to: input.refund_address.clone(),
            deadline_iso,
        })
        .await?;

    // Strict quote amount validation against user intent to prevent malicious/compromised
    // quote responses from draining the wallet or under-delivering output (CWE-20).
    if let Some(expected_in) = requested_in_zat
        && quote.amount_in_zatoshis != expected_in
    {
        return Err(ZecliError::Network(format!(
            "Near Intents quote amountIn ({} zat) does not match requested EXACT_INPUT ({expected_in} zat); aborting before signing",
            quote.amount_in_zatoshis
        )));
    }
    if let Some(expected_out) = requested_out_atomic {
        let quoted_out: u128 = quote.amount_out_atomic.parse().map_err(|_| {
            ZecliError::Network(format!(
                "Near Intents quote returned invalid atomic amountOut '{}'",
                quote.amount_out_atomic
            ))
        })?;
        // Allow at most slippage_bps downward tolerance on output floor.
        let bps_keep = 10_000u128.saturating_sub(u128::from(input.slippage_bps.min(10_000)));
        let min_acceptable_out = expected_out.saturating_mul(bps_keep) / 10_000u128;
        if quoted_out < min_acceptable_out {
            return Err(ZecliError::Network(format!(
                "Near Intents quote amountOut ({quoted_out}) is below requested EXACT_OUTPUT floor ({min_acceptable_out}); aborting before signing"
            )));
        }
    }

    // Check optional --max-zec slippage ceiling before signing.
    if let Some(ref max_zec_str) = input.max_zec {
        let max_zat = parse_zec_to_zatoshis(max_zec_str)?;
        if quote.amount_in_zatoshis > max_zat {
            return Err(ZecliError::Policy {
                rule: "max_zec".into(),
                limit: format!("{} ZEC", format_zatoshis(max_zat)),
                attempted: format!(
                    "{} ZEC (quoted input)",
                    format_zatoshis(quote.amount_in_zatoshis)
                ),
            });
        }
    }

    // Check quote expiry margin BEFORE constructing proof / signing.
    if !input.dry_run {
        verify_quote_expiry_margin(
            &quote.deadline_iso,
            Utc::now(),
            i64::try_from(input.min_expiry_secs).unwrap_or(180),
        )?;
    }

    let policy_dest_label = format!(
        "{}:{}:{}",
        dest_token.blockchain, dest_token.symbol, input.destination_address
    );

    let deposit_for_validation = quote
        .deposit_address
        .clone()
        .unwrap_or_else(|| input.refund_address.clone());

    let send_plan = SendPlanInput {
        wallet_name: input.wallet_name.clone(),
        network: input.network,
        recipient: deposit_for_validation.clone(),
        amount: SendAmount::Exact(quote.amount_in_zatoshis),
        memo: None,
        dry_run: input.dry_run,
        policy_destination_override: Some(policy_dest_label.clone()),
    };

    let preview = build_send_preview(
        conn,
        &send_plan,
        spendable_zat,
        reported_tip,
        min_target_height,
        ZIP317_MIN_FEE_ZATOSHIS,
    )?;

    if input.dry_run {
        return Ok(OutboundSwapResult {
            provider: provider.provider_name(),
            dry_run: true,
            swap_type,
            destination_asset: format!("{}:{}", dest_token.blockchain, dest_token.symbol),
            destination_address: input.destination_address.clone(),
            deposit_address: quote.deposit_address,
            refund_address: input.refund_address.clone(),
            amount_in_zatoshis: quote.amount_in_zatoshis,
            amount_in_zec: format_zatoshis(quote.amount_in_zatoshis),
            fee_zatoshis: preview.fee_zat,
            fee_zec: preview.fee_zec,
            expected_amount_out_atomic: quote.amount_out_atomic,
            expected_amount_out_formatted: quote.amount_out_formatted,
            deadline_iso: quote.deadline_iso,
            txid: None,
            status: "DRY_RUN".into(),
            destination_tx_hash: None,
            warning: None,
        });
    }

    let deposit_address = quote.deposit_address.ok_or_else(|| {
        ZecliError::Network("Near Intents live quote did not include a depositAddress".into())
    })?;

    // Build and sign shielded Orchard transaction to the fresh one-time deposit address.
    let (txid, raw_tx_bytes) = build_signed_tx(
        &deposit_address,
        quote.amount_in_zatoshis,
        preview.expiry_height,
    )?;

    // Re-check quote expiry right before broadcast (covers slow Orchard proving).
    verify_quote_expiry_margin(
        &quote.deadline_iso,
        Utc::now(),
        PRE_BROADCAST_MIN_EXPIRY_SECS,
    )?;

    let broadcast = broadcast_and_record_spend(
        lwd,
        conn,
        &preview,
        txid,
        raw_tx_bytes,
        &policy_dest_label,
        "swap",
    )
    .await?;

    let now_ts = Utc::now().timestamp();
    let dest_label = format!("{}:{}", dest_token.blockchain, dest_token.symbol);
    record_swap_row(
        conn,
        &deposit_address,
        &broadcast.txid,
        provider.provider_name(),
        swap_type,
        quote.amount_in_zatoshis,
        &dest_label,
        &input.destination_address,
        &quote.amount_out_atomic,
        &input.refund_address,
        &quote.deadline_iso,
        "SUBMITTED",
        now_ts,
    )?;

    // Best-effort /v0/deposit/submit notification: a transient HTTP failure AFTER ZEC broadcast
    // must NEVER mask the committed on-chain spend.
    let warning = match provider
        .submit_deposit_tx(&deposit_address, &broadcast.txid)
        .await
    {
        Ok(()) => None,
        Err(e) => Some(format!(
            "Zcash tx {} already broadcast, but Near Intents /v0/deposit/submit notification failed ({e}); solvers still detect on-chain deposits automatically",
            broadcast.txid
        )),
    };

    let (final_status, dest_tx_hash) = if input.wait {
        let polled = poll_swap_until_terminal(
            provider,
            conn,
            &deposit_address,
            &broadcast.txid,
            Duration::from_secs(input.wait_timeout_secs),
            input.poll_interval,
        )
        .await?;
        (polled.status, polled.destination_tx_hash)
    } else {
        ("SUBMITTED".to_string(), None)
    };

    Ok(OutboundSwapResult {
        provider: provider.provider_name(),
        dry_run: false,
        swap_type,
        destination_asset: dest_label,
        destination_address: input.destination_address.clone(),
        deposit_address: Some(deposit_address),
        refund_address: input.refund_address.clone(),
        amount_in_zatoshis: quote.amount_in_zatoshis,
        amount_in_zec: format_zatoshis(quote.amount_in_zatoshis),
        fee_zatoshis: preview.fee_zat,
        fee_zec: preview.fee_zec,
        expected_amount_out_atomic: quote.amount_out_atomic,
        expected_amount_out_formatted: quote.amount_out_formatted,
        deadline_iso: quote.deadline_iso,
        txid: Some(broadcast.txid),
        status: final_status,
        destination_tx_hash: dest_tx_hash,
        warning,
    })
}

async fn poll_swap_until_terminal(
    provider: &dyn SwapProvider,
    conn: &Connection,
    deposit_address: &str,
    committed_txid: &str,
    timeout: Duration,
    interval: Duration,
) -> Result<SwapStatusResponse> {
    let deadline = Instant::now() + timeout;
    let mut last_status = "SUBMITTED".to_string();
    loop {
        match provider.get_status(deposit_address).await {
            Ok(st) => {
                last_status = st.status.clone();
                update_swap_status(conn, deposit_address, &st.status)?;
                match st.status.as_str() {
                    "SUCCESS" => return Ok(st),
                    "REFUNDED" | "FAILED" | "EXPIRED" => {
                        return Err(ZecliError::Network(format!(
                            "Near Intents swap (txid: {committed_txid}, deposit: {deposit_address}) ended in terminal state '{}' (refunded: {:?})",
                            st.status, st.refunded_amount
                        )));
                    }
                    _ => {}
                }
            }
            Err(_) => {
                // Retry transient /v0/status network errors until timeout without losing committed txid.
            }
        }
        if Instant::now() >= deadline {
            return Err(ZecliError::Network(format!(
                "timed out waiting for Near Intents swap (txid: {committed_txid}, deposit: {deposit_address}, last status: '{last_status}')"
            )));
        }
        tokio::time::sleep(interval).await;
    }
}

#[allow(clippy::too_many_arguments)]
fn record_swap_row(
    conn: &Connection,
    deposit_address: &str,
    txid: &str,
    provider: &str,
    swap_type: SwapType,
    amount_in_zatoshis: u64,
    destination_asset: &str,
    destination_address: &str,
    expected_amount_out: &str,
    refund_address: &str,
    deadline_iso: &str,
    status: &str,
    now_ts: i64,
) -> Result<()> {
    let swap_type_str = match swap_type {
        SwapType::ExactInput => "EXACT_INPUT",
        SwapType::ExactOutput => "EXACT_OUTPUT",
    };
    let amt_i64 = i64::try_from(amount_in_zatoshis)
        .map_err(|_| ZecliError::Storage("swap amount exceeds i64".into()))?;
    conn.execute(
        r#"
        INSERT OR REPLACE INTO ext_zecli_swaps (
            deposit_address, txid, provider, swap_type, amount_in_zatoshis,
            destination_asset, destination_address, expected_amount_out,
            refund_address, deadline_iso, status, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        "#,
        params![
            deposit_address,
            txid,
            provider,
            swap_type_str,
            amt_i64,
            destination_asset,
            destination_address,
            expected_amount_out,
            refund_address,
            deadline_iso,
            status,
            now_ts,
            now_ts,
        ],
    )
    .map_err(|e| ZecliError::Storage(format!("failed to persist swap record: {e}")))?;
    Ok(())
}

fn update_swap_status(conn: &Connection, deposit_address: &str, status: &str) -> Result<()> {
    conn.execute(
        "UPDATE ext_zecli_swaps SET status = ?1, updated_at = ?2 WHERE deposit_address = ?3",
        params![status, Utc::now().timestamp(), deposit_address],
    )
    .map_err(|e| ZecliError::Storage(format!("failed to update swap status: {e}")))?;
    Ok(())
}
