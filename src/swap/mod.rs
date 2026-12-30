pub mod confidential;
pub mod executor;
pub mod near_intents;
pub mod registry;

use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SwapDirection {
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SwapType {
    ExactInput,
    ExactOutput,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapToken {
    #[serde(rename = "assetId")]
    pub asset_id: String,
    pub decimals: u8,
    pub blockchain: String,
    pub symbol: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwapQuoteRequest {
    pub dry: bool,
    pub swap_type: SwapType,
    pub slippage_tolerance_bps: u32,
    pub origin_asset: String,
    pub destination_asset: String,
    pub amount_atomic: String,
    pub recipient: String,
    pub refund_to: String,
    pub deadline_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapQuote {
    pub deposit_address: Option<String>,
    pub amount_in_atomic: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_in_formatted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_in_zatoshis: Option<u64>,
    pub amount_out_atomic: String,
    pub amount_out_formatted: Option<String>,
    pub deadline_iso: String,
    pub raw_time_estimate_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapStatusResponse {
    pub status: String,
    pub deposit_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_tx_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refunded_amount: Option<String>,
}

/// Decoupled cross-chain swap provider trait so core Zcash commands never depend on any specific
/// swap protocol or HTTP schema.
pub trait SwapProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn privacy_model(&self) -> &'static str {
        "public-1click-route"
    }
    fn is_custom_mock_url(&self) -> bool {
        false
    }
    fn session_authenticated(&self) -> bool {
        false
    }
    fn list_tokens(&self) -> BoxFuture<'_, Result<Vec<SwapToken>>>;
    fn request_quote(&self, req: SwapQuoteRequest) -> BoxFuture<'_, Result<SwapQuote>>;
    fn submit_deposit_tx(&self, deposit_address: &str, txid: &str) -> BoxFuture<'_, Result<()>>;
    fn get_status(&self, deposit_address: &str) -> BoxFuture<'_, Result<SwapStatusResponse>>;
}
