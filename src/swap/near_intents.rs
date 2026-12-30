use crate::config::{DEFAULT_NEAR_INTENTS_URL, is_loopback_host, validate_proxy_url};
use crate::error::{Result, ZecliError};
use crate::fs_security::reject_if_symlink;
use crate::sanitize::sanitize_untrusted_text;
use crate::swap::{
    BoxFuture, SwapProvider, SwapQuote, SwapQuoteRequest, SwapStatusResponse, SwapToken, SwapType,
};
use crate::sync::tor::{NetworkTransport, TorTransport};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const ENV_NEAR_INTENTS_JWT: &str = "ZECLI_NEAR_INTENTS_JWT";

#[derive(Clone)]
pub struct NearIntentsClient {
    base_url: Url,
    http: Option<reqwest::Client>,
    tor: Option<TorTransport>,
    jwt: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for NearIntentsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NearIntentsClient")
            .field("base_url", &self.base_url.as_str())
            .field("uses_embedded_tor", &self.tor.is_some())
            .field("jwt", &self.jwt.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl NearIntentsClient {
    pub fn new(
        base_url_override: Option<&str>,
        proxy: Option<&str>,
        jwt_file: Option<&Path>,
    ) -> Result<Self> {
        let transport = match proxy {
            Some(p) => NetworkTransport::Socks5h(validate_proxy_url(p)?.to_string()),
            None => NetworkTransport::Direct,
        };
        Self::with_transport(base_url_override, &transport, jwt_file)
    }

    pub fn with_transport(
        base_url_override: Option<&str>,
        transport: &NetworkTransport,
        jwt_file: Option<&Path>,
    ) -> Result<Self> {
        let raw_url = base_url_override.unwrap_or(DEFAULT_NEAR_INTENTS_URL);
        let base_url = validate_1click_url(raw_url)?;
        let jwt = resolve_optional_jwt(jwt_file)?;

        match transport {
            NetworkTransport::EmbeddedTor(tor) => Ok(Self {
                base_url,
                http: None,
                tor: Some(tor.clone()),
                jwt,
            }),
            NetworkTransport::Direct | NetworkTransport::Socks5h(_) => {
                let mut builder = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(45))
                    .https_only(base_url.scheme() == "https");

                if let NetworkTransport::Socks5h(proxy_raw) = transport {
                    let proxy_url = validate_proxy_url(proxy_raw)?;
                    let reqwest_proxy = reqwest::Proxy::all(proxy_url.as_str()).map_err(|e| {
                        ZecliError::Network(format!("failed to configure HTTP proxy: {e}"))
                    })?;
                    builder = builder.proxy(reqwest_proxy);
                }

                let http = builder.build().map_err(|e| {
                    ZecliError::Network(format!(
                        "failed to construct Near Intents HTTP client: {e}"
                    ))
                })?;

                Ok(Self {
                    base_url,
                    http: Some(http),
                    tor: None,
                    jwt,
                })
            }
        }
    }

    pub fn uses_embedded_tor(&self) -> bool {
        self.tor.is_some()
    }

    pub fn is_custom_mock_url(&self) -> bool {
        self.base_url.host_str().is_some_and(is_loopback_host)
    }

    fn auth_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(ref token) = self.jwt {
            let val = HeaderValue::from_str(&format!("Bearer {}", token.trim())).map_err(|_| {
                ZecliError::Auth("invalid characters in Near Intents JWT token".into())
            })?;
            headers.insert(AUTHORIZATION, val);
        }
        Ok(headers)
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        self.base_url
            .join(path)
            .map_err(|e| ZecliError::Usage(format!("invalid 1Click path '{path}': {e}")))
    }

    async fn send_get(&self, url: Url, context: &str) -> Result<String> {
        let headers = self.auth_headers()?;
        if let Some(ref tor) = self.tor {
            let (status, body) = tor.http_request("GET", &url, &headers, None).await?;
            if !(200..300).contains(&status) {
                return Err(ZecliError::Network(format!(
                    "Near Intents {context} returned HTTP {status}: {}",
                    sanitize_untrusted_text(&body)
                )));
            }
            return Ok(body);
        }

        let http = self.http.as_ref().ok_or_else(|| {
            ZecliError::Network("Near Intents HTTP client is uninitialized".into())
        })?;
        let resp = http.get(url).headers(headers).send().await.map_err(|e| {
            ZecliError::Network(format!(
                "Near Intents {context} request failed: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ZecliError::Network(format!(
                "Near Intents {context} returned HTTP {status}: {}",
                sanitize_untrusted_text(&body)
            )));
        }
        resp.text().await.map_err(|e| {
            ZecliError::Network(format!(
                "failed to read Near Intents {context} body: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })
    }

    async fn send_post_json<B: Serialize>(
        &self,
        url: Url,
        payload: &B,
        context: &str,
    ) -> Result<String> {
        let headers = self.auth_headers()?;
        let body_bytes = serde_json::to_vec(payload).map_err(|e| {
            ZecliError::Usage(format!("failed to serialize Near Intents {context}: {e}"))
        })?;
        if let Some(ref tor) = self.tor {
            let (status, body) = tor
                .http_request("POST", &url, &headers, Some(body_bytes))
                .await?;
            if !(200..300).contains(&status) {
                return Err(ZecliError::Network(format!(
                    "Near Intents {context} returned HTTP {status}: {}",
                    sanitize_untrusted_text(&body)
                )));
            }
            return Ok(body);
        }

        let http = self.http.as_ref().ok_or_else(|| {
            ZecliError::Network("Near Intents HTTP client is uninitialized".into())
        })?;
        let resp = http
            .post(url)
            .headers(headers)
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| {
                ZecliError::Network(format!(
                    "Near Intents {context} request failed: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ZecliError::Network(format!(
                "Near Intents {context} returned HTTP {status}: {}",
                sanitize_untrusted_text(&body)
            )));
        }
        resp.text().await.map_err(|e| {
            ZecliError::Network(format!(
                "failed to read Near Intents {context} body: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })
    }
}

fn validate_1click_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|e| ZecliError::Usage(format!("invalid Near Intents URL '{raw}': {e}")))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let host = url.host_str().unwrap_or("");
            if is_loopback_host(host) {
                Ok(url)
            } else {
                Err(ZecliError::Usage(format!(
                    "plaintext http:// Near Intents endpoints are restricted to loopback test mocks, got '{host}'"
                )))
            }
        }
        other => Err(ZecliError::Usage(format!(
            "unsupported Near Intents URL scheme '{other}'; expected https://"
        ))),
    }
}

fn resolve_optional_jwt(jwt_file: Option<&Path>) -> Result<Option<Zeroizing<String>>> {
    if let Some(path) = jwt_file {
        reject_if_symlink(path)?;
        let content = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to read Near Intents JWT file '{}': {e}",
                path.display()
            ))
        })?);
        let line = content.lines().next().unwrap_or("").trim();
        if line.is_empty() {
            return Err(ZecliError::Auth("Near Intents JWT file is empty".into()));
        }
        return Ok(Some(Zeroizing::new(line.to_string())));
    }
    if let Ok(env_val) = std::env::var(ENV_NEAR_INTENTS_JWT)
        && !env_val.trim().is_empty()
    {
        return Ok(Some(Zeroizing::new(env_val.trim().to_string())));
    }
    Ok(None)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireQuoteRequest {
    dry: bool,
    swap_type: SwapType,
    slippage_tolerance: u32,
    origin_asset: String,
    deposit_type: &'static str,
    destination_asset: String,
    amount: String,
    recipient: String,
    recipient_type: &'static str,
    refund_to: String,
    refund_type: &'static str,
    deadline: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireQuoteEnvelope {
    quote: WireQuoteBody,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireQuoteBody {
    deposit_address: Option<String>,
    amount_in: String,
    amount_in_formatted: Option<String>,
    amount_out: String,
    amount_out_formatted: Option<String>,
    deadline: Option<String>,
    time_estimate: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireDepositSubmit {
    tx_hash: String,
    deposit_address: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireStatusResponse {
    status: String,
    #[serde(default)]
    swap_details: Option<WireSwapDetails>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSwapDetails {
    #[serde(default)]
    destination_chain_tx_hashes: Vec<WireTxHash>,
    #[serde(default)]
    refunded_amount: Option<String>,
}

#[derive(Deserialize)]
struct WireTxHash {
    hash: String,
}

impl SwapProvider for NearIntentsClient {
    fn provider_name(&self) -> &'static str {
        "near-intents-1click"
    }

    fn privacy_model(&self) -> &'static str {
        "public-1click-route"
    }

    fn is_custom_mock_url(&self) -> bool {
        self.base_url.host_str().is_some_and(is_loopback_host)
    }

    fn list_tokens(&self) -> BoxFuture<'_, Result<Vec<SwapToken>>> {
        Box::pin(async move {
            let url = self.endpoint("/v0/tokens")?;
            let body = self.send_get(url, "/v0/tokens").await?;
            let mut tokens: Vec<SwapToken> = serde_json::from_str(&body).map_err(|e| {
                ZecliError::Network(format!("failed to parse Near Intents tokens: {e}"))
            })?;
            for t in &mut tokens {
                t.asset_id = sanitize_untrusted_text(&t.asset_id);
                t.blockchain = sanitize_untrusted_text(&t.blockchain);
                t.symbol = sanitize_untrusted_text(&t.symbol);
            }
            Ok(tokens)
        })
    }

    fn request_quote(&self, req: SwapQuoteRequest) -> BoxFuture<'_, Result<SwapQuote>> {
        Box::pin(async move {
            let url = self.endpoint("/v0/quote")?;
            let wire = WireQuoteRequest {
                dry: req.dry,
                swap_type: req.swap_type,
                slippage_tolerance: req.slippage_tolerance_bps,
                origin_asset: req.origin_asset,
                deposit_type: "ORIGIN_CHAIN",
                destination_asset: req.destination_asset,
                amount: req.amount_atomic,
                recipient: req.recipient,
                recipient_type: "DESTINATION_CHAIN",
                refund_to: req.refund_to,
                refund_type: "ORIGIN_CHAIN",
                deadline: req.deadline_iso.clone(),
            };

            let body = self.send_post_json(url, &wire, "/v0/quote").await?;
            let env: WireQuoteEnvelope = serde_json::from_str(&body).map_err(|e| {
                ZecliError::Network(format!("failed to parse Near Intents quote response: {e}"))
            })?;

            // Validate amountIn as unsigned atomic u128 so both 8-decimal ZEC and 18-decimal EVM tokens work cleanly.
            let amount_in_clean = sanitize_untrusted_text(env.quote.amount_in.trim());
            let amount_in_u128: u128 = amount_in_clean.parse().map_err(|_| {
                ZecliError::Network(format!(
                    "Near Intents returned invalid atomic amountIn '{amount_in_clean}'"
                ))
            })?;
            if amount_in_u128 == 0 {
                return Err(ZecliError::Network(
                    "Near Intents quote returned zero amountIn".into(),
                ));
            }
            let amount_in_zatoshis = u64::try_from(amount_in_u128).ok();

            let deadline_iso = match env.quote.deadline {
                Some(d) => sanitize_untrusted_text(&d),
                None if !req.dry => {
                    return Err(ZecliError::Network(
                        "Near Intents live quote response omitted required deadline field".into(),
                    ));
                }
                None => req.deadline_iso,
            };

            Ok(SwapQuote {
                deposit_address: env
                    .quote
                    .deposit_address
                    .map(|s| sanitize_untrusted_text(&s)),
                amount_in_atomic: amount_in_clean,
                amount_in_formatted: env
                    .quote
                    .amount_in_formatted
                    .map(|s| sanitize_untrusted_text(&s)),
                amount_in_zatoshis,
                amount_out_atomic: sanitize_untrusted_text(&env.quote.amount_out),
                amount_out_formatted: env
                    .quote
                    .amount_out_formatted
                    .map(|s| sanitize_untrusted_text(&s)),
                deadline_iso,
                raw_time_estimate_secs: env.quote.time_estimate,
            })
        })
    }

    fn submit_deposit_tx(&self, deposit_address: &str, txid: &str) -> BoxFuture<'_, Result<()>> {
        let deposit_address = deposit_address.to_string();
        let txid = txid.to_string();
        Box::pin(async move {
            let url = self.endpoint("/v0/deposit/submit")?;
            let payload = WireDepositSubmit {
                tx_hash: txid,
                deposit_address,
            };
            let _ = self
                .send_post_json(url, &payload, "/v0/deposit/submit")
                .await?;
            Ok(())
        })
    }

    fn get_status(&self, deposit_address: &str) -> BoxFuture<'_, Result<SwapStatusResponse>> {
        let deposit_address = deposit_address.to_string();
        Box::pin(async move {
            let mut url = self.endpoint("/v0/status")?;
            url.query_pairs_mut()
                .append_pair("depositAddress", &deposit_address);

            let body = self.send_get(url, "/v0/status").await?;
            let wire: WireStatusResponse = serde_json::from_str(&body).map_err(|e| {
                ZecliError::Network(format!("failed to parse Near Intents status response: {e}"))
            })?;
            let (dest_tx, refunded) = match wire.swap_details {
                Some(d) => (
                    d.destination_chain_tx_hashes
                        .into_iter()
                        .next()
                        .map(|t| t.hash),
                    d.refunded_amount,
                ),
                None => (None, None),
            };
            Ok(SwapStatusResponse {
                status: sanitize_untrusted_text(&wire.status),
                deposit_address,
                destination_tx_hash: dest_tx.map(|s| sanitize_untrusted_text(&s)),
                refunded_amount: refunded.map(|s| sanitize_untrusted_text(&s)),
            })
        })
    }
}

/// Resolve a user token specifier (raw assetId OR shorthand `chain:SYMBOL` like `base:USDC`) against live 1Click tokens.
pub fn resolve_token<'a>(tokens: &'a [SwapToken], spec: &str) -> Result<&'a SwapToken> {
    let trimmed = spec.trim();
    if let Some(exact) = tokens.iter().find(|t| t.asset_id == trimmed) {
        return Ok(exact);
    }
    if let Some((chain, symbol)) = trimmed.split_once(':') {
        let matches: Vec<&SwapToken> = tokens
            .iter()
            .filter(|t| {
                t.blockchain.eq_ignore_ascii_case(chain.trim())
                    && t.symbol.eq_ignore_ascii_case(symbol.trim())
            })
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0]);
        }
        if matches.len() > 1 {
            return Err(ZecliError::Usage(format!(
                "ambiguous token '{spec}' matched {} assets; specify the exact assetId from `zecli swap tokens`",
                matches.len()
            )));
        }
    }
    Err(ZecliError::Usage(format!(
        "token '{spec}' not found in Near Intents supported token list; run `zecli swap tokens` to inspect available assets"
    )))
}

/// Convert a decimal token amount string into exact atomic units string using integer-only math (no floats).
pub fn decimal_to_atomic_string(amount_str: &str, decimals: u8) -> Result<String> {
    let trimmed = amount_str.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(ZecliError::Usage(format!(
            "invalid unsigned decimal amount '{trimmed}'"
        )));
    }
    let mut parts = trimmed.split('.');
    let whole_s = parts.next().unwrap_or("");
    let frac_s = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return Err(ZecliError::Usage(format!(
            "invalid decimal amount '{trimmed}': multiple decimal points"
        )));
    }
    if (whole_s.is_empty() && frac_s.is_empty())
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ZecliError::Usage(format!(
            "invalid decimal amount '{trimmed}'"
        )));
    }
    let dec = usize::from(decimals);
    if frac_s.len() > dec {
        return Err(ZecliError::Usage(format!(
            "amount '{trimmed}' exceeds token precision ({decimals} decimals)"
        )));
    }

    let padded_frac = format!("{frac_s:0<dec$}");
    let combined = format!("{whole_s}{padded_frac}");
    let stripped = combined.trim_start_matches('0');
    if stripped.is_empty() {
        return Err(ZecliError::Usage(
            "swap amount must be greater than zero".into(),
        ));
    }
    // Validate it fits in u128 to reject absurd values
    stripped
        .parse::<u128>()
        .map_err(|_| ZecliError::Usage(format!("amount '{trimmed}' overflows atomic units")))?;
    Ok(stripped.to_string())
}
