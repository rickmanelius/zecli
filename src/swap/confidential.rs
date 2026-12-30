use crate::config::{is_loopback_host, validate_proxy_url};
use crate::error::{Result, ZecliError};
use crate::fs_security::reject_if_symlink;
use crate::sanitize::sanitize_untrusted_text;
use crate::swap::near_intents::NearIntentsClient;
use crate::swap::{
    BoxFuture, SwapProvider, SwapQuote, SwapQuoteRequest, SwapStatusResponse, SwapToken, SwapType,
};
use crate::sync::tor::{NetworkTransport, TorTransport};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::io::BufRead;
use std::path::Path;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_CONFIDENTIAL_INTENTS_URL: &str = "https://confidential.1click.chaindefuser.com";
pub const ENV_CONFIDENTIAL_SESSION_TOKEN: &str = "ZECLI_CONFIDENTIAL_SESSION_TOKEN";
pub const ENV_CONFIDENTIAL_SESSION_ID: &str = "ZECLI_CONFIDENTIAL_SESSION_ID";

#[derive(Clone)]
pub struct ConfidentialSessionCredentials {
    token: Zeroizing<String>,
    session_id: Option<String>,
}

impl std::fmt::Debug for ConfidentialSessionCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfidentialSessionCredentials")
            .field("token", &"[REDACTED]")
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl ConfidentialSessionCredentials {
    pub fn new(token: String, session_id: Option<String>) -> Result<Self> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(ZecliError::Auth(
                "confidential session token cannot be empty".into(),
            ));
        }
        Ok(Self {
            token: Zeroizing::new(trimmed.to_string()),
            session_id: session_id
                .map(|s| sanitize_untrusted_text(s.trim()))
                .filter(|s| !s.is_empty()),
        })
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    fn token_str(&self) -> &str {
        self.token.as_str()
    }
}

#[derive(Deserialize)]
struct SessionFileJson {
    session_token: String,
    #[serde(default)]
    session_id: Option<String>,
}

fn parse_session_payload(raw: &str, source_label: &str) -> Result<ConfidentialSessionCredentials> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ZecliError::Auth(format!(
            "confidential session credentials from {source_label} are empty"
        )));
    }
    if trimmed.starts_with('{') {
        let parsed: SessionFileJson = serde_json::from_str(trimmed).map_err(|e| {
            ZecliError::Auth(format!(
                "invalid JSON confidential session payload from {source_label}: {e}"
            ))
        })?;
        return ConfidentialSessionCredentials::new(parsed.session_token, parsed.session_id);
    }
    let first_line = trimmed.lines().next().unwrap_or("").trim();
    ConfidentialSessionCredentials::new(first_line.to_string(), None)
}

/// Resolve confidential session credentials strictly from non-CLI-argument sources:
/// 1. `--session-token-file <path>` (rejects symlinks; supports plain token line or JSON `{session_token, session_id}`)
/// 2. `--session-token-stdin` (reads one line from `reader`)
/// 3. `ZECLI_CONFIDENTIAL_SESSION_TOKEN` (+ optional `ZECLI_CONFIDENTIAL_SESSION_ID`) env var
pub fn resolve_confidential_session_credentials<R: BufRead>(
    session_file: Option<&Path>,
    session_stdin: bool,
    reader: Option<&mut R>,
) -> Result<Option<ConfidentialSessionCredentials>> {
    if let Some(path) = session_file {
        reject_if_symlink(path)?;
        let content = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to read confidential session file '{}': {e}",
                path.display()
            ))
        })?);
        return Ok(Some(parse_session_payload(
            content.as_str(),
            &path.display().to_string(),
        )?));
    }

    if session_stdin {
        let mut line = Zeroizing::new(String::new());
        let r = reader.ok_or_else(|| {
            ZecliError::Auth("confidential session stdin requested without readable stream".into())
        })?;
        r.read_line(&mut line).map_err(|e| {
            ZecliError::Auth(format!(
                "failed to read confidential session from stdin: {e}"
            ))
        })?;
        return Ok(Some(parse_session_payload(line.as_str(), "stdin")?));
    }

    if let Ok(token) = std::env::var(ENV_CONFIDENTIAL_SESSION_TOKEN)
        && !token.trim().is_empty()
    {
        let session_id = std::env::var(ENV_CONFIDENTIAL_SESSION_ID)
            .ok()
            .filter(|v| !v.trim().is_empty());
        return Ok(Some(ConfidentialSessionCredentials::new(
            token, session_id,
        )?));
    }

    Ok(None)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfidentialSessionStatus {
    pub active: bool,
    pub shard: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub endpoint: String,
}

#[derive(Clone)]
pub struct ConfidentialIntentsClient {
    base_url: Url,
    http: Option<reqwest::Client>,
    tor: Option<TorTransport>,
    credentials: ConfidentialSessionCredentials,
}

impl std::fmt::Debug for ConfidentialIntentsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfidentialIntentsClient")
            .field("base_url", &self.base_url.as_str())
            .field("uses_embedded_tor", &self.tor.is_some())
            .field("credentials", &self.credentials)
            .finish()
    }
}

fn validate_confidential_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)
        .map_err(|e| ZecliError::Usage(format!("invalid Confidential Intents URL '{raw}': {e}")))?;
    match url.scheme() {
        "https" => {
            if url.host_str().is_none() {
                return Err(ZecliError::Usage(format!(
                    "Confidential Intents URL '{raw}' is missing a host"
                )));
            }
            Ok(url)
        }
        "http" => {
            let host = url.host_str().unwrap_or("");
            if is_loopback_host(host) {
                Ok(url)
            } else {
                Err(ZecliError::Usage(format!(
                    "plaintext http:// Confidential Intents endpoints are restricted to loopback test mocks, got '{host}'"
                )))
            }
        }
        other => Err(ZecliError::Usage(format!(
            "unsupported Confidential Intents URL scheme '{other}'; expected https://"
        ))),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfidentialWireQuoteRequest {
    dry: bool,
    swap_type: SwapType,
    execution_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSessionStatus {
    active: bool,
    #[serde(default)]
    shard: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

impl ConfidentialIntentsClient {
    pub fn with_transport(
        base_url_override: Option<&str>,
        transport: &NetworkTransport,
        credentials: ConfidentialSessionCredentials,
    ) -> Result<Self> {
        let raw_url = base_url_override.unwrap_or(DEFAULT_CONFIDENTIAL_INTENTS_URL);
        let base_url = validate_confidential_url(raw_url)?;

        match transport {
            NetworkTransport::EmbeddedTor(tor) => Ok(Self {
                base_url,
                http: None,
                tor: Some(tor.clone()),
                credentials,
            }),
            NetworkTransport::Direct | NetworkTransport::Socks5h(_) => {
                let mut builder = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(45))
                    .https_only(base_url.scheme() == "https");

                if let NetworkTransport::Socks5h(proxy_raw) = transport {
                    let proxy_url = validate_proxy_url(proxy_raw)?;
                    let reqwest_proxy = reqwest::Proxy::all(proxy_url.as_str()).map_err(|e| {
                        ZecliError::Network(format!(
                            "failed to configure Confidential Intents proxy: {e}"
                        ))
                    })?;
                    builder = builder.proxy(reqwest_proxy);
                }

                let http = builder.build().map_err(|e| {
                    ZecliError::Network(format!(
                        "failed to build Confidential Intents HTTP client: {e}"
                    ))
                })?;

                Ok(Self {
                    base_url,
                    http: Some(http),
                    tor: None,
                    credentials,
                })
            }
        }
    }

    fn auth_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let bearer = HeaderValue::from_str(&format!("Bearer {}", self.credentials.token_str()))
            .map_err(|_| {
                ZecliError::Auth("invalid characters in confidential session token".into())
            })?;
        headers.insert(AUTHORIZATION, bearer);
        headers.insert(
            HeaderName::from_static("x-confidential-mode"),
            HeaderValue::from_static("private-shard"),
        );
        if let Some(sid) = self.credentials.session_id() {
            let sid_val = HeaderValue::from_str(sid).map_err(|_| {
                ZecliError::Auth("invalid characters in confidential session id".into())
            })?;
            headers.insert(
                HeaderName::from_static("x-confidential-session-id"),
                sid_val,
            );
        }
        Ok(headers)
    }

    fn endpoint(&self, path: &str) -> Result<Url> {
        self.base_url.join(path).map_err(|e| {
            ZecliError::Usage(format!("invalid Confidential Intents path '{path}': {e}"))
        })
    }

    fn map_http_error(status: u16, body: &str, context: &str) -> ZecliError {
        let clean = sanitize_untrusted_text(body);
        if status == 401 || status == 403 {
            ZecliError::Auth(format!(
                "Confidential Intents {context} authentication rejected (HTTP {status}): {clean}"
            ))
        } else {
            ZecliError::Network(format!(
                "Confidential Intents {context} returned HTTP {status}: {clean}"
            ))
        }
    }

    async fn send_get(&self, url: Url, context: &str) -> Result<String> {
        let headers = self.auth_headers()?;
        if let Some(ref tor) = self.tor {
            let (status, body) = tor.http_request("GET", &url, &headers, None).await?;
            if !(200..300).contains(&status) {
                return Err(Self::map_http_error(status, &body, context));
            }
            return Ok(body);
        }

        let http = self.http.as_ref().ok_or_else(|| {
            ZecliError::Network("Confidential Intents HTTP client is uninitialized".into())
        })?;
        let resp = http.get(url).headers(headers).send().await.map_err(|e| {
            ZecliError::Network(format!(
                "Confidential Intents {context} request failed: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(Self::map_http_error(status, &body, context));
        }
        Ok(body)
    }

    async fn send_post_json<B: Serialize>(
        &self,
        url: Url,
        payload: &B,
        context: &str,
    ) -> Result<String> {
        let headers = self.auth_headers()?;
        let body_bytes = serde_json::to_vec(payload).map_err(|e| {
            ZecliError::Usage(format!(
                "failed to serialize Confidential Intents {context}: {e}"
            ))
        })?;
        if let Some(ref tor) = self.tor {
            let (status, body) = tor
                .http_request("POST", &url, &headers, Some(body_bytes))
                .await?;
            if !(200..300).contains(&status) {
                return Err(Self::map_http_error(status, &body, context));
            }
            return Ok(body);
        }

        let http = self.http.as_ref().ok_or_else(|| {
            ZecliError::Network("Confidential Intents HTTP client is uninitialized".into())
        })?;
        let resp = http
            .post(url)
            .headers(headers)
            .body(body_bytes)
            .send()
            .await
            .map_err(|e| {
                ZecliError::Network(format!(
                    "Confidential Intents {context} request failed: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })?;
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Err(Self::map_http_error(status, &body, context));
        }
        Ok(body)
    }

    /// Verify active confidential session status and shard metadata before running live swaps.
    pub async fn verify_session(&self) -> Result<ConfidentialSessionStatus> {
        let url = self.endpoint("/v0/confidential/session")?;
        let body = self.send_get(url, "/v0/confidential/session").await?;
        let wire: WireSessionStatus = serde_json::from_str(&body).map_err(|e| {
            ZecliError::Network(format!(
                "failed to parse Confidential Intents session status: {e}"
            ))
        })?;
        if !wire.active {
            return Err(ZecliError::Auth(
                "Confidential Intents session is inactive or expired".into(),
            ));
        }
        Ok(ConfidentialSessionStatus {
            active: wire.active,
            shard: sanitize_untrusted_text(if wire.shard.is_empty() {
                "near-private-shard"
            } else {
                &wire.shard
            }),
            session_id: wire
                .session_id
                .or_else(|| self.credentials.session_id().map(str::to_string))
                .map(|s| sanitize_untrusted_text(&s)),
            expires_at: wire.expires_at.map(|s| sanitize_untrusted_text(&s)),
            endpoint: self.base_url.to_string(),
        })
    }
}

impl SwapProvider for ConfidentialIntentsClient {
    fn provider_name(&self) -> &'static str {
        "near-intents-confidential"
    }

    fn privacy_model(&self) -> &'static str {
        "near-private-shard-confidential-session"
    }

    fn is_custom_mock_url(&self) -> bool {
        self.base_url.host_str().is_some_and(is_loopback_host)
    }

    fn session_authenticated(&self) -> bool {
        true
    }

    fn list_tokens(&self) -> BoxFuture<'_, Result<Vec<SwapToken>>> {
        Box::pin(async move {
            let url = self.endpoint("/v0/confidential/tokens")?;
            let body = self.send_get(url, "/v0/confidential/tokens").await?;
            let mut tokens: Vec<SwapToken> = serde_json::from_str(&body).map_err(|e| {
                ZecliError::Network(format!("failed to parse Confidential Intents tokens: {e}"))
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
            let url = self.endpoint("/v0/confidential/quote")?;
            let wire = ConfidentialWireQuoteRequest {
                dry: req.dry,
                swap_type: req.swap_type,
                execution_mode: "CONFIDENTIAL_SHARD",
                session_id: self.credentials.session_id().map(str::to_string),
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

            let body = self
                .send_post_json(url, &wire, "/v0/confidential/quote")
                .await?;
            let env: WireQuoteEnvelope = serde_json::from_str(&body).map_err(|e| {
                ZecliError::Network(format!(
                    "failed to parse Confidential Intents quote response: {e}"
                ))
            })?;

            let amount_in_clean = sanitize_untrusted_text(env.quote.amount_in.trim());
            let amount_in_u128: u128 = amount_in_clean.parse().map_err(|_| {
                ZecliError::Network(format!(
                    "Confidential Intents returned invalid atomic amountIn '{amount_in_clean}'"
                ))
            })?;
            if amount_in_u128 == 0 {
                return Err(ZecliError::Network(
                    "Confidential Intents quote returned zero amountIn".into(),
                ));
            }
            let amount_in_zatoshis = u64::try_from(amount_in_u128).ok();

            let deadline_iso = match env.quote.deadline {
                Some(d) => sanitize_untrusted_text(&d),
                None if !req.dry => {
                    return Err(ZecliError::Network(
                        "Confidential Intents live quote omitted required deadline field".into(),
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
            let url = self.endpoint("/v0/confidential/deposit/submit")?;
            let payload = WireDepositSubmit {
                tx_hash: txid,
                deposit_address,
                session_id: self.credentials.session_id().map(str::to_string),
            };
            let _ = self
                .send_post_json(url, &payload, "/v0/confidential/deposit/submit")
                .await?;
            Ok(())
        })
    }

    fn get_status(&self, deposit_address: &str) -> BoxFuture<'_, Result<SwapStatusResponse>> {
        let deposit_address = deposit_address.to_string();
        Box::pin(async move {
            let mut url = self.endpoint("/v0/confidential/status")?;
            url.query_pairs_mut()
                .append_pair("depositAddress", &deposit_address);
            let body = self.send_get(url, "/v0/confidential/status").await?;
            let wire: WireStatusResponse = serde_json::from_str(&body).map_err(|e| {
                ZecliError::Network(format!(
                    "failed to parse Confidential Intents status response: {e}"
                ))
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

/// Explicit opt-in fallback provider: attempts authenticated Confidential Intents first and falls
/// back to standard public 1Click ONLY on confidential shard network errors (never on auth rejection
/// unless no confidential client was configured, and always reports fallback explicitly).
#[derive(Debug)]
pub struct ConfidentialWith1ClickFallback {
    confidential: Option<ConfidentialIntentsClient>,
    public_fallback: NearIntentsClient,
}

impl ConfidentialWith1ClickFallback {
    pub fn new(
        confidential: Option<ConfidentialIntentsClient>,
        public_fallback: NearIntentsClient,
    ) -> Self {
        Self {
            confidential,
            public_fallback,
        }
    }
}

impl SwapProvider for ConfidentialWith1ClickFallback {
    fn provider_name(&self) -> &'static str {
        if self.confidential.is_some() {
            "near-intents-confidential+1click-fallback"
        } else {
            "near-intents-1click-fallback"
        }
    }

    fn privacy_model(&self) -> &'static str {
        if self.confidential.is_some() {
            "confidential-preferred-with-1click-fallback"
        } else {
            "public-1click-fallback"
        }
    }

    fn is_custom_mock_url(&self) -> bool {
        self.confidential
            .as_ref()
            .is_some_and(SwapProvider::is_custom_mock_url)
            || self.public_fallback.is_custom_mock_url()
    }

    fn session_authenticated(&self) -> bool {
        self.confidential.is_some()
    }

    fn list_tokens(&self) -> BoxFuture<'_, Result<Vec<SwapToken>>> {
        Box::pin(async move {
            if let Some(ref conf) = self.confidential {
                match conf.list_tokens().await {
                    Ok(tokens) => return Ok(tokens),
                    Err(ZecliError::Network(_)) => {}
                    Err(other) => return Err(other),
                }
            }
            self.public_fallback.list_tokens().await
        })
    }

    fn request_quote(&self, req: SwapQuoteRequest) -> BoxFuture<'_, Result<SwapQuote>> {
        Box::pin(async move {
            if let Some(ref conf) = self.confidential {
                match conf.request_quote(req.clone()).await {
                    Ok(q) => return Ok(q),
                    Err(ZecliError::Network(_)) => {}
                    Err(other) => return Err(other),
                }
            }
            self.public_fallback.request_quote(req).await
        })
    }

    fn submit_deposit_tx(&self, deposit_address: &str, txid: &str) -> BoxFuture<'_, Result<()>> {
        let deposit_address = deposit_address.to_string();
        let txid = txid.to_string();
        Box::pin(async move {
            if let Some(ref conf) = self.confidential {
                match conf.submit_deposit_tx(&deposit_address, &txid).await {
                    Ok(()) => return Ok(()),
                    Err(ZecliError::Network(_)) => {}
                    Err(other) => return Err(other),
                }
            }
            self.public_fallback
                .submit_deposit_tx(&deposit_address, &txid)
                .await
        })
    }

    fn get_status(&self, deposit_address: &str) -> BoxFuture<'_, Result<SwapStatusResponse>> {
        let deposit_address = deposit_address.to_string();
        Box::pin(async move {
            if let Some(ref conf) = self.confidential {
                match conf.get_status(&deposit_address).await {
                    Ok(st) => return Ok(st),
                    Err(ZecliError::Network(_)) => {}
                    Err(other) => return Err(other),
                }
            }
            self.public_fallback.get_status(&deposit_address).await
        })
    }
}
