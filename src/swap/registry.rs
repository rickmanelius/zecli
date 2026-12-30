use crate::config::DEFAULT_NEAR_INTENTS_URL;
use crate::error::{Result, ZecliError};
use crate::swap::SwapProvider;
use crate::swap::confidential::{
    ConfidentialIntentsClient, ConfidentialWith1ClickFallback, DEFAULT_CONFIDENTIAL_INTENTS_URL,
    ENV_CONFIDENTIAL_SESSION_TOKEN, resolve_confidential_session_credentials,
};
use crate::swap::near_intents::NearIntentsClient;
use crate::sync::tor::NetworkTransport;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::io::BufRead;
use std::path::PathBuf;

/// Selectable cross-chain swap provider identifiers (extensible behind `SwapProvider`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SwapProviderKind {
    /// Public Near Intents 1Click API (default).
    #[default]
    #[value(name = "near-intents")]
    NearIntents,
    /// Authenticated Near Intents Confidential Intents private-shard session flow.
    #[value(name = "near-confidential")]
    NearConfidential,
}

impl SwapProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SwapProviderKind::NearIntents => "near-intents",
            SwapProviderKind::NearConfidential => "near-confidential",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwapProviderInfo {
    pub id: &'static str,
    pub wire_provider_name: &'static str,
    pub default_endpoint: &'static str,
    pub privacy_model: &'static str,
    pub requires_session_auth: bool,
    pub supports_outbound: bool,
    pub supports_inbound: bool,
    pub fallback_behavior: &'static str,
}

/// Enumerate all swap providers registered in this `zecli` build.
pub fn list_swap_providers() -> Vec<SwapProviderInfo> {
    vec![
        SwapProviderInfo {
            id: "near-intents",
            wire_provider_name: "near-intents-1click",
            default_endpoint: DEFAULT_NEAR_INTENTS_URL,
            privacy_model: "public-1click-route",
            requires_session_auth: false,
            supports_outbound: true,
            supports_inbound: true,
            fallback_behavior: "none (primary public route)",
        },
        SwapProviderInfo {
            id: "near-confidential",
            wire_provider_name: "near-intents-confidential",
            default_endpoint: DEFAULT_CONFIDENTIAL_INTENTS_URL,
            privacy_model: "near-private-shard-confidential-session",
            requires_session_auth: true,
            supports_outbound: true,
            supports_inbound: true,
            fallback_behavior: "fail-closed by default; pass --fallback-to-1click to opt into public 1Click fallback on shard outage",
        },
    ]
}

/// Resolve effective swap provider with explicit precedence:
/// 1. CLI `--provider` / `ZECLI_SWAP_PROVIDER`
/// 2. Global `<data_dir>/config.json` `swap_provider`
/// 3. Default `SwapProviderKind::NearIntents`
pub fn resolve_swap_provider_kind(
    cli_provider: Option<SwapProviderKind>,
    global_provider: Option<SwapProviderKind>,
) -> SwapProviderKind {
    cli_provider
        .or(global_provider)
        .unwrap_or(SwapProviderKind::NearIntents)
}

#[derive(Debug, Clone, Default)]
pub struct SwapProviderBuildOptions {
    pub provider: SwapProviderKind,
    pub provider_url: Option<String>,
    pub one_click_url: Option<String>,
    pub confidential_url: Option<String>,
    pub near_intents_jwt_file: Option<PathBuf>,
    pub session_token_file: Option<PathBuf>,
    pub session_token_stdin: bool,
    pub fallback_to_1click: bool,
}

/// Construct a concrete `SwapProvider` strictly behind `Box<dyn SwapProvider>` so CLI dispatch and
/// swap execution remain decoupled from provider-specific wire schemas.
pub fn build_swap_provider<R: BufRead>(
    opts: &SwapProviderBuildOptions,
    transport: &NetworkTransport,
    stdin_reader: Option<&mut R>,
) -> Result<Box<dyn SwapProvider>> {
    match opts.provider {
        SwapProviderKind::NearIntents => {
            let url = opts
                .provider_url
                .as_deref()
                .or(opts.one_click_url.as_deref());
            let client = NearIntentsClient::with_transport(
                url,
                transport,
                opts.near_intents_jwt_file.as_deref(),
            )?;
            Ok(Box::new(client))
        }
        SwapProviderKind::NearConfidential => {
            let conf_url = opts
                .confidential_url
                .as_deref()
                .or(opts.provider_url.as_deref());
            let creds = resolve_confidential_session_credentials(
                opts.session_token_file.as_deref(),
                opts.session_token_stdin,
                stdin_reader,
            )?;

            if let Some(session_creds) = creds {
                let conf_client =
                    ConfidentialIntentsClient::with_transport(conf_url, transport, session_creds)?;
                if opts.fallback_to_1click {
                    let public_client = NearIntentsClient::with_transport(
                        opts.one_click_url.as_deref(),
                        transport,
                        opts.near_intents_jwt_file.as_deref(),
                    )?;
                    Ok(Box::new(ConfidentialWith1ClickFallback::new(
                        Some(conf_client),
                        public_client,
                    )))
                } else {
                    Ok(Box::new(conf_client))
                }
            } else if opts.fallback_to_1click {
                let public_client = NearIntentsClient::with_transport(
                    opts.one_click_url.as_deref(),
                    transport,
                    opts.near_intents_jwt_file.as_deref(),
                )?;
                Ok(Box::new(ConfidentialWith1ClickFallback::new(
                    None,
                    public_client,
                )))
            } else {
                Err(ZecliError::Auth(format!(
                    "provider 'near-confidential' requires authenticated session credentials; pass --session-token-file <path>, --session-token-stdin, or set {ENV_CONFIDENTIAL_SESSION_TOKEN} (or opt into public downgrade with --fallback-to-1click)"
                )))
            }
        }
    }
}
