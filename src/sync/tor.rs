use crate::config::validate_proxy_url;
use crate::error::{Result, ZecliError};
use std::path::Path;
use tonic::transport::Channel;
use url::Url;

#[cfg(feature = "embedded-tor")]
use crate::fs_security::ensure_private_dir;
#[cfg(feature = "embedded-tor")]
use crate::sanitize::sanitize_untrusted_text;
#[cfg(feature = "embedded-tor")]
use arti_client::config::TorClientConfigBuilder;
#[cfg(feature = "embedded-tor")]
use arti_client::{DataStream, TorClient};
#[cfg(feature = "embedded-tor")]
use http_body_util::{BodyExt, Full};
#[cfg(feature = "embedded-tor")]
use hyper::body::Bytes;
#[cfg(feature = "embedded-tor")]
use hyper_util::rt::TokioIo;
#[cfg(feature = "embedded-tor")]
use std::sync::Arc;
#[cfg(feature = "embedded-tor")]
use std::time::Duration;
#[cfg(feature = "embedded-tor")]
use tokio_rustls::TlsConnector;
#[cfg(feature = "embedded-tor")]
use tonic::transport::{ClientTlsConfig, Endpoint, Uri};
#[cfg(feature = "embedded-tor")]
use tor_rtcompat::PreferredRuntime;
#[cfg(feature = "embedded-tor")]
use tower::service_fn;

/// Shared network transport for both lightwalletd gRPC and Near Intents HTTP requests.
#[derive(Clone, Debug)]
pub enum NetworkTransport {
    Direct,
    Socks5h(String),
    EmbeddedTor(TorTransport),
}

impl NetworkTransport {
    /// Returns true when this binary was compiled with `--features embedded-tor`.
    pub const fn embedded_tor_compiled() -> bool {
        cfg!(feature = "embedded-tor")
    }

    /// Resolve a shared transport from CLI `--proxy` / `--tor` flags, bootstrapping a single
    /// Arti circuit manager when embedded Tor is requested so gRPC and HTTP share circuits.
    pub async fn from_cli(proxy: Option<&str>, use_tor: bool, data_dir: &Path) -> Result<Self> {
        if use_tor && proxy.is_some() {
            return Err(ZecliError::Usage(
                "cannot combine --tor with --proxy; choose either embedded Tor or an external socks5h:// proxy".into(),
            ));
        }
        if use_tor {
            let tor = TorTransport::bootstrap(data_dir).await?;
            return Ok(Self::EmbeddedTor(tor));
        }
        if let Some(p) = proxy {
            let validated = validate_proxy_url(p)?;
            return Ok(Self::Socks5h(validated.to_string()));
        }
        Ok(Self::Direct)
    }

    /// Short machine-readable transport name for JSON metadata.
    pub fn label(&self) -> &'static str {
        match self {
            NetworkTransport::Direct => "direct",
            NetworkTransport::Socks5h(_) => "socks5h",
            NetworkTransport::EmbeddedTor(_) => "embedded-tor",
        }
    }
}

/// Embedded Tor circuit manager backed by Arti when `--features embedded-tor` is enabled.
#[cfg(feature = "embedded-tor")]
#[derive(Clone)]
pub struct TorTransport {
    client: Arc<TorClient<PreferredRuntime>>,
    tls_config: Arc<rustls::ClientConfig>,
}

#[cfg(feature = "embedded-tor")]
impl std::fmt::Debug for TorTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorTransport")
            .field("backend", &"arti")
            .finish()
    }
}

#[cfg(feature = "embedded-tor")]
impl TorTransport {
    fn build_tls_config() -> Result<Arc<rustls::ClientConfig>> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                ZecliError::Network(format!("failed to configure rustls protocol versions: {e}"))
            })?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    }

    fn prepare_arti_config(data_dir: &Path) -> Result<arti_client::TorClientConfig> {
        let tor_root = data_dir.join("tor");
        let state_dir = tor_root.join("state");
        let cache_dir = tor_root.join("cache");
        ensure_private_dir(data_dir)?;
        ensure_private_dir(&tor_root)?;
        ensure_private_dir(&state_dir)?;
        ensure_private_dir(&cache_dir)?;

        TorClientConfigBuilder::from_directories(state_dir, cache_dir)
            .build()
            .map_err(|e| {
                ZecliError::Network(format!(
                    "failed to build embedded Tor (Arti) configuration: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })
    }

    /// Bootstrap an embedded Arti Tor client with private state and cache directories under `data_dir`.
    pub async fn bootstrap(data_dir: &Path) -> Result<Self> {
        let cfg = Self::prepare_arti_config(data_dir)?;
        let tls_config = Self::build_tls_config()?;
        let client = TorClient::create_bootstrapped(cfg).await.map_err(|e| {
            ZecliError::Network(format!(
                "failed to bootstrap embedded Tor (Arti) client: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })?;
        Ok(Self { client, tls_config })
    }

    /// Create an unbootstrapped embedded Arti Tor client for offline configuration and wiring tests.
    pub async fn create_unbootstrapped(data_dir: &Path) -> Result<Self> {
        let cfg = Self::prepare_arti_config(data_dir)?;
        let tls_config = Self::build_tls_config()?;
        let client = TorClient::builder()
            .config(cfg)
            .create_unbootstrapped_async()
            .await
            .map_err(|e| {
                ZecliError::Network(format!(
                    "failed to initialize embedded Tor (Arti) client: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })?;
        Ok(Self { client, tls_config })
    }

    /// Open a raw Tor stream to `(host, port)` with DNS resolution performed inside Tor.
    pub async fn connect_stream(&self, host: &str, port: u16) -> Result<DataStream> {
        self.client.connect((host, port)).await.map_err(|e| {
            ZecliError::Network(format!(
                "embedded Tor stream connection to {host}:{port} failed: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })
    }

    /// Open a hardened tonic gRPC channel over this shared Arti circuit manager.
    pub async fn connect_grpc_channel(&self, target: &Url) -> Result<Channel> {
        let endpoint_uri = target.as_str().to_string();
        let use_tls = target.scheme() == "https";
        let mut base_endpoint = Endpoint::from_shared(endpoint_uri.clone())
            .map_err(|e| {
                ZecliError::Network(format!("invalid gRPC endpoint '{endpoint_uri}': {e}"))
            })?
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(90));

        if use_tls {
            let tls = ClientTlsConfig::new().with_webpki_roots();
            base_endpoint = base_endpoint
                .tls_config(tls)
                .map_err(|e| ZecliError::Network(format!("TLS configuration failed: {e}")))?;
        }

        let tor_client = self.client.clone();
        let connector = service_fn(move |uri: Uri| {
            let client = tor_client.clone();
            async move {
                let host = uri
                    .host()
                    .ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host")
                    })?
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });

                let stream = client.connect((host.as_str(), port)).await.map_err(|e| {
                    std::io::Error::other(format!(
                        "embedded Tor gRPC connect error: {}",
                        sanitize_untrusted_text(&e.to_string())
                    ))
                })?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        });

        base_endpoint
            .connect_with_connector(connector)
            .await
            .map_err(|e| {
                ZecliError::Network(format!(
                    "failed to connect via embedded Tor to lightwalletd: {}",
                    sanitize_untrusted_text(&e.to_string())
                ))
            })
    }

    /// Execute an HTTP/HTTPS request directly through this shared Arti circuit manager without
    /// opening any local listening proxy port.
    pub async fn http_request(
        &self,
        method: &str,
        url: &Url,
        headers: &reqwest::header::HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, String)> {
        let host = url
            .host_str()
            .ok_or_else(|| ZecliError::Usage(format!("URL '{url}' missing host")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let use_tls = url.scheme() == "https";
        let port = url
            .port_or_known_default()
            .unwrap_or(if use_tls { 443 } else { 80 });

        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let host_header = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };

        let mut req_builder = hyper::Request::builder()
            .method(method)
            .uri(path_and_query)
            .header("host", host_header)
            .header("connection", "close");
        for (name, val) in headers {
            req_builder = req_builder.header(name.as_str(), val.as_bytes());
        }
        let payload = Full::new(Bytes::from(body.unwrap_or_default()));
        let req = req_builder.body(payload).map_err(|e| {
            ZecliError::Network(format!("failed to construct HTTP request over Tor: {e}"))
        })?;

        let work = async {
            let stream = self.connect_stream(&host, port).await?;
            if use_tls {
                let server_name =
                    rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| {
                        ZecliError::Network(format!("invalid TLS server name '{host}': {e}"))
                    })?;
                let tls_stream = TlsConnector::from(self.tls_config.clone())
                    .connect(server_name, stream)
                    .await
                    .map_err(|e| {
                        ZecliError::Network(format!(
                            "TLS handshake over embedded Tor failed: {}",
                            sanitize_untrusted_text(&e.to_string())
                        ))
                    })?;
                run_http1_over_io(TokioIo::new(tls_stream), req).await
            } else {
                run_http1_over_io(TokioIo::new(stream), req).await
            }
        };

        tokio::time::timeout(Duration::from_secs(60), work)
            .await
            .map_err(|_| {
                ZecliError::Network(format!(
                    "HTTP request to {host} over embedded Tor timed out after 60s"
                ))
            })?
    }
}

#[cfg(feature = "embedded-tor")]
async fn run_http1_over_io<IO>(io: IO, req: hyper::Request<Full<Bytes>>) -> Result<(u16, String)>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| {
            ZecliError::Network(format!(
                "HTTP/1 handshake over embedded Tor failed: {}",
                sanitize_untrusted_text(&e.to_string())
            ))
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.map_err(|e| {
        ZecliError::Network(format!(
            "HTTP request over embedded Tor failed: {}",
            sanitize_untrusted_text(&e.to_string())
        ))
    })?;
    let status = resp.status().as_u16();
    let collected = resp.into_body().collect().await.map_err(|e| {
        ZecliError::Network(format!(
            "failed reading HTTP response body over embedded Tor: {}",
            sanitize_untrusted_text(&e.to_string())
        ))
    })?;
    let text = String::from_utf8_lossy(&collected.to_bytes()).into_owned();
    Ok((status, text))
}

/// Stub when compiled without `--features embedded-tor` (keeps default binary lean).
#[cfg(not(feature = "embedded-tor"))]
#[derive(Clone, Debug)]
pub struct TorTransport;

#[cfg(not(feature = "embedded-tor"))]
impl TorTransport {
    pub async fn bootstrap(_data_dir: &Path) -> Result<Self> {
        Err(ZecliError::Usage(
            "embedded Tor (--tor) requires building zecli with `--features embedded-tor` (or use `--proxy socks5h://127.0.0.1:9050` with an external Tor daemon)".into(),
        ))
    }

    pub async fn connect_grpc_channel(&self, _target: &Url) -> Result<Channel> {
        Err(ZecliError::Usage(
            "embedded Tor (--tor) is not enabled in this build; rebuild with `--features embedded-tor`".into(),
        ))
    }

    pub async fn http_request(
        &self,
        _method: &str,
        _url: &Url,
        _headers: &reqwest::header::HeaderMap,
        _body: Option<Vec<u8>>,
    ) -> Result<(u16, String)> {
        Err(ZecliError::Usage(
            "embedded Tor (--tor) is not enabled in this build; rebuild with `--features embedded-tor`".into(),
        ))
    }
}
