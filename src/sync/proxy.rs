use crate::config::validate_proxy_url;
use crate::error::{Result, ZecliError};
use crate::sync::tor::NetworkTransport;
use hyper_util::rt::TokioIo;
use tokio_socks::tcp::Socks5Stream;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use tower::service_fn;
use url::Url;

/// Build a hardened tonic Channel over the selected shared NetworkTransport (direct, SOCKS5h, or embedded Arti Tor).
pub async fn connect_channel_with_transport(
    target: &Url,
    transport: &NetworkTransport,
) -> Result<Channel> {
    match transport {
        NetworkTransport::Direct => connect_channel(target, None).await,
        NetworkTransport::Socks5h(proxy) => connect_channel(target, Some(proxy.as_str())).await,
        NetworkTransport::EmbeddedTor(tor) => tor.connect_grpc_channel(target).await,
    }
}

/// Build a hardened tonic Channel using pure-Rust TLS (rustls + ring + webpki-roots),
/// optionally tunneling over a SOCKS5h/Tor proxy while letting tonic perform TLS + SNI over the proxied TCP stream.
pub async fn connect_channel(target: &Url, proxy: Option<&str>) -> Result<Channel> {
    let endpoint_uri = target.as_str().to_string();
    let use_tls = target.scheme() == "https";
    let mut base_endpoint = Endpoint::from_shared(endpoint_uri.clone())
        .map_err(|e| ZecliError::Network(format!("invalid gRPC endpoint '{endpoint_uri}': {e}")))?
        .connect_timeout(std::time::Duration::from_secs(15))
        .timeout(std::time::Duration::from_secs(60));

    if use_tls {
        let tls = ClientTlsConfig::new().with_webpki_roots();
        base_endpoint = base_endpoint
            .tls_config(tls)
            .map_err(|e| ZecliError::Network(format!("TLS configuration failed: {e}")))?;
    }

    let Some(proxy_raw) = proxy else {
        return base_endpoint
            .connect()
            .await
            .map_err(|e| ZecliError::Network(format!("failed to connect to lightwalletd: {e}")));
    };

    let proxy_url = validate_proxy_url(proxy_raw)?;
    let proxy_host = proxy_url
        .host_str()
        .ok_or_else(|| ZecliError::Usage("proxy URL missing host".into()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let proxy_port = proxy_url
        .port()
        .ok_or_else(|| ZecliError::Usage("proxy URL missing port".into()))?;

    let connector = service_fn(move |uri: Uri| {
        let proxy_addr = (proxy_host.clone(), proxy_port);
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

            // Pass target (host, port) as string tuple so SOCKS5h resolves DNS remotely over proxy (zero local DNS leak).
            // Tonic layers its own TLS + SNI over the returned TokioIo<Socks5Stream> when ClientTlsConfig is configured.
            let socks =
                Socks5Stream::connect((proxy_addr.0.as_str(), proxy_addr.1), (host.as_str(), port))
                    .await
                    .map_err(|e| std::io::Error::other(format!("SOCKS5h proxy error: {e}")))?;

            Ok::<_, std::io::Error>(TokioIo::new(socks))
        }
    });

    base_endpoint
        .connect_with_connector(connector)
        .await
        .map_err(|e| {
            ZecliError::Network(format!("failed to connect via proxy to lightwalletd: {e}"))
        })
}
