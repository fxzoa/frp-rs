use crate::config::{ClientConfig, ProxyConfig, ProxyType};
use crate::protocol::{read_msg, write_msg, ControlMessage, DataStreamHeader};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::future::poll_fn;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{error, info, warn};
use url::Url;

pub async fn run_client(cfg: ClientConfig) -> Result<()> {
    let tcp = connect_via_optional_proxy(&cfg).await?;

    if cfg.tls_enabled() {
        let io = connect_wss(&cfg, tcp).await?;
        run_session(io, cfg).await
    } else {
        info!("connected to {}:{} (plain TCP)", cfg.server_addr, cfg.server_port);
        run_session(tcp, cfg).await
    }
}

async fn connect_wss(cfg: &ClientConfig, tcp: TcpStream) -> Result<tokio::io::DuplexStream> {
    let tls_cfg = cfg.tls_config().cloned().unwrap_or_default();
    let connector = build_tls_connector(
        tls_cfg.trusted_ca_file.as_deref(),
        tls_cfg.insecure_skip_verify,
    )?;
    let tls_stream = connector.connect(&cfg.server_addr, tcp).await?;
    info!("connected to {}:{} (TLS), upgrading to wss://", cfg.server_addr, cfg.server_port);
    let ws_url = build_ws_url(&cfg.server_addr, cfg.server_port, cfg.ws_path());
    let (ws_stream, _) = tokio_tungstenite::client_async(&ws_url, tls_stream)
        .await
        .context("WebSocket (wss://) handshake failed")?;
    info!("connected to {} (wss://)", ws_url);
    Ok(crate::ws::ws_to_io(ws_stream))
}

fn build_ws_url(host: &str, port: u16, raw_path: &str) -> String {
    let ws_path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{}", raw_path)
    };
    format!("wss://{}:{}{}", host, port, ws_path)
}

async fn connect_via_optional_proxy(cfg: &ClientConfig) -> Result<TcpStream> {
    let target = format!("{}:{}", cfg.server_addr, cfg.server_port);
    let Some(proxy_str) = cfg.proxy_url() else {
        return TcpStream::connect(&target)
            .await
            .with_context(|| format!("failed to connect to {}", target));
    };

    let url = Url::parse(proxy_str).with_context(|| format!("invalid proxyURL: {}", proxy_str))?;
    let proxy_host = url.host_str().ok_or_else(|| anyhow!("proxyURL missing host"))?;
    let proxy_port = url.port_or_known_default().unwrap_or(8080);
    let proxy_addr = format!("{}:{}", proxy_host, proxy_port);

    info!("connecting to {} via HTTP proxy {}", target, proxy_addr);
    let mut stream = TcpStream::connect(&proxy_addr)
        .await
        .with_context(|| format!("failed to connect to HTTP proxy {}", proxy_addr))?;
    perform_http_connect(&mut stream, &target, &url).await?;
    Ok(stream)
}

async fn perform_http_connect(stream: &mut TcpStream, target: &str, proxy_url: &Url) -> Result<()> {
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if !proxy_url.username().is_empty() {
        let creds = format!("{}:{}", proxy_url.username(), proxy_url.password().unwrap_or(""));
        let encoded = STANDARD.encode(creds.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = TokioBufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    if !status_line.contains(" 200 ") {
        bail!("HTTP proxy CONNECT failed: {}", status_line.trim());
    }
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    Ok(())
}

pub(crate) async fn run_session<S>(stream: S, cfg: ClientConfig) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = yamux::Connection::new(stream.compat(), yamux::Config::default(), yamux::Mode::Client);
    info!("[step 1] opening yamux control stream");
    let ctrl_stream = match poll_fn(|cx| conn.poll_new_outbound(cx)).await {
        Ok(s) => s,
        Err(e) => {
            error!("[step 1] failed to open yamux control stream: {:#}", e);
            return Err(e.into());
        }
    };
    info!("[step 2] yamux control stream opened");

    let token = cfg.auth_token();
    let proxies = cfg.proxies.clone();
    let mut handshake_fut = Box::pin(perform_handshake(ctrl_stream, token, proxies));

    let (ctrl_stream, proxy_map) = loop {
        tokio::select! {
            res = &mut handshake_fut => {
                break res?;
            }
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                if inbound.is_none() {
                    bail!("yamux connection closed during handshake");
                }
            }
        }
    };
    info!("[step 9] entering yamux inbound stream loop");

    tokio::spawn(run_keepalive(ctrl_stream, Duration::from_secs(30)));

    while let Some(inbound) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        let inbound = inbound?;
        let map = proxy_map.clone();
        tokio::spawn(handle_inbound_stream(inbound, map));
    }

    Ok(())
}

async fn perform_handshake(
    mut ctrl_stream: yamux::Stream,
    token: String,
    proxies: Vec<ProxyConfig>,
) -> Result<(yamux::Stream, HashMap<String, ProxyConfig>)> {
    authenticate_session(&mut ctrl_stream, token).await?;
    let proxy_map = register_proxies(&mut ctrl_stream, &proxies).await?;
    Ok((ctrl_stream, proxy_map))
}

async fn authenticate_session(ctrl_stream: &mut yamux::Stream, token: String) -> Result<()> {
    info!("[step 3] sending Auth message");
    if let Err(e) = write_msg(ctrl_stream, &ControlMessage::Auth { token }).await {
        error!("[step 3] failed to send Auth message: {:#}", e);
        return Err(e);
    }
    info!("[step 4] waiting for AuthResp");
    let auth_resp = match read_msg::<_, ControlMessage>(ctrl_stream).await {
        Ok(msg) => msg,
        Err(e) => {
            error!("[step 4] failed to read AuthResp: {:#}", e);
            return Err(e);
        }
    };
    match auth_resp {
        ControlMessage::AuthResp { ok: true, .. } => {
            info!("[step 5] authenticated with server");
            Ok(())
        }
        ControlMessage::AuthResp { ok: false, error } => {
            let msg = error.unwrap_or_default();
            error!("[step 5] server rejected auth: {}", msg);
            bail!("server rejected auth: {}", msg);
        }
        other => {
            error!("[step 5] unexpected auth response: {:?}", other);
            bail!("unexpected auth response: {:?}", other);
        }
    }
}

async fn register_proxies(
    ctrl_stream: &mut yamux::Stream,
    proxies: &[ProxyConfig],
) -> Result<HashMap<String, ProxyConfig>> {
    let mut proxy_map: HashMap<String, ProxyConfig> = HashMap::new();
    for p in proxies {
        if p.proxy_type != ProxyType::Tcp {
            warn!("skipping unsupported proxy '{}' of type '{:?}'", p.name, p.proxy_type);
            continue;
        }
        info!(
            "[step 6] registering proxy '{}' (local={}:{}, remotePort={})",
            p.name, p.local_ip, p.local_port, p.remote_port
        );
        if let Err(e) = write_msg(
            ctrl_stream,
            &ControlMessage::NewProxy {
                name: p.name.clone(),
                remote_port: p.remote_port,
            },
        )
        .await
        {
            error!("[step 6] failed to send NewProxy for '{}': {:#}", p.name, e);
            return Err(e);
        }
        info!("[step 7] waiting for NewProxyResp for '{}'", p.name);
        let proxy_resp = match read_msg::<_, ControlMessage>(ctrl_stream).await {
            Ok(msg) => msg,
            Err(e) => {
                error!("[step 7] failed to read NewProxyResp for '{}': {:#}", p.name, e);
                return Err(e);
            }
        };
        match proxy_resp {
            ControlMessage::NewProxyResp { name, ok: true, .. } => {
                info!("[step 8] proxy '{}' active (remotePort={})", name, p.remote_port);
                proxy_map.insert(p.name.clone(), p.clone());
            }
            ControlMessage::NewProxyResp { name, ok: false, error } => {
                let msg = error.unwrap_or_default();
                error!("[step 8] failed to register proxy '{}': {}", name, msg);
                bail!("failed to register proxy '{}': {}", name, msg);
            }
            other => {
                error!("[step 8] unexpected NewProxyResp: {:?}", other);
                bail!("unexpected NewProxyResp: {:?}", other);
            }
        }
    }
    Ok(proxy_map)
}

async fn run_keepalive(mut ctrl_stream: yamux::Stream, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        if let Err(e) = write_msg(&mut ctrl_stream, &ControlMessage::Ping).await {
            warn!("keepalive Ping failed: {:#}", e);
            break;
        }
        match tokio::time::timeout(interval, read_msg::<_, ControlMessage>(&mut ctrl_stream)).await {
            Ok(Ok(ControlMessage::Pong)) => {}
            Ok(Ok(other)) => warn!("unexpected keepalive response: {:?}", other),
            Ok(Err(e)) => {
                warn!("keepalive Pong read failed: {:#}", e);
                break;
            }
            Err(_) => {
                warn!("keepalive Pong timed out");
                break;
            }
        }
    }
}

async fn handle_inbound_stream(mut inbound: yamux::Stream, map: HashMap<String, ProxyConfig>) {
    let header: DataStreamHeader = match read_msg(&mut inbound).await {
        Ok(h) => h,
        Err(e) => {
            warn!("failed to read DataStreamHeader: {}", e);
            return;
        }
    };
    let Some(proxy_cfg) = map.get(&header.proxy_name) else {
        warn!("unknown proxy_name '{}'", header.proxy_name);
        return;
    };
    let local_addr = format!("{}:{}", proxy_cfg.local_ip, proxy_cfg.local_port);
    match TcpStream::connect(&local_addr).await {
        Ok(mut local_tcp) => {
            let mut inbound_compat = inbound.compat();
            if let Err(e) = tokio::io::copy_bidirectional(&mut local_tcp, &mut inbound_compat).await {
                warn!("local relay '{}' ended: {}", header.proxy_name, e);
            }
        }
        Err(e) => warn!("failed to connect to local {}: {}", local_addr, e),
    }
}

fn build_tls_connector(
    trusted_ca: Option<&str>,
    insecure_skip_verify: bool,
) -> Result<tokio_native_tls::TlsConnector> {
    let mut builder = native_tls::TlsConnector::builder();
    if insecure_skip_verify {
        builder.danger_accept_invalid_certs(true);
    }
    if let Some(ca_path) = trusted_ca {
        let pem = std::fs::read(ca_path).with_context(|| format!("read CA file: {}", ca_path))?;
        let cert = native_tls::Certificate::from_pem(&pem)
            .with_context(|| format!("parse CA cert: {}", ca_path))?;
        builder.add_root_certificate(cert);
    }
    let inner = builder.build().context("build native-tls connector")?;
    Ok(tokio_native_tls::TlsConnector::from(inner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ws_url_normalizes_leading_slash() {
        assert_eq!(build_ws_url("example.com", 443, "/"), "wss://example.com:443/");
        assert_eq!(build_ws_url("example.com", 8443, "tunnel"), "wss://example.com:8443/tunnel");
        assert_eq!(build_ws_url("example.com", 8443, "/tunnel"), "wss://example.com:8443/tunnel");
    }
}
