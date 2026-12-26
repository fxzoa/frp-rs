use crate::config::{ClientConfig, ProxyConfig};
use crate::protocol::{read_msg, write_msg, ControlMessage, DataStreamHeader};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::future::poll_fn;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{error, info, warn};
use url::Url;

pub async fn run_client(cfg: ClientConfig) -> Result<()> {
    let tcp = connect_via_optional_proxy(&cfg).await?;

    let tls_enabled = cfg
        .transport
        .as_ref()
        .and_then(|t| t.tls.as_ref())
        .map(|t| t.enable)
        .unwrap_or(false);

    if tls_enabled {
        let tls_cfg = cfg
            .transport
            .as_ref()
            .and_then(|t| t.tls.as_ref())
            .cloned()
            .unwrap_or_default();
        let connector = build_tls_connector(
            tls_cfg.trusted_ca_file.as_deref(),
            tls_cfg.insecure_skip_verify,
        )?;
        let tls_stream = connector.connect(&cfg.server_addr, tcp).await?;
        info!("connected to {}:{} (TLS), upgrading to wss://", cfg.server_addr, cfg.server_port);
        let raw_path = cfg
            .transport
            .as_ref()
            .map(|t| t.ws_path.as_str())
            .unwrap_or("/");
        let ws_path = if raw_path.starts_with('/') {
            raw_path.to_string()
        } else {
            format!("/{}", raw_path)
        };
        let ws_url = format!("wss://{}:{}{}", cfg.server_addr, cfg.server_port, ws_path);
        let (ws_stream, _) = tokio_tungstenite::client_async(&ws_url, tls_stream)
            .await
            .context("WebSocket (wss://) handshake failed")?;
        info!("connected to {} (wss://)", ws_url);
        let io = crate::ws::ws_to_io(ws_stream);
        run_session(io, cfg).await
    } else {
        info!("connected to {}:{} (plain TCP)", cfg.server_addr, cfg.server_port);
        run_session(tcp, cfg).await
    }
}

async fn connect_via_optional_proxy(cfg: &ClientConfig) -> Result<TcpStream> {
    let target = format!("{}:{}", cfg.server_addr, cfg.server_port);
    let proxy_url = cfg
        .transport
        .as_ref()
        .and_then(|t| t.proxy_url.as_deref())
        .filter(|s| !s.is_empty());

    let Some(proxy_str) = proxy_url else {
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

    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if !url.username().is_empty() {
        let creds = format!("{}:{}", url.username(), url.password().unwrap_or(""));
        let encoded = STANDARD.encode(creds.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = TokioBufReader::new(&mut stream);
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

    Ok(stream)
}

async fn run_session<S>(stream: S, cfg: ClientConfig) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = yamux::Connection::new(stream.compat(), yamux::Config::default(), yamux::Mode::Client);
    info!("[step 1] opening yamux control stream");
    let mut ctrl_stream = match poll_fn(|cx| conn.poll_new_outbound(cx)).await {
        Ok(s) => s,
        Err(e) => {
            error!("[step 1] failed to open yamux control stream: {:#}", e);
            return Err(e.into());
        }
    };
    info!("[step 2] yamux control stream opened");

    let token = cfg
        .auth
        .as_ref()
        .and_then(|a| a.token.clone())
        .unwrap_or_default();

    let proxies = cfg.proxies.clone();
    let mut handshake_fut = Box::pin(async move {
        info!("[step 3] sending Auth message");
        if let Err(e) = write_msg(&mut ctrl_stream, &ControlMessage::Auth { token }).await {
            error!("[step 3] failed to send Auth message: {:#}", e);
            return Err(e);
        }
        info!("[step 4] waiting for AuthResp");
        let auth_resp = match read_msg::<_, ControlMessage>(&mut ctrl_stream).await {
            Ok(msg) => msg,
            Err(e) => {
                error!("[step 4] failed to read AuthResp: {:#}", e);
                return Err(e);
            }
        };
        match auth_resp {
            ControlMessage::AuthResp { ok: true, .. } => info!("[step 5] authenticated with server"),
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

        let mut proxy_map: HashMap<String, ProxyConfig> = HashMap::new();
        for p in &proxies {
            if p.proxy_type != "tcp" {
                warn!("skipping unsupported proxy '{}' of type '{}'", p.name, p.proxy_type);
                continue;
            }
            info!("[step 6] registering proxy '{}' (local={}:{}, remotePort={})", p.name, p.local_ip, p.local_port, p.remote_port);
            if let Err(e) = write_msg(
                &mut ctrl_stream,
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
            let proxy_resp = match read_msg::<_, ControlMessage>(&mut ctrl_stream).await {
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
        Ok((ctrl_stream, proxy_map))
    });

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

    // Keep ctrl_stream alive in background
    tokio::spawn(async move {
        let _keep = ctrl_stream;
        futures::future::pending::<()>().await;
    });

    while let Some(inbound) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        let mut inbound = inbound?;
        let map = proxy_map.clone();
        tokio::spawn(async move {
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
        });
    }

    Ok(())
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

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}
