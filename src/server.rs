use crate::config::ServerConfig;
use crate::protocol::{read_msg, write_msg, ControlMessage, DataStreamHeader};
use anyhow::{anyhow, bail, Context, Result};
use futures::future::poll_fn;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{error, info, warn};

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let addr = format!("{}:{}", cfg.bind_addr, cfg.bind_port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind server on {}", addr))?;

    let tls_acceptor = build_tls_acceptor(&cfg, &addr)?;
    let ws_enabled = cfg.ws_enabled();
    if tls_acceptor.is_none() && ws_enabled {
        info!("Plain WebSocket (ws://) enabled on server ({})", addr);
    }
    let expected_token = cfg.auth_token();

    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = tls_acceptor.clone();
        let token = expected_token.clone();

        tokio::spawn(async move {
            info!("incoming client connection from {}", peer);
            let res = match acceptor {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(tls_stream) => accept_ws_and_handle(tls_stream, peer, token, "wss://").await,
                    Err(e) => {
                        warn!("TLS handshake failed from {}: {}", peer, e);
                        return;
                    }
                },
                None if ws_enabled => accept_ws_and_handle(tcp, peer, token, "ws://").await,
                None => handle_client(tcp, token).await,
            };
            if let Err(e) = res {
                warn!("client session {} ended: {:#}", peer, e);
            }
        });
    }
}

fn build_tls_acceptor(cfg: &ServerConfig, addr: &str) -> Result<Option<TlsAcceptor>> {
    match cfg.tls_config() {
        Some(tls) if tls.force => {
            let cert_path = tls
                .cert_file
                .as_deref()
                .ok_or_else(|| anyhow!("transport.tls.certFile is required when force=true"))?;
            let key_path = tls
                .key_file
                .as_deref()
                .ok_or_else(|| anyhow!("transport.tls.keyFile is required when force=true"))?;
            let server_cfg = load_tls_config(cert_path, key_path)?;
            info!("TLS enabled on server ({})", addr);
            Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
        }
        _ => {
            info!("TLS disabled on server ({})", addr);
            Ok(None)
        }
    }
}

async fn accept_ws_and_handle<S>(stream: S, peer: SocketAddr, token: String, scheme: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ws_stream = match tokio_tungstenite::accept_async(stream).await {
        Ok(ws) => ws,
        Err(e) => {
            warn!("WebSocket ({}) handshake failed from {}: {}", scheme, peer, e);
            return Ok(());
        }
    };
    info!("upgraded {} to {}", peer, scheme);
    let io = crate::ws::ws_to_io(ws_stream);
    handle_client(io, token).await
}

async fn handle_client<S>(stream: S, expected_token: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = yamux::Connection::new(stream.compat(), yamux::Config::default(), yamux::Mode::Server);

    info!("[step 1] waiting for inbound yamux control stream");
    let ctrl_stream = match poll_fn(|cx| conn.poll_next_inbound(cx)).await {
        Some(Ok(s)) => s,
        Some(Err(e)) => {
            error!("[step 1] yamux inbound stream error: {:#}", e);
            return Err(e.into());
        }
        None => {
            error!("[step 1] client closed before opening control stream");
            bail!("client closed before opening control stream");
        }
    };
    info!("[step 2] inbound yamux control stream opened");

    let mut auth_fut = Box::pin(authenticate_client(ctrl_stream, expected_token));
    let ctrl_stream = loop {
        tokio::select! {
            res = &mut auth_fut => {
                break res?;
            }
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                if inbound.is_none() {
                    bail!("yamux connection closed during auth");
                }
            }
        }
    };

    let (stream_req_tx, mut stream_req_rx) = mpsc::channel::<(String, TcpStream)>(128);
    let (ctrl_err_tx, mut ctrl_err_rx) = mpsc::channel::<anyhow::Error>(1);
    tokio::spawn(run_control_loop(ctrl_stream, stream_req_tx, ctrl_err_tx));

    loop {
        tokio::select! {
            err = ctrl_err_rx.recv() => {
                if let Some(e) = err {
                    return Err(e);
                }
                break;
            }
            req = stream_req_rx.recv() => {
                let Some((proxy_name, user_tcp)) = req else { break; };
                let outbound = poll_fn(|cx| conn.poll_new_outbound(cx)).await?;
                tokio::spawn(relay_outbound_stream(outbound, proxy_name, user_tcp));
            }
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                match inbound {
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                    None => break,
                }
            }
        }
    }

    Ok(())
}

async fn authenticate_client(
    mut ctrl_stream: yamux::Stream,
    expected_token: String,
) -> Result<yamux::Stream> {
    info!("[step 3] reading Auth message");
    let auth_msg: ControlMessage = match read_msg(&mut ctrl_stream).await {
        Ok(m) => m,
        Err(e) => {
            error!("[step 3] failed to read Auth message: {:#}", e);
            return Err(e);
        }
    };
    info!("[step 4] received Auth message");
    match auth_msg {
        ControlMessage::Auth { token } => {
            if !expected_token.is_empty() && token != expected_token {
                error!("[step 4] authentication failed: invalid token");
                if let Err(e) = write_msg(
                    &mut ctrl_stream,
                    &ControlMessage::AuthResp {
                        ok: false,
                        error: Some("invalid token".to_string()),
                    },
                )
                .await
                {
                    warn!("[step 4] failed to send AuthResp (ok=false): {:#}", e);
                } else {
                    // Yield briefly while handle_client drives yamux so the client receives AuthResp.
                    let _ = futures::io::AsyncWriteExt::close(&mut ctrl_stream).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                bail!("authentication failed: invalid token");
            }
            info!("[step 5] sending AuthResp (ok=true)");
            if let Err(e) = write_msg(
                &mut ctrl_stream,
                &ControlMessage::AuthResp {
                    ok: true,
                    error: None,
                },
            )
            .await
            {
                error!("[step 5] failed to send AuthResp: {:#}", e);
                return Err(e);
            }
            info!("[step 6] client authenticated");
            Ok(ctrl_stream)
        }
        other => {
            error!("[step 4] expected Auth message, got {:?}", other);
            bail!("expected Auth message, got {:?}", other);
        }
    }
}

async fn run_control_loop(
    mut ctrl_stream: yamux::Stream,
    stream_req_tx: mpsc::Sender<(String, TcpStream)>,
    ctrl_err_tx: mpsc::Sender<anyhow::Error>,
) {
    let mut active_listeners = Vec::new();
    loop {
        match read_msg::<_, ControlMessage>(&mut ctrl_stream).await {
            Ok(ControlMessage::NewProxy { name, remote_port }) => {
                match TcpListener::bind(("0.0.0.0", remote_port)).await {
                    Ok(proxy_listener) => {
                        info!("registered proxy '{}' on 0.0.0.0:{}", name, remote_port);
                        if let Err(e) = write_msg(
                            &mut ctrl_stream,
                            &ControlMessage::NewProxyResp {
                                name: name.clone(),
                                ok: true,
                                error: None,
                            },
                        )
                        .await
                        {
                            warn!("failed to send NewProxyResp (ok=true) for '{}': {:#}", name, e);
                        }
                        active_listeners.push(spawn_proxy_listener(
                            proxy_listener,
                            name,
                            stream_req_tx.clone(),
                        ));
                    }
                    Err(e) => {
                        warn!("failed to bind proxy '{}' on {}: {}", name, remote_port, e);
                        if let Err(write_err) = write_msg(
                            &mut ctrl_stream,
                            &ControlMessage::NewProxyResp {
                                name: name.clone(),
                                ok: false,
                                error: Some(e.to_string()),
                            },
                        )
                        .await
                        {
                            warn!(
                                "failed to send NewProxyResp (ok=false) for '{}': {:#}",
                                name, write_err
                            );
                        }
                    }
                }
            }
            Ok(ControlMessage::Ping) => {
                if let Err(e) = write_msg(&mut ctrl_stream, &ControlMessage::Pong).await {
                    let _ = ctrl_err_tx.send(e).await;
                    break;
                }
            }
            Ok(other) => {
                warn!("unexpected control message: {:?}", other);
            }
            Err(e) => {
                let _ = ctrl_err_tx.send(e).await;
                break;
            }
        }
    }
    for h in active_listeners {
        h.abort();
    }
}

fn spawn_proxy_listener(
    proxy_listener: TcpListener,
    pname: String,
    tx: mpsc::Sender<(String, TcpStream)>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match proxy_listener.accept().await {
                Ok((user_tcp, user_addr)) => {
                    info!("proxy '{}' accepted {}", pname, user_addr);
                    if tx.send((pname.clone(), user_tcp)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    error!("proxy '{}' accept error: {}", pname, e);
                    break;
                }
            }
        }
    })
}

async fn relay_outbound_stream(
    mut outbound: yamux::Stream,
    proxy_name: String,
    mut user_tcp: TcpStream,
) {
    if let Err(e) = write_msg(&mut outbound, &DataStreamHeader { proxy_name }).await {
        warn!("failed to write stream header: {}", e);
        return;
    }
    let mut outbound_compat = outbound.compat();
    if let Err(e) = tokio::io::copy_bidirectional(&mut user_tcp, &mut outbound_compat).await {
        warn!("proxy relay ended: {}", e);
    }
}

fn load_tls_config(cert_path: &str, key_path: &str) -> Result<rustls::ServerConfig> {
    let cert_file = File::open(cert_path).with_context(|| format!("open cert: {}", cert_path))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse cert PEM")?;

    let key_file = File::open(key_path).with_context(|| format!("open key: {}", key_path))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("parse key PEM")?
        .ok_or_else(|| anyhow!("no private key found in {}", key_path))?;

    // Keep ring provider to avoid C/CMake build deps from aws-lc-rs
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .context("configure rustls protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls ServerConfig")?;
    Ok(cfg)
}
