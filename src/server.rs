use crate::config::ServerConfig;
use crate::protocol::{read_msg, write_msg, ControlMessage, DataStreamHeader};
use anyhow::{anyhow, bail, Context, Result};
use futures::future::poll_fn;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::{error, info, warn};

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let addr = format!("{}:{}", cfg.bind_addr, cfg.bind_port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("failed to bind server on {}", addr))?;

    let tls_acceptor = match cfg.transport.as_ref().and_then(|t| t.tls.as_ref()) {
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
            Some(TlsAcceptor::from(Arc::new(server_cfg)))
        }
        _ => {
            info!("TLS disabled on server ({})", addr);
            None
        }
    };

    let ws_enabled = cfg.transport.as_ref().map(|t| t.ws).unwrap_or(false);
    if tls_acceptor.is_none() && ws_enabled {
        info!("Plain WebSocket (ws://) enabled on server ({})", addr);
    }

    let expected_token = cfg
        .auth
        .as_ref()
        .and_then(|a| a.token.clone())
        .unwrap_or_default();

    loop {
        let (tcp, peer) = listener.accept().await?;
        let acceptor = tls_acceptor.clone();
        let token = expected_token.clone();

        tokio::spawn(async move {
            info!("incoming client connection from {}", peer);
            let res = match acceptor {
                Some(acc) => match acc.accept(tcp).await {
                    Ok(tls_stream) => match tokio_tungstenite::accept_async(tls_stream).await {
                        Ok(ws_stream) => {
                            info!("upgraded {} to wss://", peer);
                            let io = crate::ws::ws_to_io(ws_stream);
                            handle_client(io, token).await
                        }
                        Err(e) => {
                            warn!("WebSocket (wss://) handshake failed from {}: {}", peer, e);
                            return;
                        }
                    },
                    Err(e) => {
                        warn!("TLS handshake failed from {}: {}", peer, e);
                        return;
                    }
                },
                None if ws_enabled => match tokio_tungstenite::accept_async(tcp).await {
                    Ok(ws_stream) => {
                        info!("upgraded {} to ws://", peer);
                        let io = crate::ws::ws_to_io(ws_stream);
                        handle_client(io, token).await
                    }
                    Err(e) => {
                        warn!("WebSocket (ws://) handshake failed from {}: {}", peer, e);
                        return;
                    }
                },
                None => handle_client(tcp, token).await,
            };
            if let Err(e) = res {
                warn!("client session {} ended: {:#}", peer, e);
            }
        });
    }
}

async fn handle_client<S>(stream: S, expected_token: String) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = yamux::Connection::new(stream.compat(), yamux::Config::default(), yamux::Mode::Server);

    info!("[step 1] waiting for inbound yamux control stream");
    let mut ctrl_stream = match poll_fn(|cx| conn.poll_next_inbound(cx)).await {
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

    // 1. Authenticate (drive yamux connection concurrently)
    let mut auth_fut = Box::pin(async move {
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
                    let _ = write_msg(
                        &mut ctrl_stream,
                        &ControlMessage::AuthResp {
                            ok: false,
                            error: Some("invalid token".to_string()),
                        },
                    )
                    .await;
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
            }
            other => {
                error!("[step 4] expected Auth message, got {:?}", other);
                bail!("expected Auth message, got {:?}", other);
            }
        }
        Ok(ctrl_stream)
    });

    let mut ctrl_stream = loop {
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

    // Channel for proxy listeners to request a new outbound yamux stream
    let (stream_req_tx, mut stream_req_rx) = mpsc::channel::<(String, TcpStream)>(128);

    // Spawn control loop reading NewProxy / Ping from ctrl_stream
    let (ctrl_err_tx, mut ctrl_err_rx) = mpsc::channel::<anyhow::Error>(1);
    let req_tx_clone = stream_req_tx.clone();
    tokio::spawn(async move {
        let mut active_listeners = Vec::new();
        loop {
            match read_msg::<_, ControlMessage>(&mut ctrl_stream).await {
                Ok(ControlMessage::NewProxy { name, remote_port }) => {
                    match TcpListener::bind(("0.0.0.0", remote_port)).await {
                        Ok(proxy_listener) => {
                            info!("registered proxy '{}' on 0.0.0.0:{}", name, remote_port);
                            let _ = write_msg(
                                &mut ctrl_stream,
                                &ControlMessage::NewProxyResp {
                                    name: name.clone(),
                                    ok: true,
                                    error: None,
                                },
                            )
                            .await;
                            let tx = req_tx_clone.clone();
                            let pname = name.clone();
                            let handle = tokio::spawn(async move {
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
                            });
                            active_listeners.push(handle);
                        }
                        Err(e) => {
                            warn!("failed to bind proxy '{}' on {}: {}", name, remote_port, e);
                            let _ = write_msg(
                                &mut ctrl_stream,
                                &ControlMessage::NewProxyResp {
                                    name,
                                    ok: false,
                                    error: Some(e.to_string()),
                                },
                            )
                            .await;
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
    });

    // Drive yamux connection: handle inbound (drain/ignore) and outbound stream requests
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
                let mut outbound = poll_fn(|cx| conn.poll_new_outbound(cx)).await?;
                tokio::spawn(async move {
                    if let Err(e) = write_msg(&mut outbound, &DataStreamHeader { proxy_name }).await {
                        warn!("failed to write stream header: {}", e);
                        return;
                    }
                    let mut user_tcp = user_tcp;
                    let mut outbound_compat = outbound.compat();
                    if let Err(e) = tokio::io::copy_bidirectional(&mut user_tcp, &mut outbound_compat).await {
                        warn!("proxy relay ended: {}", e);
                    }
                });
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

    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls ServerConfig")?;
    Ok(cfg)
}
