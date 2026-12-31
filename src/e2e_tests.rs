use crate::client::run_session;
use crate::config::{AuthConfig, ClientConfig, ProxyConfig, ProxyType, ServerConfig, ServerTransportConfig};
use crate::server::run_server;
use crate::ws::ws_to_io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

async fn spawn_echo_server() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo server");
    let port = listener.local_addr().expect("echo local_addr").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

async fn retry_async<T, F, Fut>(label: &str, mut op: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    for _ in 0..40 {
        if let Some(val) = op().await {
            return val;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {label}");
}

async fn connect_with_retry(addr: &str) -> TcpStream {
    retry_async(&format!("listener at {addr}"), || async {
        TcpStream::connect(addr).await.ok()
    })
    .await
}

async fn connect_ws_with_retry(url: &str) -> tokio::io::DuplexStream {
    retry_async(&format!("WebSocket server at {url}"), || async {
        let (ws_stream, _) = tokio_tungstenite::connect_async(url).await.ok()?;
        Some(ws_to_io(ws_stream))
    })
    .await
}

fn make_server_cfg(bind_port: u16, token: &str) -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".to_string(),
        bind_port,
        auth: Some(AuthConfig {
            token: Some(token.to_string()),
        }),
        transport: Some(ServerTransportConfig {
            ws: true,
            tls: None,
        }),
    }
}

fn make_client_cfg(server_port: u16, token: &str, local_port: u16, remote_port: u16) -> ClientConfig {
    ClientConfig {
        server_addr: "127.0.0.1".to_string(),
        server_port,
        auth: Some(AuthConfig {
            token: Some(token.to_string()),
        }),
        transport: None,
        proxies: vec![ProxyConfig {
            name: "echo-e2e".to_string(),
            proxy_type: ProxyType::Tcp,
            local_ip: "127.0.0.1".to_string(),
            local_port,
            remote_port,
        }],
    }
}

#[tokio::test]
async fn e2e_ws_echo_round_trip() {
    let (echo_port, echo_task) = spawn_echo_server().await;
    let server_port = free_port();
    let remote_port = free_port();

    let server_cfg = make_server_cfg(server_port, "e2e-secret");
    let server_task = tokio::spawn(async move {
        let _ = run_server(server_cfg).await;
    });

    let ws_url = format!("ws://127.0.0.1:{server_port}/");
    let io = connect_ws_with_retry(&ws_url).await;
    let client_cfg = make_client_cfg(server_port, "e2e-secret", echo_port, remote_port);
    let client_task = tokio::spawn(async move { run_session(io, client_cfg).await });

    let proxy_addr = format!("127.0.0.1:{remote_port}");
    let mut user_stream = connect_with_retry(&proxy_addr).await;

    let payload = b"hello frp_rs ws e2e";
    user_stream.write_all(payload).await.expect("write payload");
    user_stream.flush().await.expect("flush payload");

    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), user_stream.read_exact(&mut received))
        .await
        .expect("read timeout")
        .expect("read echoed payload");
    assert_eq!(received.as_slice(), payload);

    drop(user_stream);
    client_task.abort();
    server_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn e2e_ws_rejects_invalid_token() {
    let server_port = free_port();
    let remote_port = free_port();

    let server_cfg = make_server_cfg(server_port, "expected-token");
    let server_task = tokio::spawn(async move {
        let _ = run_server(server_cfg).await;
    });

    let ws_url = format!("ws://127.0.0.1:{server_port}/");
    let io = connect_ws_with_retry(&ws_url).await;
    let client_cfg = make_client_cfg(server_port, "wrong-token", 1, remote_port);

    let err = tokio::time::timeout(Duration::from_secs(5), run_session(io, client_cfg))
        .await
        .expect("auth timeout")
        .expect_err("expected auth rejection");
    assert!(
        err.to_string().contains("rejected auth"),
        "unexpected error: {err:#}"
    );

    server_task.abort();
}
