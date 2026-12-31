use super::*;
use tokio::net::TcpListener;

#[test]
fn build_ws_url_normalizes_leading_slash() {
    assert_eq!(build_ws_url("example.com", 443, "/"), "wss://example.com:443/");
    assert_eq!(build_ws_url("example.com", 8443, "tunnel"), "wss://example.com:8443/tunnel");
    assert_eq!(build_ws_url("example.com", 8443, "/tunnel"), "wss://example.com:8443/tunnel");
}

#[tokio::test]
async fn perform_http_connect_sends_basic_auth_and_accepts_200() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut reader = TokioBufReader::new(&mut sock);
        let mut raw = String::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
            raw.push_str(&line);
        }
        assert!(raw.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        let expected_b64 = STANDARD.encode(b"user:pass");
        assert!(raw.contains(&format!("Proxy-Authorization: Basic {expected_b64}\r\n")));

        let (_, mut writer) = reader.into_inner().split();
        writer
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let proxy_url = Url::parse("http://user:pass@127.0.0.1:8080").unwrap();
    perform_http_connect(&mut client, "example.com:443", &proxy_url)
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn perform_http_connect_rejects_non_200() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut reader = TokioBufReader::new(&mut sock);
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
        }
        let (_, mut writer) = reader.into_inner().split();
        writer
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let proxy_url = Url::parse("http://127.0.0.1:8080").unwrap();
    let err = perform_http_connect(&mut client, "example.com:443", &proxy_url)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("403 Forbidden"));
    server.await.unwrap();
}
