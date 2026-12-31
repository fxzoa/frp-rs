use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::warn;

const DUPLEX_BUF_BYTES: usize = 64 * 1024;
const IO_CHUNK_BYTES: usize = 16 * 1024;

/// Bridge a WebSocketStream into a standard AsyncRead + AsyncWrite DuplexStream
/// so yamux can run transparently over wss://.
pub fn ws_to_io<S>(ws: WebSocketStream<S>) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (io_side, pump_side) = tokio::io::duplex(DUPLEX_BUF_BYTES);
    tokio::spawn(pump_ws_duplex(ws, pump_side));
    io_side
}

async fn pump_ws_duplex<S>(ws: WebSocketStream<S>, pump_side: DuplexStream)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut pump_read, mut pump_write) = tokio::io::split(pump_side);
    let mut buf = vec![0u8; IO_CHUNK_BYTES];

    loop {
        tokio::select! {
            n = pump_read.read(&mut buf) => {
                match n {
                    Ok(0) | Err(_) => {
                        let _ = ws_sink.close().await;
                        break;
                    }
                    Ok(n) => {
                        if let Err(e) = ws_sink.send(Message::Binary(buf[..n].to_vec().into())).await {
                            warn!("WebSocket binary send failed: {}", e);
                            break;
                        }
                    }
                }
            }
            msg = ws_stream.next() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        if pump_write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if let Err(e) = ws_sink.send(Message::Pong(p)).await {
                            warn!("WebSocket pong send failed: {}", e);
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        let _ = pump_write.shutdown().await;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn ws_to_io_bridges_binary_replies_pong_and_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let mut io = ws_to_io(ws);

            let mut buf = [0u8; 5];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");

            io.write_all(b"world").await.unwrap();
            io.flush().await.unwrap();

            // Wait until peer closes.
            let mut eof_buf = [0u8; 1];
            let n = io.read(&mut eof_buf).await.unwrap();
            assert_eq!(n, 0);
        });

        let url = format!("ws://{addr}/");
        let (mut client_ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        client_ws
            .send(Message::Binary(b"hello".to_vec().into()))
            .await
            .unwrap();

        let reply = client_ws.next().await.unwrap().unwrap();
        assert_eq!(reply, Message::Binary(b"world".to_vec().into()));

        client_ws
            .send(Message::Ping(b"ping-payload".to_vec().into()))
            .await
            .unwrap();
        let pong = client_ws.next().await.unwrap().unwrap();
        assert_eq!(pong, Message::Pong(b"ping-payload".to_vec().into()));

        client_ws.close(None).await.unwrap();
        server.await.unwrap();
    }
}
