use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// Bridge a WebSocketStream into a standard AsyncRead + AsyncWrite DuplexStream
/// so yamux can run transparently over wss://.
pub fn ws_to_io<S>(ws: WebSocketStream<S>) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (io_side, mut pump_side) = tokio::io::duplex(64 * 1024);
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut pump_read, mut pump_write) = tokio::io::split(pump_side);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                n = pump_read.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => {
                            let _ = ws_sink.close().await;
                            break;
                        }
                        Ok(n) => {
                            if ws_sink.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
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
                            let _ = ws_sink.send(Message::Pong(p)).await;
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
    });

    io_side
}
