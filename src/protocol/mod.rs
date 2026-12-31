use anyhow::{bail, Context, Result};
use futures::future::poll_fn;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::future::Future;

const MAX_FRAME_SIZE: usize = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ControlMessage {
    Auth { token: String },
    AuthResp { ok: bool, error: Option<String> },
    NewProxy { name: String, remote_port: u16 },
    NewProxyResp { name: String, ok: bool, error: Option<String> },
    Ping,
    Pong,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DataStreamHeader {
    pub proxy_name: String,
}

pub async fn write_msg<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(msg).context("failed to serialize message")?;
    let len = bytes.len();
    if len > MAX_FRAME_SIZE {
        bail!("message too large: {} bytes", len);
    }
    writer.write_all(&(len as u32).to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_msg<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        bail!("incoming message too large: {} bytes", len);
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let msg = serde_json::from_slice(&buf).context("failed to deserialize message")?;
    Ok(msg)
}

pub async fn drive_yamux_until<S, F, T>(
    conn: &mut yamux::Connection<S>,
    fut: F,
    closed_msg: &str,
) -> Result<T>
where
    S: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin,
    F: Future<Output = Result<T>>,
{
    let mut fut = Box::pin(fut);
    loop {
        tokio::select! {
            res = &mut fut => {
                return res;
            }
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                if inbound.is_none() {
                    bail!("{closed_msg}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
