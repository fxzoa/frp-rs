use anyhow::{bail, Context, Result};
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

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

#[cfg(test)]
mod tests {
    use super::*;
    use futures::io::Cursor;

    #[tokio::test]
    async fn control_message_round_trip() {
        let mut buf = Vec::new();
        let msg = ControlMessage::NewProxy {
            name: "ssh".to_string(),
            remote_port: 6000,
        };
        write_msg(&mut buf, &msg).await.unwrap();

        let mut reader = Cursor::new(buf);
        let decoded: ControlMessage = read_msg(&mut reader).await.unwrap();
        match decoded {
            ControlMessage::NewProxy { name, remote_port } => {
                assert_eq!(name, "ssh");
                assert_eq!(remote_port, 6000);
            }
            other => panic!("unexpected message: {:?}", other),
        }
    }

    #[tokio::test]
    async fn data_stream_header_round_trip() {
        let mut buf = Vec::new();
        write_msg(
            &mut buf,
            &DataStreamHeader {
                proxy_name: "web".to_string(),
            },
        )
        .await
        .unwrap();

        let mut reader = Cursor::new(buf);
        let decoded: DataStreamHeader = read_msg(&mut reader).await.unwrap();
        assert_eq!(decoded.proxy_name, "web");
    }

    #[tokio::test]
    async fn read_msg_rejects_oversized_frame() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME_SIZE as u32) + 1).to_be_bytes());
        let mut reader = Cursor::new(buf);
        let err = read_msg::<_, ControlMessage>(&mut reader).await.unwrap_err();
        assert!(err.to_string().contains("too large"));
    }
}
