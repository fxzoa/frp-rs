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
