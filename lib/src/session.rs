/*!
 * Framing and outbound queues used by every long-lived TCP session (Node sessions, Node-to-Node
 * pairings and user-to-user flooding).
 *
 * Every frame is `u32` (big endian) length followed by a serialized [Message]. Frames are what keeps
 * two consecutive messages from being merged (or split) by TCP.
 */

use std::{
    io::{
        Error,
        ErrorKind::{InvalidData, UnexpectedEof},
    },
    sync::{Arc, Mutex, MutexGuard},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::tcp::OwnedWriteHalf,
    sync::mpsc,
    task::JoinHandle,
};

use crate::{BUFFER_DEFAULT_SIZE, Message};

/// Biggest frame accepted. It must fit under [BUFFER_DEFAULT_SIZE].
pub const FRAME_MAX_SIZE: usize = BUFFER_DEFAULT_SIZE;
/// How many unexpected or invalid messages a Node tolerates from a user before it disconnects it.
pub const MAX_STRIKES: u32 = 5;
/// How many serialized messages may wait on a connection before new ones are dropped.
pub const OUTBOX_CAPACITY: usize = 256;

/// Queue of already serialized frames waiting to be written to a peer.
pub type Outbox = mpsc::Sender<Arc<Vec<u8>>>;

/// Locks a mutex, recovering the data if another thread panicked while holding it.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Serializes a [Message] into the bytes of a frame payload.
pub fn encode(message: &Message) -> Result<Arc<Vec<u8>>, Error> {
    let bytes = Message::serialize(message)
        .map_err(|_| Error::new(InvalidData, "Could not serialize Message"))?;
    Ok(Arc::new(bytes.to_vec()))
}

/// Writes one frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), Error> {
    if payload.len() > FRAME_MAX_SIZE {
        return Err(Error::new(
            InvalidData,
            "Frame is bigger than the maximum size",
        ));
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// Reads one frame. A peer closing the connection between frames is an [UnexpectedEof] error.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, Error> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(Error::new(UnexpectedEof, "Received an empty frame"));
    }
    if len > FRAME_MAX_SIZE {
        return Err(Error::new(
            InvalidData,
            "Frame is bigger than the maximum size",
        ));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Serializes and writes a [Message] as a single frame.
pub async fn send_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
) -> Result<(), Error> {
    write_frame(writer, &encode(message)?).await
}

/// Reads a single frame and deserializes it into a [Message].
pub async fn recv_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Message, Error> {
    Message::deserialize(&read_frame(reader).await?)
}

/// Spawns a task that writes every queued frame into `writer`, returns the queue to feed it.
/// The task ends (closing the write half) when every [Outbox] clone is dropped or a write fails.
pub fn spawn_writer(mut writer: OwnedWriteHalf) -> (Outbox, JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<Arc<Vec<u8>>>(OUTBOX_CAPACITY);
    let handle = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });
    (tx, handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ping, client::ClientMessage};

    #[tokio::test]
    async fn frames_keep_message_boundaries() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        write_frame(&mut a, b"first").await.unwrap();
        write_frame(&mut a, b"second").await.unwrap();

        assert_eq!(read_frame(&mut b).await.unwrap(), b"first");
        assert_eq!(read_frame(&mut b).await.unwrap(), b"second");
    }

    #[tokio::test]
    async fn oversized_frames_are_rejected() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        assert!(
            write_frame(&mut a, &vec![0u8; FRAME_MAX_SIZE + 1])
                .await
                .is_err()
        );

        a.write_all(&((FRAME_MAX_SIZE as u32 + 1).to_be_bytes()))
            .await
            .unwrap();
        assert!(read_frame(&mut b).await.is_err());
    }

    #[tokio::test]
    async fn closed_connection_is_eof() {
        let (a, mut b) = tokio::io::duplex(1024);
        drop(a);
        let err = read_frame(&mut b).await.unwrap_err();
        assert_eq!(err.kind(), UnexpectedEof);
    }

    #[tokio::test]
    async fn messages_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let msg = Message::ClientMessage(ClientMessage::Ping(Ping::user()));
        send_message(&mut a, &msg).await.unwrap();
        assert_eq!(recv_message(&mut b).await.unwrap(), msg);
    }
}
