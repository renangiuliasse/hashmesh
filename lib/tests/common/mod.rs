#![allow(dead_code)]
//! Helpers shared by the integration tests.

use std::{future::Future, time::Duration};

use lib::{
    ClientPossibleArchitecture, MAC_SIZE, Message,
    client::{
        ClientMessage, User,
        p2p::{EncryptedMessage, MAC, UserID},
        send_default_hanshake,
    },
    fix_byte_buffer,
    node::NodeMessage,
    payload::{DeliveredPayload, message_len},
    session::{recv_message, send_message},
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

pub const WAIT: Duration = Duration::from_secs(3);

/// A text as an (unencrypted, null padded) message buffer.
pub fn text(msg: &str) -> EncryptedMessage {
    fix_byte_buffer(msg.as_bytes(), size_of::<EncryptedMessage>())
}

pub fn text_of(message: &EncryptedMessage) -> String {
    String::from_utf8_lossy(&message[..message_len(message)]).to_string()
}

/// A MAC that is different for every `seed`.
pub fn mac_of(seed: u8) -> MAC {
    [seed; MAC_SIZE]
}

pub async fn bind_local() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    (listener, addr)
}

/// Does the default handshake with `addr`, returning the stream and whatever answer arrived.
pub async fn handshake(
    addr: &str,
    user: &User,
    architecture: ClientPossibleArchitecture,
) -> (TcpStream, Message) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let (_, answer) = send_default_hanshake(&mut stream, user, architecture)
        .await
        .unwrap();
    (stream, answer)
}

/// Joins a Node, asserting that it was accepted.
pub async fn join(addr: &str, user: &User, architecture: ClientPossibleArchitecture) -> TcpStream {
    let (stream, answer) = handshake(addr, user, architecture).await;
    match answer {
        Message::NodeMessage(NodeMessage::NodeAckResponse(_)) => stream,
        other => panic!("Node did not accept the user: {other:?}"),
    }
}

pub async fn recv(stream: &mut TcpStream) -> Message {
    timeout(WAIT, recv_message(stream))
        .await
        .expect("timed out waiting for a message")
        .expect("could not receive a message")
}

pub async fn recv_delivery(stream: &mut TcpStream) -> DeliveredPayload {
    match recv(stream).await {
        Message::NodeMessage(NodeMessage::Delivery(payload)) => *payload,
        other => panic!("expected a delivery, got {other:?}"),
    }
}

pub async fn recv_denial(stream: &mut TcpStream) -> lib::DenialReason {
    match recv(stream).await {
        Message::NodeMessage(NodeMessage::Denial(denial)) => denial.reason,
        other => panic!("expected a denial, got {other:?}"),
    }
}

/// Asserts that nothing arrives for a moment.
pub async fn assert_silent(stream: &mut TcpStream) {
    if let Ok(message) = timeout(Duration::from_millis(400), recv_message(stream)).await {
        panic!("expected silence, got {message:?}");
    }
}

/// Waits until `condition` holds.
pub async fn eventually(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..100 {
        if condition() {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

pub async fn eventually_async<F: Future<Output = bool>>(what: &str, condition: impl Fn() -> F) {
    for _ in 0..100 {
        if condition().await {
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// A user sends `{ encrypted_msg, MAC }` to a Shout Node.
pub async fn shout(stream: &mut TcpStream, message: &str, seed: u8) {
    let message = Message::ClientMessage(ClientMessage::build_shout(text(message), mac_of(seed)));
    send_message(stream, &message).await.unwrap();
}

/// A user sends `{ encrypted_msg, MAC, dest }` to a Neighbour Node.
pub async fn post(stream: &mut TcpStream, dest: UserID, message: &str, seed: u8) {
    let message = Message::ClientMessage(ClientMessage::build_routed(
        text(message),
        mac_of(seed),
        dest,
    ));
    send_message(stream, &message).await.unwrap();
}
