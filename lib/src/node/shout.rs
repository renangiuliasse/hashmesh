/*!
 * The Shout architecture: users connect to a Node and everything a user sends (`{ encrypted_msg, MAC }`) is
 * broadcast by the Node to every other user connected to it. Only the users holding the key are able to
 * reveal the message, the Node (the "node in the middle") just sees ciphertext.
 *
 * The Node enforces its [NodeSettings]: the maximum amount of users (`user_count`), the format of user IDs
 * (`userid_format_rule`), the `rate_limit` and the `max_message_length` of messages. A message that breaks
 * a rule is not broadcast, and the sender is told why ([NodeMessage::Denial]).
 */

use std::{
    collections::HashMap,
    io::{
        Error,
        ErrorKind::{InvalidData, TimedOut},
    },
    sync::{Arc, Mutex},
    time::Instant,
};

use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    Message, NodePossibleArchitecture,
    client::{ClientMessage, p2p::UserID},
    node::{NodeAckResponse, NodeMessage, NodeSettings, RateLimiter, process_user_handshake},
    payload::EncryptedPayload,
    session::{MAX_STRIKES, Outbox, encode, lock, recv_message, spawn_writer},
};

struct Inner {
    settings: NodeSettings,
    users: Mutex<HashMap<UserID, Outbox>>,
    limiter: Mutex<RateLimiter>,
}

/// A Node serving the Shout architecture. Cloning it gives another handle to the same Node.
#[derive(Clone)]
pub struct ShoutNode {
    inner: Arc<Inner>,
}

impl ShoutNode {
    /// Builds the Node. Whatever architecture `settings` hold, this Node serves Shout.
    pub fn new(mut settings: NodeSettings) -> Result<Self, Error> {
        settings.architecture = NodePossibleArchitecture::Shout;
        settings.validate()?;

        let limiter = Mutex::new(settings.rate_limiter());
        Ok(ShoutNode {
            inner: Arc::new(Inner {
                settings,
                users: Mutex::new(HashMap::new()),
                limiter,
            }),
        })
    }

    pub fn settings(&self) -> &NodeSettings {
        &self.inner.settings
    }

    /// Amount of users connected right now.
    pub fn user_count(&self) -> usize {
        lock(&self.inner.users).len()
    }

    /// Accepts connections forever, serving each one on its own task.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), Error> {
        loop {
            let (stream, _) = listener.accept().await?;
            let node = self.clone();
            tokio::spawn(async move {
                let _ = node.handle_connection(stream).await;
            });
        }
    }

    /// Does the handshake with a connecting user and, if accepted, serves it until it disconnects.
    pub async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), Error> {
        let settings = &self.inner.settings;
        let first = timeout(settings.handshake_timeout(), recv_message(&mut stream))
            .await
            .map_err(|_| Error::new(TimedOut, "Peer took too long to send its handshake"))??;
        let Message::ClientMessage(ClientMessage::ClientDefaultHandshake(handshake)) = first else {
            return Err(Error::new(InvalidData, "Expected a default handshake"));
        };
        let mut user_id = handshake.get_own_id();

        let ack = NodeAckResponse::new(settings.clone());
        process_user_handshake(&mut stream, handshake, ack, |_| self.admit(&user_id)).await?;

        let (mut reader, writer) = stream.into_split();
        let (outbox, _writer_task) = spawn_writer(writer);
        if !self.register(user_id, outbox.clone()) {
            // somebody got in with the same ID while the handshake was being answered
            return Ok(());
        }

        let mut strikes = 0;
        while let Ok(message) = recv_message(&mut reader).await {
            let denied = match message {
                Message::ClientMessage(ClientMessage::ClientShout(payload)) => {
                    match self.check(&user_id, &payload) {
                        Ok(()) => {
                            self.broadcast(&user_id, *payload);
                            None
                        }
                        Err(reason) => Some(reason),
                    }
                }
                Message::ClientMessage(ClientMessage::ClientSetId(new_id)) => {
                    match self.rename(&user_id, new_id, &outbox) {
                        Ok(()) => {
                            user_id = new_id;
                            let ok = Message::NodeMessage(NodeMessage::IdChanged(new_id));
                            let _ = outbox.try_send(encode(&ok)?);
                            None
                        }
                        Err(reason) => Some(reason),
                    }
                }
                _ => Some("Unexpected message"),
            };
            if let Some(reason) = denied {
                let _ = outbox.try_send(encode(&NodeMessage::denial(reason))?);
                strikes += 1;
                if strikes >= MAX_STRIKES {
                    break;
                }
            }
        }

        lock(&self.inner.users).remove(&user_id);
        lock(&self.inner.limiter).forget(&user_id);
        Ok(())
    }

    fn admit(&self, id: &UserID) -> Result<(), String> {
        let users = lock(&self.inner.users);
        if users.contains_key(id) {
            return Err("A user with this ID is already connected".to_string());
        }
        match self.inner.settings.user_count {
            Some(max) if users.len() >= max as usize => Err("This Node is full".to_string()),
            _ => Ok(()),
        }
    }

    /// Gives the user `old` the ID `new`, if the Node accepts it and nobody else has it.
    fn rename(&self, old: &UserID, new: UserID, outbox: &Outbox) -> Result<(), &'static str> {
        self.inner.settings.check_user_id(&new)?;
        let mut users = lock(&self.inner.users);
        if new == *old {
            return Ok(());
        }
        if users.contains_key(&new) {
            return Err("A user with this ID is already connected");
        }
        users.remove(old);
        users.insert(new, outbox.clone());
        drop(users);
        lock(&self.inner.limiter).forget(old);
        Ok(())
    }

    fn register(&self, id: UserID, outbox: Outbox) -> bool {
        let mut users = lock(&self.inner.users);
        if users.contains_key(&id) {
            return false;
        }
        users.insert(id, outbox);
        true
    }

    /// Verifies a message against the settings of the Node.
    fn check(&self, sender: &UserID, payload: &EncryptedPayload) -> Result<(), &'static str> {
        let len = payload.message_len();
        if len == 0 {
            return Err("Empty message");
        }
        if len > self.inner.settings.max_message_length as usize {
            return Err("Message is longer than this Node's max_message_length");
        }
        if !lock(&self.inner.limiter).check(*sender, Instant::now()) {
            return Err("Rate limit exceeded");
        }
        Ok(())
    }

    /// Hands the message to every connected user but `sender`.
    fn broadcast(&self, sender: &UserID, payload: EncryptedPayload) {
        let Ok(frame) = encode(&Message::NodeMessage(NodeMessage::Delivery(Box::new(
            payload,
        )))) else {
            return;
        };

        let targets: Vec<Outbox> = lock(&self.inner.users)
            .iter()
            .filter(|(id, _)| *id != sender)
            .map(|(_, outbox)| outbox.clone())
            .collect();

        for outbox in targets {
            let _ = outbox.try_send(frame.clone());
        }
    }
}
