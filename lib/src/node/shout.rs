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
    time::{Duration, Instant},
};

use tokio::{
    net::{TcpListener, TcpStream},
    sync::broadcast,
    time::timeout,
};

use crate::{
    Message, NodePossibleArchitecture,
    client::{ClientMessage, p2p::UserID},
    node::{
        DEFAULT_RELOAD_NOTICE, NodeAckResponse, NodeMessage, NodeSettings, RateLimiter,
        log::{NodeLog, id_text, quoted},
        process_user_handshake,
    },
    payload::{DeliveredPayload, EncryptedPayload},
    session::{MAX_STRIKES, Outbox, encode, lock, recv_message, spawn_writer},
};

struct Inner {
    settings: Mutex<Arc<NodeSettings>>,
    users: Mutex<HashMap<UserID, Outbox>>,
    limiter: Mutex<RateLimiter>,
    /// Reloads publish here the reason users are disconnected with.
    notices: broadcast::Sender<Arc<str>>,
    log: NodeLog,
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
                settings: Mutex::new(Arc::new(settings)),
                users: Mutex::new(HashMap::new()),
                limiter,
                notices: broadcast::channel(8).0,
                log: NodeLog::default(),
            }),
        })
    }

    /// The settings the Node enforces right now (a reload gives later calls other ones).
    pub fn settings(&self) -> Arc<NodeSettings> {
        lock(&self.inner.settings).clone()
    }

    /// The log of this Node, see [NodeLog].
    pub fn log(&self) -> &NodeLog {
        &self.inner.log
    }

    pub fn set_verbose(&self, on: bool) {
        self.inner.log.set_verbose(on);
    }

    /// Changes the settings of the running Node. When they differ from the current ones, every connected user
    /// is told `notice` and disconnected (users keep the settings they got in their handshake, so they must
    /// join again to learn the new ones). Returns whether anything changed.
    pub fn reload(&self, mut new: NodeSettings, notice: &str) -> Result<bool, Error> {
        new.architecture = NodePossibleArchitecture::Shout;
        new.validate()?;
        {
            let mut current = lock(&self.inner.settings);
            if **current == new {
                return Ok(false);
            }
            lock(&self.inner.limiter).set_interval(new.rate_interval());
            *current = Arc::new(new);
        }
        self.inner.log.info(format_args!(
            "settings reloaded, disconnecting {} user(s)",
            self.user_count()
        ));
        let _ = self.inner.notices.send(Arc::from(notice));
        Ok(true)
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
        // subscribed before the settings are read, so a reload can't slip in between the two
        let mut notices = self.inner.notices.subscribe();
        let settings = self.settings();
        let log = &self.inner.log;
        let addr = stream
            .peer_addr()
            .map_or_else(|_| "unknown".to_string(), |a| a.to_string());
        log.info(format_args!("{addr} connected"));

        let first = timeout(settings.handshake_timeout(), recv_message(&mut stream))
            .await
            .map_err(|_| Error::new(TimedOut, "Peer took too long to send its handshake"))
            .and_then(|read| read);
        let handshake = match first {
            Ok(Message::ClientMessage(ClientMessage::ClientDefaultHandshake(handshake))) => {
                handshake
            }
            other => {
                let why = match &other {
                    Err(e) => quoted(&e.to_string()),
                    _ => "it was not a handshake".to_string(),
                };
                log.info(format_args!("{addr} dropped before its handshake: {why}"));
                return Err(Error::new(InvalidData, "Expected a default handshake"));
            }
        };
        let mut user_id = handshake.get_own_id();
        log.info(format_args!(
            "{addr} handshake: version {:?}, wants {:?}, id {}",
            handshake.get_version(),
            handshake.get_target_type(),
            id_text(&user_id)
        ));

        let ack = NodeAckResponse::new(NodeSettings::clone(&settings));
        if let Err(e) =
            process_user_handshake(&mut stream, handshake, ack, |_| self.admit(&user_id)).await
        {
            log.info(format_args!(
                "{addr} handshake not accepted: {}",
                quoted(&e.to_string())
            ));
            return Err(e);
        }

        let (mut reader, writer) = stream.into_split();
        let (outbox, _writer_task) = spawn_writer(writer);
        if !self.register(user_id, outbox.clone()) {
            // somebody got in with the same ID while the handshake was being answered
            log.info(format_args!(
                "{addr} lost the race for id {}",
                id_text(&user_id)
            ));
            return Ok(());
        }
        log.info(format_args!(
            "{addr} joined as {} ({} user(s) now)",
            id_text(&user_id),
            self.user_count()
        ));

        let started = Instant::now();
        let mut strikes = 0;
        let cause = loop {
            let message = tokio::select! {
                read = recv_message(&mut reader) => match read {
                    Ok(message) => message,
                    Err(_) => break "the peer closed the connection",
                },
                notice = notices.recv() => {
                    let reason = notice.map_or_else(|_| DEFAULT_RELOAD_NOTICE.into(), |n| n.to_string());
                    let _ = outbox.try_send(encode(&NodeMessage::disconnect(reason))?);
                    break "the settings of the Node changed";
                }
            };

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
                    let outcome = self.rename(&user_id, new_id, &outbox);
                    log.info(format_args!(
                        "{addr} asked to change its id {} -> {}: {}",
                        id_text(&user_id),
                        id_text(&new_id),
                        match &outcome {
                            Ok(()) => "accepted".to_string(),
                            Err(reason) => format!("denied, {reason}"),
                        }
                    ));
                    match outcome {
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
                    let _ = outbox.try_send(encode(&NodeMessage::disconnect(
                        "Too many invalid messages",
                    ))?);
                    break "too many invalid messages";
                }
            }
        };

        lock(&self.inner.users).remove(&user_id);
        lock(&self.inner.limiter).forget(&user_id);
        log.info(format_args!(
            "{addr} ({}) left after {}s: {cause}",
            id_text(&user_id),
            Duration::from_secs(started.elapsed().as_secs()).as_secs()
        ));
        Ok(())
    }

    fn admit(&self, id: &UserID) -> Result<(), String> {
        let users = lock(&self.inner.users);
        if users.contains_key(id) {
            return Err("A user with this ID is already connected".to_string());
        }
        match self.settings().user_count {
            Some(max) if users.len() >= max as usize => Err("This Node is full".to_string()),
            _ => Ok(()),
        }
    }

    /// Gives the user `old` the ID `new`, if the Node accepts it and nobody else has it.
    fn rename(&self, old: &UserID, new: UserID, outbox: &Outbox) -> Result<(), &'static str> {
        self.settings().check_user_id(&new)?;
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
        if len > self.settings().max_message_length as usize {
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
            DeliveredPayload::new(payload.encrypted_message, payload.mac, *sender),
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
