/*!
 * The Neighbour architecture: Nodes pair with each other (see [node_initiate_handshake]) and users connect
 * to any Node. As users are discovered, the network is mapped between paired Nodes, so messages travel
 * efficiently.
 *
 * Users don't have to be known to post a message: a user posts `{ encrypted_msg, MAC, dest }` to its Node, and the
 * Node **only posts the message to either confirmed Nodes that would reach the destination or to Nodes yet to
 * map**. The destination receives `{ encrypted_msg, MAC }` only, nobody learns who sent it.
 *
 * Every Node remembers the messages it already routed (the MAC and destination of them), so messages that come
 * back through loops in the network are dropped.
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
    time::timeout,
};

use crate::{
    Message, NodePossibleArchitecture,
    client::{ClientMessage, p2p::UserID},
    node::{
        NodeAckResponse, NodeHandshake, NodeMessage, NodeSettings, RateLimiter, UserAnnounce,
        node_initiate_handshake, node_respond_handshake, process_user_handshake,
    },
    payload::{RoutedPayload, SeenCache},
    session::{MAX_STRIKES, Outbox, encode, lock, recv_message, spawn_writer},
};

const SEEN_CAPACITY: usize = 4096;
const SEEN_TTL: Duration = Duration::from_secs(120);

type NeighbourId = u64;

/// How a Node reaches a user it knows about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// The user is connected to this Node.
    Local,
    /// The user is reached through this paired Node.
    Via(NeighbourId),
}

struct State {
    next_neighbour: NeighbourId,
    /// users connected to this Node
    local_users: HashMap<UserID, Outbox>,
    /// paired Nodes (the `known_node_tree`)
    neighbours: HashMap<NeighbourId, Outbox>,
    /// every user this Node knows how to reach (the `known_users`)
    known_users: HashMap<UserID, Reach>,
    seen: SeenCache,
    limiter: RateLimiter,
}

struct Inner {
    settings: NodeSettings,
    state: Mutex<State>,
}

/// A Node serving the Neighbour architecture. Cloning it gives another handle to the same Node.
#[derive(Clone)]
pub struct NeighbourNode {
    inner: Arc<Inner>,
}

impl NeighbourNode {
    /// Builds the Node. Whatever architecture `settings` hold, this Node serves Neighbour.
    pub fn new(mut settings: NodeSettings) -> Result<Self, Error> {
        settings.architecture = NodePossibleArchitecture::Neighbour;
        settings.validate()?;

        let state = State {
            next_neighbour: 0,
            local_users: HashMap::new(),
            neighbours: HashMap::new(),
            known_users: HashMap::new(),
            seen: SeenCache::new(SEEN_CAPACITY, SEEN_TTL),
            limiter: settings.rate_limiter(),
        };
        Ok(NeighbourNode {
            inner: Arc::new(Inner {
                settings,
                state: Mutex::new(state),
            }),
        })
    }

    pub fn settings(&self) -> &NodeSettings {
        &self.inner.settings
    }

    /// Users connected directly to this Node.
    pub fn local_user_count(&self) -> usize {
        lock(&self.inner.state).local_users.len()
    }

    /// Users this Node knows how to reach (connected here or through a paired Node).
    pub fn known_user_count(&self) -> usize {
        lock(&self.inner.state).known_users.len()
    }

    /// Nodes this Node is paired with.
    pub fn neighbour_count(&self) -> usize {
        lock(&self.inner.state).neighbours.len()
    }

    /// Whether this Node knows how to reach `user`.
    pub fn knows_user(&self, user: &UserID) -> bool {
        lock(&self.inner.state).known_users.contains_key(user)
    }

    /// Accepts connections (users and other Nodes) forever, serving each one on its own task.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), Error> {
        loop {
            let (stream, _) = listener.accept().await?;
            let node = self.clone();
            tokio::spawn(async move {
                let _ = node.handle_connection(stream).await;
            });
        }
    }

    /// Connects to the Node at `addr`, does the Node-to-Node handshake and, once it is accepted, keeps the pairing alive in the background.
    pub async fn pair_with(&self, addr: String) -> Result<(), Error> {
        let mut stream = TcpStream::connect(addr).await?;
        node_initiate_handshake(&mut stream, NodePossibleArchitecture::Neighbour).await?;

        let node = self.clone();
        tokio::spawn(async move {
            let _ = node.run_neighbour(stream).await;
        });
        Ok(())
    }

    /// Reads the first message of a connection to tell whether it is a user or a Node, and serves it.
    pub async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), Error> {
        let first = timeout(
            self.inner.settings.handshake_timeout(),
            recv_message(&mut stream),
        )
        .await
        .map_err(|_| Error::new(TimedOut, "Peer took too long to send its handshake"))??;

        match first {
            Message::ClientMessage(ClientMessage::ClientDefaultHandshake(handshake)) => {
                let user_id = handshake.get_own_id();
                let ack = NodeAckResponse::new(self.inner.settings.clone());
                process_user_handshake(&mut stream, handshake, ack, |_| self.admit(&user_id))
                    .await?;
                self.run_user(user_id, stream).await
            }
            Message::NodeMessage(NodeMessage::NodeHandshake(NodeHandshake {
                version,
                architecture,
            })) => {
                let incoming = NodeHandshake {
                    version,
                    architecture,
                };
                node_respond_handshake(&mut stream, &incoming, NodePossibleArchitecture::Neighbour)
                    .await?;
                self.run_neighbour(stream).await
            }
            _ => Err(Error::new(
                InvalidData,
                "Expected a user or a Node handshake",
            )),
        }
    }

    fn admit(&self, id: &UserID) -> Result<(), String> {
        let state = lock(&self.inner.state);
        if state.local_users.contains_key(id) {
            return Err("A user with this ID is already connected".to_string());
        }
        match self.inner.settings.user_count {
            Some(max) if state.local_users.len() >= max as usize => {
                Err("This Node is full".to_string())
            }
            _ => Ok(()),
        }
    }

    async fn run_user(&self, mut user_id: UserID, stream: TcpStream) -> Result<(), Error> {
        let (mut reader, writer) = stream.into_split();
        let (outbox, _writer_task) = spawn_writer(writer);

        {
            let mut state = lock(&self.inner.state);
            if state.local_users.contains_key(&user_id) {
                return Ok(());
            }
            state.local_users.insert(user_id, outbox.clone());
            state.known_users.insert(user_id, Reach::Local);
        }
        self.announce(user_id, None);

        let mut strikes = 0;
        while let Ok(message) = recv_message(&mut reader).await {
            let denied = match message {
                Message::ClientMessage(ClientMessage::ClientRouted(payload)) => {
                    match self.check(&user_id, &payload) {
                        Ok(()) => {
                            self.route(*payload, None);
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

        let mut state = lock(&self.inner.state);
        state.local_users.remove(&user_id);
        state.known_users.remove(&user_id);
        state.limiter.forget(&user_id);
        Ok(())
    }

    /// Gives the local user `old` the ID `new`, if the Node accepts it and nobody it knows has it.
    /// Paired Nodes are told about the new ID (there is no way to tell them the old one is gone).
    fn rename(&self, old: &UserID, new: UserID, outbox: &Outbox) -> Result<(), &'static str> {
        self.inner.settings.check_user_id(&new)?;
        if new == *old {
            return Ok(());
        }
        {
            let mut state = lock(&self.inner.state);
            if state.known_users.contains_key(&new) {
                return Err("A user with this ID already exists");
            }
            state.local_users.remove(old);
            state.known_users.remove(old);
            state.limiter.forget(old);
            state.local_users.insert(new, outbox.clone());
            state.known_users.insert(new, Reach::Local);
        }
        self.announce(new, None);
        Ok(())
    }

    /// Serves a paired Node: shares what we know and keeps mapping the network with what it tells us.
    async fn run_neighbour(&self, stream: TcpStream) -> Result<(), Error> {
        let (mut reader, writer) = stream.into_split();
        let (outbox, _writer_task) = spawn_writer(writer);

        let (id, known) = {
            let mut state = lock(&self.inner.state);
            let id = state.next_neighbour;
            state.next_neighbour += 1;
            state.neighbours.insert(id, outbox.clone());
            let known: Vec<UserID> = state.known_users.keys().copied().collect();
            (id, known)
        };

        for user_id in known {
            let _ = outbox.try_send(announce_frame(user_id)?);
        }

        while let Ok(Message::NodeMessage(message)) = recv_message(&mut reader).await {
            match message {
                NodeMessage::UserAnnounce(UserAnnounce { user_id }) => {
                    let new = {
                        let mut state = lock(&self.inner.state);
                        !state.known_users.contains_key(&user_id)
                            && state.known_users.insert(user_id, Reach::Via(id)).is_none()
                    };
                    if new {
                        self.announce(user_id, Some(id));
                    }
                }
                NodeMessage::Route(payload)
                    if payload.message_len() <= self.inner.settings.max_message_length as usize =>
                {
                    self.route(*payload, Some(id));
                }
                _ => {}
            }
        }

        let mut state = lock(&self.inner.state);
        state.neighbours.remove(&id);
        state
            .known_users
            .retain(|_, reach| *reach != Reach::Via(id));
        Ok(())
    }

    /// Verifies a message of a user against the settings of the Node.
    fn check(&self, sender: &UserID, payload: &RoutedPayload) -> Result<(), &'static str> {
        let len = payload.message_len();
        if len == 0 {
            return Err("Empty message");
        }
        if len > self.inner.settings.max_message_length as usize {
            return Err("Message is longer than this Node's max_message_length");
        }
        self.inner
            .settings
            .check_user_id(&payload.dest_id)
            .map_err(|_| "Destination ID is not valid for this Node")?;
        if payload.dest_id == *sender {
            return Err("Can't send a message to yourself");
        }
        if !lock(&self.inner.state)
            .limiter
            .check(*sender, Instant::now())
        {
            return Err("Rate limit exceeded");
        }
        Ok(())
    }

    /// Tells every paired Node (but `except`) that `user` can be reached through us.
    fn announce(&self, user: UserID, except: Option<NeighbourId>) {
        let Ok(frame) = announce_frame(user) else {
            return;
        };
        let targets = self.neighbours_except(except);
        for outbox in targets {
            let _ = outbox.try_send(frame.clone());
        }
    }

    fn neighbours_except(&self, except: Option<NeighbourId>) -> Vec<Outbox> {
        lock(&self.inner.state)
            .neighbours
            .iter()
            .filter(|(id, _)| Some(**id) != except)
            .map(|(_, outbox)| outbox.clone())
            .collect()
    }

    /// Routes a message that came from a user (`from` is `None`) or from the paired Node `from`:
    /// - the destination is connected here: it is delivered
    /// - a paired Node is known to reach it: it is handed to that Node
    /// - otherwise, to every paired Node that is yet to be mapped
    fn route(&self, payload: RoutedPayload, from: Option<NeighbourId>) {
        enum Next {
            Deliver(Outbox),
            Forward(Outbox),
            Flood,
            Drop,
        }

        let next = {
            let mut state = lock(&self.inner.state);
            if !state.seen.insert(payload.dedup_key(), Instant::now()) {
                Next::Drop
            } else {
                match state.known_users.get(&payload.dest_id).copied() {
                    Some(Reach::Local) => match state.local_users.get(&payload.dest_id) {
                        Some(outbox) => Next::Deliver(outbox.clone()),
                        None => Next::Drop,
                    },
                    Some(Reach::Via(node)) if Some(node) != from => {
                        match state.neighbours.get(&node) {
                            Some(outbox) => Next::Forward(outbox.clone()),
                            None => Next::Flood,
                        }
                    }
                    _ => Next::Flood,
                }
            }
        };

        match next {
            Next::Drop => {}
            Next::Deliver(outbox) => {
                let delivery = NodeMessage::Delivery(Box::new(payload.into_encrypted()));
                if let Ok(frame) = encode(&Message::NodeMessage(delivery)) {
                    let _ = outbox.try_send(frame);
                }
            }
            Next::Forward(outbox) => {
                if let Ok(frame) =
                    encode(&Message::NodeMessage(NodeMessage::Route(Box::new(payload))))
                {
                    let _ = outbox.try_send(frame);
                }
            }
            Next::Flood => {
                let targets = self.neighbours_except(from);
                if let Ok(frame) =
                    encode(&Message::NodeMessage(NodeMessage::Route(Box::new(payload))))
                {
                    for outbox in targets {
                        let _ = outbox.try_send(frame.clone());
                    }
                }
            }
        }
    }
}

fn announce_frame(user_id: UserID) -> Result<Arc<Vec<u8>>, Error> {
    encode(&Message::NodeMessage(NodeMessage::UserAnnounce(
        UserAnnounce { user_id },
    )))
}
