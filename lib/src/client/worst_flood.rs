/*!
 * The Worst-flood architecture: there are no Nodes, every user **is its own node**. Users pair with each
 * other using the default handshake (`target_type = WorstFlood`) and every message sent travels through all
 * paired users until it lands on the destination user ID.
 *
 * A message is `{ encrypted_msg, MAC, dest_uid, ignore_uid_list }`. The `ignore_uid_list` holds the users that
 * must not receive the message (the sender itself, so it doesn't get an echo, and every user that already
 * forwarded it). There is no reliable way to modify the user's own ID, so nothing here can be trusted as
 * an identity.
 *
 * Users can also ask each other, at any time, for missing or wanted fields ([FieldsRequest]), which the
 * peer may answer or deny ("no", or nothing).
 */

use std::{
    collections::HashMap,
    io::{Error, ErrorKind::InvalidData},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rkyv::{Archive, Deserialize, Serialize};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

use crate::{
    ClientPossibleArchitecture, DenialReason, DenialReasonMessage, Message, SoftwareVersion,
    client::{
        ClientMessage, User,
        p2p::{EncryptedMessage, MAC, UserID},
        send_default_hanshake, treat_incoming_default_handshake,
    },
    payload::{DeliveredPayload, SeenCache, dedup_key},
    session::{Outbox, encode, lock, recv_message, spawn_writer},
};

/// How many users may be in an ignore list. Bigger lists make the message exceed the frame size, so the
/// message is not forwarded any further (it is a hop limit as well).
pub const MAX_IGNORE_LIST: usize = 48;
const SEEN_CAPACITY: usize = 4096;
const SEEN_TTL: Duration = Duration::from_secs(120);
const EVENT_QUEUE: usize = 256;

/// `{ encrypted_msg, MAC, dest_uid, ignore_uid_list }`
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct FloodPayload {
    pub encrypted_message: EncryptedMessage,
    pub mac: MAC,
    pub dest_id: UserID,
    pub ignore_uid_list: Vec<UserID>,
}
impl FloodPayload {
    pub fn new(
        encrypted_message: EncryptedMessage,
        mac: MAC,
        dest_id: UserID,
        ignore_uid_list: Vec<UserID>,
    ) -> Self {
        FloodPayload {
            encrypted_message,
            mac,
            dest_id,
            ignore_uid_list,
        }
    }
}

/// `{ ?missing_fields, ?asking_fields }`
///
/// - `missing_fields`: fields the sender notes as missing (from what the peer sent it)
/// - `asking_fields`: fields the sender wants the peer to provide
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone, Default)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct FieldsRequest {
    pub missing_fields: Vec<String>,
    pub asking_fields: Vec<String>,
}

/// Answers a [FieldsRequest], given the fields we `supported` (can provide) and the ones we `wanted` (ask back).
/// - the answer's `missing_fields` are the asked fields we can't provide
/// - the answer's `asking_fields` are the ones we want from the peer
/// - when something is asked and we can provide none of it, we simply say "impossible" ([DenialReasonMessage])
pub fn answer_fields_request(
    request: &FieldsRequest,
    supported: &[String],
    wanted: &[String],
) -> Result<FieldsRequest, DenialReasonMessage> {
    let (provided, unavailable): (Vec<&String>, Vec<&String>) = request
        .asking_fields
        .iter()
        .partition(|field| supported.contains(field));

    if !request.asking_fields.is_empty() && provided.is_empty() {
        return Err(DenialReasonMessage::new(DenialReason::Impossible));
    }

    Ok(FieldsRequest {
        missing_fields: unavailable.into_iter().cloned().collect(),
        asking_fields: wanted.to_vec(),
    })
}

/// Everything that happens on a [WorstFloodPeer] that the owner of the user may want to know about.
#[derive(Debug, PartialEq)]
pub enum FloodEvent {
    /// A message landed on this user.
    Delivered(Box<DeliveredPayload>),
    /// A paired user paired with us / went away.
    Paired(UserID),
    Unpaired(UserID),
    /// A paired user asked us for fields (we already answered it).
    FieldsAsked {
        from: UserID,
        request: FieldsRequest,
    },
    /// A paired user answered one of our requests.
    FieldsAnswered {
        from: UserID,
        answer: FieldsRequest,
    },
    /// A paired user answered one of our requests saying no.
    FieldsDenied {
        from: UserID,
        reason: DenialReason,
    },
}

struct Inner {
    user: User,
    paired: Mutex<HashMap<UserID, Outbox>>,
    seen: Mutex<SeenCache>,
    events: mpsc::Sender<FloodEvent>,
    supported_fields: Vec<String>,
    wanted_fields: Vec<String>,
}

/// A user acting as its own node in the Worst-flood architecture. Cloning it gives another handle to the same peer.
#[derive(Clone)]
pub struct WorstFloodPeer {
    inner: Arc<Inner>,
}

impl WorstFloodPeer {
    /// Builds the peer and the queue of [FloodEvent]s it generates.
    pub fn new(user: User) -> (Self, mpsc::Receiver<FloodEvent>) {
        Self::with_fields(user, Vec::new(), Vec::new())
    }

    /// Same as [WorstFloodPeer::new], declaring which `supported_fields` this user can provide when asked
    /// and which `wanted_fields` it asks for back.
    pub fn with_fields(
        user: User,
        supported_fields: Vec<String>,
        wanted_fields: Vec<String>,
    ) -> (Self, mpsc::Receiver<FloodEvent>) {
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        let peer = WorstFloodPeer {
            inner: Arc::new(Inner {
                user,
                paired: Mutex::new(HashMap::new()),
                seen: Mutex::new(SeenCache::new(SEEN_CAPACITY, SEEN_TTL)),
                events,
                supported_fields,
                wanted_fields,
            }),
        };
        (peer, receiver)
    }

    pub fn own_id(&self) -> UserID {
        self.inner.user.id()
    }

    /// IDs of the users this peer is currently paired with.
    pub fn paired_peers(&self) -> Vec<UserID> {
        lock(&self.inner.paired).keys().copied().collect()
    }

    /// Accepts incoming connections forever, pairing with whoever completes the handshake.
    pub async fn listen(&self, listener: TcpListener) -> Result<(), Error> {
        loop {
            let (stream, _) = listener.accept().await?;
            let peer = self.clone();
            tokio::spawn(async move {
                let _ = peer.pair_incoming(stream).await;
            });
        }
    }

    /// Resolves the default handshake of an incoming connection and pairs with it.
    pub async fn pair_incoming(&self, mut stream: TcpStream) -> Result<UserID, Error> {
        let handshake = match recv_message(&mut stream).await? {
            Message::ClientMessage(ClientMessage::ClientDefaultHandshake(handshake)) => handshake,
            _ => return Err(Error::new(InvalidData, "Expected a default handshake")),
        };
        let peer_id = handshake.get_own_id();

        treat_incoming_default_handshake(
            &mut stream,
            handshake,
            &self.inner.user,
            ClientPossibleArchitecture::WorstFlood,
        )
        .await?;

        self.attach(peer_id, stream)?;
        Ok(peer_id)
    }

    /// Connects to another user and pairs with it, returning the ID it says it has.
    pub async fn connect(&self, addr: String) -> Result<UserID, Error> {
        let mut stream = TcpStream::connect(addr).await?;
        let (_, answer) = send_default_hanshake(
            &mut stream,
            &self.inner.user,
            ClientPossibleArchitecture::WorstFlood,
        )
        .await?;

        let handshake = match answer {
            Message::ClientMessage(ClientMessage::ClientDefaultHandshake(handshake)) => handshake,
            _ => return Err(Error::other("Peer did not answer with a default handshake")),
        };
        if handshake.get_version() != SoftwareVersion::project_version() {
            return Err(Error::other("Peer's software version is mismatched"));
        }
        if handshake.get_target_type() != ClientPossibleArchitecture::WorstFlood {
            return Err(Error::other("Peer answered with a different architecture"));
        }

        let peer_id = handshake.get_own_id();
        self.attach(peer_id, stream)?;
        Ok(peer_id)
    }

    /// Sends a message to `dest_id` flooding it to every paired user. The sender is added to the
    /// ignore list. Returns how many paired users the message was handed to.
    pub fn send(&self, dest_id: UserID, encrypted_message: EncryptedMessage, mac: MAC) -> usize {
        let payload = FloodPayload::new(encrypted_message, mac, dest_id, vec![self.own_id()]);
        lock(&self.inner.seen).insert(dedup_key(&payload.mac, &payload.dest_id), Instant::now());

        self.flood(&payload)
    }

    /// Asks a paired user for fields. Its answer comes as a [FloodEvent].
    pub fn request_fields(&self, peer: &UserID, request: FieldsRequest) -> bool {
        let message = Message::ClientMessage(ClientMessage::ClientFieldsRequest(request));
        match encode(&message) {
            Ok(frame) => self.queue_to(peer, frame),
            Err(_) => false,
        }
    }

    fn queue_to(&self, peer: &UserID, frame: Arc<Vec<u8>>) -> bool {
        let outbox = lock(&self.inner.paired).get(peer).cloned();
        outbox.is_some_and(|outbox| outbox.try_send(frame).is_ok())
    }

    /// Hands `payload` to every paired user that is not on its ignore list.
    fn flood(&self, payload: &FloodPayload) -> usize {
        let Ok(frame) = encode(&Message::ClientMessage(ClientMessage::ClientFloodPayload(
            Box::new(payload.clone()),
        ))) else {
            return 0;
        };

        let targets: Vec<Outbox> = lock(&self.inner.paired)
            .iter()
            .filter(|(id, _)| !payload.ignore_uid_list.contains(*id))
            .map(|(_, outbox)| outbox.clone())
            .collect();

        targets
            .into_iter()
            .filter(|outbox| outbox.try_send(frame.clone()).is_ok())
            .count()
    }

    fn attach(&self, peer_id: UserID, stream: TcpStream) -> Result<(), Error> {
        let (reader, writer) = stream.into_split();
        let (outbox, _writer_task) = spawn_writer(writer);

        {
            let mut paired = lock(&self.inner.paired);
            if peer_id == self.own_id() || paired.contains_key(&peer_id) {
                return Err(Error::other(
                    "Already paired with this user (or it is ourselves)",
                ));
            }
            paired.insert(peer_id, outbox);
        }
        let _ = self.inner.events.try_send(FloodEvent::Paired(peer_id));

        let peer = self.clone();
        tokio::spawn(async move {
            let mut reader = reader;
            while let Ok(message) = recv_message(&mut reader).await {
                peer.handle(peer_id, message).await;
            }
            lock(&peer.inner.paired).remove(&peer_id);
            let _ = peer.inner.events.send(FloodEvent::Unpaired(peer_id)).await;
        });
        Ok(())
    }

    async fn handle(&self, from: UserID, message: Message) {
        let Message::ClientMessage(message) = message else {
            return;
        };

        match message {
            ClientMessage::ClientFloodPayload(payload) => self.handle_flood(*payload).await,
            ClientMessage::ClientFieldsRequest(request) => {
                let answer = answer_fields_request(
                    &request,
                    &self.inner.supported_fields,
                    &self.inner.wanted_fields,
                );
                let reply = match answer {
                    Ok(answer) => ClientMessage::ClientFieldsAnswer(answer),
                    Err(denial) => ClientMessage::ClientDenial(denial),
                };
                if let Ok(frame) = encode(&Message::ClientMessage(reply)) {
                    self.queue_to(&from, frame);
                }
                let _ = self
                    .inner
                    .events
                    .send(FloodEvent::FieldsAsked { from, request })
                    .await;
            }
            ClientMessage::ClientFieldsAnswer(answer) => {
                let _ = self
                    .inner
                    .events
                    .send(FloodEvent::FieldsAnswered { from, answer })
                    .await;
            }
            ClientMessage::ClientDenial(denial) => {
                let _ = self
                    .inner
                    .events
                    .send(FloodEvent::FieldsDenied {
                        from,
                        reason: denial.reason,
                    })
                    .await;
            }
            _ => {}
        }
    }

    async fn handle_flood(&self, mut payload: FloodPayload) {
        let own_id = self.own_id();
        if payload.ignore_uid_list.contains(&own_id) {
            return;
        }
        if !lock(&self.inner.seen).insert(dedup_key(&payload.mac, &payload.dest_id), Instant::now())
        {
            return;
        }

        if payload.dest_id == own_id {
            // whoever started the flood is the first one in the list (a claim, like everything a peer says)
            let sender = payload
                .ignore_uid_list
                .first()
                .copied()
                .unwrap_or([0; crate::USER_ID_SIZE]);
            let landed = Box::new(DeliveredPayload::new(
                payload.encrypted_message,
                payload.mac,
                sender,
            ));
            let _ = self.inner.events.send(FloodEvent::Delivered(landed)).await;
            return;
        }

        if payload.ignore_uid_list.len() >= MAX_IGNORE_LIST {
            return;
        }
        payload.ignore_uid_list.push(own_id);
        self.flood(&payload);
    }
}
