/*!
 * The module client implements various functionalities, communication
 * architectures and features of the client both as in it's abstract and
 * low-level nature. (encryption, identification, etc.)
 *
 * ## User
 * The user is any device that chooses to be hosted or to communicate, it holds and stores
 * information about neighbouring peer's in Nodeless architectures and shares minimal personal info
 * about itself. Relies heavely on identification out-of-band from other more trusted ways of communication.
 *
 * Information that could describe a user and other peers are:
 * - this software's version
 * - fingerprint
 * - own ID
 *
 * Remember that, the User ID is a field solely for confirmation or temporal identification, it can be read, modified
 * and shared however the user may like. It is not a trusted factor for identifying users or pinning past messages.
 *
 * ## Messaging/Communication architectures
 * Comunication architectures can be found in other modules, such as p2p. (messaging via direct communication peer-to-peer)
 * These architectures rely on shared information and sometimes the type of architecture peer's want to use and types supported by the
 * server in question will be shared in the Handshake process, in which important information is used to secure connection for both
 * parties, or with a server;
 * - User fingerprint
 * - Software version
 * - Server config
 * - MAC (HMAC) data
 * - Encrypted messages
 * - User own ID
 * - Message destination User ID
 *
 * Not all of this information is shared at every architecture, it is type-dependent.
 */

use std::{
    io::{
        Error,
        ErrorKind::{ConnectionAborted, InvalidData, Other, TimedOut, UnexpectedEof},
    },
    time::Duration,
};

use rkyv::{
    Archive, Archived, Deserialize, Serialize, access, deserialize, rancor, to_bytes,
    util::AlignedVec,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use uuid::Uuid;

use crate::{
    BUFFER_DEFAULT_SIZE, ClientPossibleArchitecture, DenialReasonMessage, Message, Ping,
    SoftwareVersion, USER_ID_SIZE, aligned,
    client::{
        p2p::{ClientP2PAck, ClientP2PExchangePayload, EncryptedMessage, Fingerprint, MAC, UserID},
        worst_flood::{FieldsRequest, FloodPayload},
    },
    payload::{EncryptedPayload, RoutedPayload},
    session::{recv_message, send_message},
};

pub mod gpg;
pub mod p2p;
pub mod worst_flood;

#[derive(Archive, Serialize, Deserialize, Debug, PartialEq)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct User {
    id: UserID,
}
impl User {
    /// Appends null bytes for too small UserIDs
    fn pad_id(id: String) -> UserID {
        let id_bytes = id.as_bytes();

        let mut buffer = [0u8; USER_ID_SIZE];
        let min_len = id_bytes.len().min(USER_ID_SIZE);

        buffer[0..min_len].copy_from_slice(&id_bytes[0..min_len]);

        let new_id: UserID = buffer;
        new_id
    }

    /// Shears too big UserIDs
    fn shear_id(id: String) -> Option<UserID> {
        let bytes = id.as_bytes();
        if bytes.len() < USER_ID_SIZE {
            return None;
        }

        Some(bytes[0..USER_ID_SIZE].try_into().unwrap())
    }

    /// Changes the referred User's ID. Limited to <= (less or equal to) 32 characters only.
    pub fn change_id(mut self, id: String) -> Self {
        match Self::shear_id(id.clone()) {
            None => {
                let new_id = Self::pad_id(id);
                self.id = new_id;
            }
            Some(new_id) => self.id = new_id,
        }

        self
    }

    /// The raw (null padded) ID of this user.
    pub fn id(&self) -> UserID {
        self.id
    }

    /// The ID of this user as text, without the null padding.
    pub fn id_string(&self) -> String {
        id_to_string(&self.id)
    }

    /// Generates (and changes) a random User ID (time-based UUID v7, without hyphens) for the referred User.
    pub fn random_id(self) -> Self {
        let uuid = Uuid::now_v7().simple().to_string();

        Self::change_id(self, uuid)
    }

    /// Builds a new User with random UserID
    pub fn new() -> User {
        let user = User {
            id: [0; USER_ID_SIZE],
        };
        user.random_id()
    }
}

/// Turns a (null padded) [UserID] into text.
pub fn id_to_string(id: &UserID) -> String {
    String::from_utf8_lossy(id)
        .trim_end_matches('\0')
        .to_string()
}

impl Default for User {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Archive, Serialize, Deserialize, Debug, PartialEq)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct ClientDefaultHandshake {
    version: SoftwareVersion,
    own_id: UserID,
    target_type: ClientPossibleArchitecture,
}
impl ClientDefaultHandshake {
    pub fn new(user: &User, target_type: ClientPossibleArchitecture) -> Self {
        Self {
            version: SoftwareVersion::project_version(),
            own_id: user.id,
            target_type,
        }
    }

    /// Builds a handshake claiming to be another software version. Real clients never need it, it exists
    /// to be able to exercise how peers react to a mismatched version.
    pub fn with_version(
        version: SoftwareVersion,
        user: &User,
        target_type: ClientPossibleArchitecture,
    ) -> Self {
        Self {
            version,
            own_id: user.id,
            target_type,
        }
    }

    pub fn get_version(&self) -> SoftwareVersion {
        self.version
    }
    pub fn get_target_type(&self) -> ClientPossibleArchitecture {
        self.target_type
    }
    pub fn get_own_id(&self) -> UserID {
        self.own_id
    }
}

/// A Client Message can be in many forms, could be a message payload or
/// just a handshake. all of them are located here
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum ClientMessage {
    ClientAck,
    Ping(Ping),

    ClientP2PAck(ClientP2PAck),
    ClientP2PExchangePayload(Box<ClientP2PExchangePayload>),

    ClientDefaultHandshake(ClientDefaultHandshake),
    /// Reason why a peer denied or failed a P2P handshake.
    ClientDenial(DenialReasonMessage),

    /// Asks the Node to change the ID of this user. Answered with [crate::node::NodeMessage::IdChanged] or a denial.
    ClientSetId(UserID),

    /// `{ encrypted_msg, MAC }`, a user shouting a message through a Shout Node.
    ClientShout(Box<EncryptedPayload>),
    /// `{ encrypted_msg, MAC, dest }`, a user posting a message to a Neighbour Node.
    ClientRouted(Box<RoutedPayload>),

    /// `{ encrypted_msg, MAC, dest_uid, ignore_uid_list }`, a message flooded between users.
    ClientFloodPayload(Box<FloodPayload>),
    /// `{ missing_fields, asking_fields }`, asked (and answered) by users at any given time.
    ClientFieldsRequest(FieldsRequest),
    /// The answer to a [ClientMessage::ClientFieldsRequest]. Denying it is a [ClientMessage::ClientDenial] ("no").
    ClientFieldsAnswer(FieldsRequest),
}

impl ClientMessage {
    pub fn build_ping() -> Self {
        ClientMessage::Ping(Ping::user())
    }

    pub fn build_p2p_ack(fingerprint: Fingerprint) -> Self {
        ClientMessage::ClientP2PAck(ClientP2PAck::new(fingerprint))
    }

    pub fn build_p2p_payload(
        encrypted_message: EncryptedMessage,
        mac: MAC,
        peer_id: UserID,
    ) -> Self {
        ClientMessage::ClientP2PExchangePayload(Box::new(ClientP2PExchangePayload::new(
            encrypted_message,
            mac,
            peer_id,
        )))
    }

    pub fn build_shout(encrypted_message: EncryptedMessage, mac: MAC) -> Self {
        ClientMessage::ClientShout(Box::new(EncryptedPayload::new(encrypted_message, mac)))
    }

    pub fn build_routed(encrypted_message: EncryptedMessage, mac: MAC, dest_id: UserID) -> Self {
        ClientMessage::ClientRouted(Box::new(RoutedPayload::new(
            encrypted_message,
            mac,
            dest_id,
        )))
    }

    pub fn serialize(msg: &ClientMessage) -> Result<AlignedVec, rancor::Error> {
        to_bytes::<rancor::Error>(msg)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<ClientMessage, Error> {
        let bytes = aligned(bytes);
        let access_result: Result<&ArchivedClientMessage, rancor::Error> =
            access::<Archived<ClientMessage>, rancor::Error>(&bytes);
        if access_result.is_err() {
            return Err(Error::new(InvalidData, "Could not access ClientMessage"));
        }
        let archived: &<ClientMessage as Archive>::Archived = access_result.unwrap();
        let deserialize: Result<ClientMessage, rancor::Error> =
            deserialize::<ClientMessage, rancor::Error>(archived);
        if deserialize.is_err() {
            return Err(Error::new(
                InvalidData,
                "Could not deserialize ClientMessage".to_string(),
            ));
        }

        Ok(deserialize.unwrap())
    }
}

/// Default time to wait for an answer when pinging.
pub const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Pings another device. It can either be a Client/Peer or a Node (Server). It **does not establish** a connection,
/// it serializes, and fires a single Ping UDP packet (`{ version, peer = "user" }`) to `ip`, and then either:
/// - returns the alive [UdpSocket], connected to `ip`, so the answer can be read from it
/// - returns the [Error] object
///
/// See [ping_and_wait] to also receive the answer.
pub async fn ping(ip: String) -> Result<UdpSocket, std::io::Error> {
    let ping_message = Message::ClientMessage(ClientMessage::build_ping());
    let buffer = Message::serialize(&ping_message)
        .map_err(|_| Error::new(InvalidData, "Could not serialize Ping"))?;

    let udp_sock = UdpSocket::bind("0.0.0.0:0").await?;
    udp_sock.connect(ip).await?;
    udp_sock.send(&buffer).await?;

    Ok(udp_sock)
}

/// Pings `ip` and waits for the answer, which is:
/// - from another user: a [Ping] with `peer = "user"` ([ClientMessage::Ping])
/// - from a Node: its supported types ([crate::node::NodeMessage::SupportedTypes])
pub async fn ping_and_wait(ip: String, wait: Duration) -> Result<Message, Error> {
    let socket = ping(ip).await?;

    let mut buf = [0u8; BUFFER_DEFAULT_SIZE];
    let read = timeout(wait, socket.recv(&mut buf))
        .await
        .map_err(|_| Error::new(TimedOut, "Nobody answered the ping"))??;

    Message::deserialize(&buf[..read])
}

/// Answers a single ping received on `socket` (`{ version, peer = "user" }`), the way a user does.
/// Datagrams that are not pings are ignored (an [InvalidData] error is returned).
pub async fn respond_to_ping(socket: &UdpSocket) -> Result<(), Error> {
    let mut buf = [0u8; BUFFER_DEFAULT_SIZE];
    let (read, from) = socket.recv_from(&mut buf).await?;

    match Message::deserialize(&buf[..read])? {
        Message::ClientMessage(ClientMessage::Ping(_)) => {
            let pong = Message::serialize(&Message::ClientMessage(ClientMessage::build_ping()))
                .map_err(|_| Error::new(InvalidData, "Could not serialize Ping"))?;
            socket.send_to(&pong, from).await?;
            Ok(())
        }
        _ => Err(Error::new(
            InvalidData,
            "Received something that is not a Ping",
        )),
    }
}

/// Using the TCP Stream provided, initiates the default handshake protocol
/// (`{ version, own_id, target_type }`) and returns:
/// - On sucess: a tuple of the current (used) mutable reference for the TCP stream and the [Message] object received.
///   Beware that the answer is not always an acceptance, depending on who answers it is:
///   - from a Node: a [crate::node::NodeMessage::NodeAckResponse] (accepted),
///     a [crate::node::NodeMessage::SupportedTypes] (the Node doesn't support `target_type`) or
///     a [crate::node::NodeMessage::Denial] (denied, with a reason)
///   - from a user: a [ClientMessage::ClientDefaultHandshake] (accepted)
/// - On error: [Error]. If the peer denies by saying nothing, the error kind is [ConnectionAborted].
pub async fn send_default_hanshake<'a>(
    stream: &'a mut TcpStream,
    user: &User,
    target_type: ClientPossibleArchitecture,
) -> Result<(&'a mut TcpStream, Message), Error> {
    let handshake = Message::ClientMessage(ClientMessage::ClientDefaultHandshake(
        ClientDefaultHandshake::new(user, target_type),
    ));
    send_message(stream, &handshake).await?;

    let message = recv_handshake_answer(stream).await?;
    Ok((stream, message))
}

/// Reads the answer to a handshake, turning "nothing" (closed connection) into a clear error.
pub(crate) async fn recv_handshake_answer(stream: &mut TcpStream) -> Result<Message, Error> {
    match recv_message(stream).await {
        Err(e) if e.kind() == UnexpectedEof => Err(Error::new(
            ConnectionAborted,
            "Peer denied the handshake without giving a reason",
        )),
        other => other,
    }
}

/// Using the TCP Stream provided, resolves the incoming default handshake protocol and returns:
/// - On sucess: the current (used) mutable reference for the TCP Stream, after answering with our own handshake.
/// - On error: [Error]. If the version or the architecture of the incoming handshake doesn't match, the
///   connection is closed answering nothing, as the protocol says.
pub async fn treat_incoming_default_handshake<'a>(
    stream: &'a mut TcpStream,
    incoming_handshake: ClientDefaultHandshake,
    user: &User,
    target_type: ClientPossibleArchitecture,
) -> Result<&'a mut TcpStream, Error> {
    let ver = SoftwareVersion::project_version();
    if ver != incoming_handshake.version {
        let _ = stream.shutdown().await;
        return Err(Error::new(
            Other,
            "Incoming software version is different from Client",
        ));
    }
    if target_type != incoming_handshake.target_type {
        let _ = stream.shutdown().await;
        return Err(Error::new(
            Other,
            "Incoming architecture type is different than the Client desired one",
        ));
    }

    let sending_handshake = Message::ClientMessage(ClientMessage::ClientDefaultHandshake(
        ClientDefaultHandshake::new(user, target_type),
    ));
    send_message(stream, &sending_handshake).await?;

    Ok(stream)
}

/// Sets up a TcpListener on IP `addr` waiting for a single incoming connection and
/// - On sucess: deserializes it into a [ClientMessage] object, returning a tuple ([tokio::net::tcp::stream::TcpStream], [ClientMessage])
/// - On error: returns the error message
///
/// This reads the raw [ClientMessage] used by the P2P handshake, see [listen_for_message] for the framed
/// [Message] used by every other architecture.
pub async fn listen_for_clientmessage(addr: String) -> Result<(TcpStream, ClientMessage), Error> {
    let listener = TcpListener::bind(addr)
        .await
        .expect("Could not bind listener to address");
    match listener.accept().await {
        Err(e) => Err(e),
        Ok((mut stream, _socket)) => {
            let mut buf = [0u8; BUFFER_DEFAULT_SIZE];
            let read_bytes = stream.read(&mut buf).await?;

            let data = &buf[..read_bytes];
            let message = ClientMessage::deserialize(data)?;

            Ok((stream, message))
        }
    }
}

/// Sets up a TcpListener on IP `addr` waiting for a single incoming connection and reads the first (framed)
/// [Message] sent through it, which is, for example, a [ClientMessage::ClientDefaultHandshake].
pub async fn listen_for_message(addr: String) -> Result<(TcpStream, Message), Error> {
    let listener = TcpListener::bind(addr).await?;
    let (mut stream, _socket) = listener.accept().await?;
    let message = recv_message(&mut stream).await?;

    Ok((stream, message))
}
