/*!
 * The module node implements the Server (Node) side of the protocol.
 *
 * A Node is configured with [NodeSettings] (the `server_config` of the diagrams), which every user receives when
 * the default handshake is accepted. Nodes serve one architecture:
 * - [shout::ShoutNode]: every message a user sends is broadcast to every other user connected to the Node
 * - [neighbour::NeighbourNode]: Nodes pair with each other and route messages towards their destination
 *   user, without anybody knowing who sent them
 *
 * ## Handshakes
 * - Ping (UDP): [handle_ping] answers with the types supported by the Node
 * - User to Node: [handle_user_handshake], the Node answers with its settings, with its supported types
 *   (when it doesn't serve the type the user wants) or with a denial reason
 * - Node to Node: [node_initiate_handshake] and [node_respond_handshake], `{ version, type }` is answered with
 *   `{ version, "ok" }`, or a denial reason (or nothing)
 */

use std::{
    collections::HashMap,
    io::{
        Error,
        ErrorKind::{InvalidData, Other, TimedOut},
    },
    time::{Duration, Instant},
};

use regex::Regex;
use rkyv::{Archive, Deserialize, Serialize};
use tokio::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};

use self::log::{NodeLog, quoted};
use crate::{
    BUFFER_DEFAULT_SIZE, DenialReasonMessage, MESSAGE_MAX_SIZE, Message, NodePossibleArchitecture,
    Ping, SoftwareVersion,
    client::{ClientDefaultHandshake, ClientMessage, p2p::UserID},
    payload::{DeliveredPayload, RoutedPayload},
    session::{recv_message, send_message},
};

pub mod log;
pub mod neighbour;
pub mod shout;

/// UUID v7 (without hyphens), the default rule that User IDs have to follow.
pub const DEFAULT_USERID_FORMAT_RULE: &str = "^[0-9a-f]{12}7[0-9a-f]{3}[89ab][0-9a-f]{15}$";
/// What users are told when a Node disconnects them because its settings changed.
pub const DEFAULT_RELOAD_NOTICE: &str = "Node changed its settings/rules. Please reconnect";
/// The status a Node answers a Node-to-Node handshake with when it is accepted.
pub const NODE_HANDSHAKE_OK: &str = "ok";

/// The `server_config` of a Node.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct NodeSettings {
    /// Architecture the Node serves.
    pub architecture: NodePossibleArchitecture,
    /// Minimum time between two messages of the same user, in seconds. `0` disables it.
    pub rate_limit: u32,
    /// Maximum amount of users connected at once (`None` is unlimited).
    pub user_count: Option<u32>,
    /// Seconds the Node waits for a peer to complete a handshake.
    pub timeout: u32,
    /// Regex that the ID of every user has to match, defaults to [DEFAULT_USERID_FORMAT_RULE] (UUID v7).
    pub userid_format_rule: String,
    /// Maximum length (in bytes) of an encrypted message, without its padding.
    pub max_message_length: u32,
}
impl NodeSettings {
    pub fn new(architecture: NodePossibleArchitecture) -> Self {
        NodeSettings {
            architecture,
            rate_limit: 0,
            user_count: None,
            timeout: 30,
            userid_format_rule: DEFAULT_USERID_FORMAT_RULE.to_string(),
            max_message_length: MESSAGE_MAX_SIZE as u32,
        }
    }

    pub fn with_rate_limit(mut self, seconds: u32) -> Self {
        self.rate_limit = seconds;
        self
    }
    pub fn with_user_count(mut self, max_users: u32) -> Self {
        self.user_count = Some(max_users);
        self
    }
    pub fn with_timeout(mut self, seconds: u32) -> Self {
        self.timeout = seconds;
        self
    }
    pub fn with_userid_format_rule(mut self, regex: impl Into<String>) -> Self {
        self.userid_format_rule = regex.into();
        self
    }
    pub fn with_max_message_length(mut self, length: u32) -> Self {
        self.max_message_length = length;
        self
    }

    /// Checks that the settings can actually be used (the ID rule is a valid regex, the max length fits a message...)
    pub fn validate(&self) -> Result<(), Error> {
        anchored_rule(&self.userid_format_rule)
            .map_err(|e| Error::new(InvalidData, format!("Invalid userid_format_rule: {e}")))?;
        if self.timeout == 0 {
            return Err(Error::new(InvalidData, "timeout must be at least 1 second"));
        }
        if self.max_message_length == 0 {
            return Err(Error::new(
                InvalidData,
                "max_message_length must be at least 1",
            ));
        }
        if self.max_message_length as usize > MESSAGE_MAX_SIZE {
            return Err(Error::new(
                InvalidData,
                format!("max_message_length can't be bigger than {MESSAGE_MAX_SIZE}"),
            ));
        }
        Ok(())
    }

    pub(crate) fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.timeout.max(1)))
    }

    pub(crate) fn rate_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.rate_limit))
    }

    pub(crate) fn rate_limiter(&self) -> RateLimiter {
        RateLimiter::new(self.rate_interval())
    }

    /// Strictly checks a user ID, returning the reason it is refused. An ID is only accepted when it:
    /// - is not empty
    /// - has nothing but null padding after its text (no null bytes in the middle)
    /// - is made of printable ASCII only (no spaces, control characters or multi-byte characters)
    /// - matches the whole `userid_format_rule` (the rule is anchored, a partial match is not enough)
    pub fn check_user_id(&self, id: &UserID) -> Result<(), &'static str> {
        let end = id.iter().position(|b| *b == 0).unwrap_or(id.len());
        let (text, padding) = id.split_at(end);
        if text.is_empty() {
            return Err("User ID is empty");
        }
        if padding.iter().any(|b| *b != 0) {
            return Err("User ID has data after its padding");
        }
        if !text.iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Err("User ID must be printable ASCII");
        }
        let text = std::str::from_utf8(text).map_err(|_| "User ID must be printable ASCII")?;
        let rule = anchored_rule(&self.userid_format_rule)
            .map_err(|_| "This Node has an invalid userid_format_rule")?;
        if rule.is_match(text) {
            Ok(())
        } else {
            Err("User ID doesn't follow this Node's userid_format_rule")
        }
    }

    /// Whether [NodeSettings::check_user_id] accepts `id`.
    pub fn accepts_user_id(&self, id: &UserID) -> bool {
        self.check_user_id(id).is_ok()
    }
}

/// Compiles the rule so it has to match the whole ID.
fn anchored_rule(rule: &str) -> Result<Regex, regex::Error> {
    Regex::new(&format!("^(?:{rule})$"))
}

#[derive(Archive, Serialize, Deserialize, Debug, PartialEq)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct NodeAckResponse {
    server_config: NodeSettings,
}
impl NodeAckResponse {
    pub fn new(server_config: NodeSettings) -> Self {
        NodeAckResponse { server_config }
    }

    pub fn get_config(&self) -> NodeSettings {
        self.server_config.clone()
    }
}

/// `supported_types`, which a Node answers a ping (or a handshake asking for a type it doesn't serve) with.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct SupportedTypes {
    pub types: Vec<NodePossibleArchitecture>,
}

/// `{ version, type }`, a Node asking another Node to pair.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct NodeHandshake {
    pub version: SoftwareVersion,
    pub architecture: NodePossibleArchitecture,
}
impl NodeHandshake {
    pub fn new(architecture: NodePossibleArchitecture) -> Self {
        NodeHandshake {
            version: SoftwareVersion::project_version(),
            architecture,
        }
    }
}

/// `{ version, "ok" }`, accepting a [NodeHandshake].
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct NodeHandshakeAck {
    pub version: SoftwareVersion,
    pub status: String,
}
impl NodeHandshakeAck {
    pub fn ok() -> Self {
        NodeHandshakeAck {
            version: SoftwareVersion::project_version(),
            status: NODE_HANDSHAKE_OK.to_string(),
        }
    }
}

/// Paired Nodes tell each other which users can be reached through them, this is how the network is mapped.
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct UserAnnounce {
    pub user_id: UserID,
}

/// Messages that the Node may send. You **should NOT serialize this**, instead, build this as a [Message]
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum NodeMessage {
    NodeAckResponse(NodeAckResponse),
    Ping(Ping),
    /// The types the Node serves.
    SupportedTypes(SupportedTypes),
    /// Denial (or failure) of a handshake or of a message, with the reason.
    Denial(DenialReasonMessage),
    /// The Node is ending the session of this user, with the reason. Unlike a [NodeMessage::Denial], nothing follows it.
    Disconnect(DenialReasonMessage),

    /// `{ version, type }` Node-to-Node handshake.
    NodeHandshake(NodeHandshake),
    /// `{ version, "ok" }` Node-to-Node handshake accepted.
    NodeHandshakeAck(NodeHandshakeAck),
    /// The Node accepted a [crate::client::ClientMessage::ClientSetId], this is the user's new ID.
    IdChanged(UserID),

    /// A user that can be reached through the sender Node.
    UserAnnounce(UserAnnounce),
    /// `{ encrypted_msg, MAC, dest }`, Node-to-Node message that is on its way to `dest`.
    Route(Box<RoutedPayload>),
    /// `{ encrypted_msg, MAC, sender }`, a Node delivering a message to a user.
    Delivery(Box<DeliveredPayload>),
}
impl NodeMessage {
    pub fn build_ack(server_config: NodeSettings) -> NodeAckResponse {
        NodeAckResponse { server_config }
    }

    pub fn denial(reason: impl Into<String>) -> Message {
        Message::NodeMessage(NodeMessage::Denial(DenialReasonMessage::new(reason)))
    }

    /// The last thing a Node tells a user it is about to disconnect.
    pub fn disconnect(reason: impl Into<String>) -> Message {
        Message::NodeMessage(NodeMessage::Disconnect(DenialReasonMessage::new(reason)))
    }
}

/// Allows a key (a user) one message per `interval`.
#[derive(Debug)]
pub struct RateLimiter {
    interval: Duration,
    last: HashMap<UserID, Instant>,
}
impl RateLimiter {
    pub fn new(interval: Duration) -> Self {
        RateLimiter {
            interval,
            last: HashMap::new(),
        }
    }

    /// Returns whether `id` may send a message at `now`, registering it if so.
    /// Changes the interval, the time every user last sent a message is kept.
    pub fn set_interval(&mut self, interval: Duration) {
        self.interval = interval;
    }

    pub fn check(&mut self, id: UserID, now: Instant) -> bool {
        if self.interval.is_zero() {
            return true;
        }
        match self.last.get(&id) {
            Some(last) if now.duration_since(*last) < self.interval => false,
            _ => {
                self.last.insert(id, now);
                true
            }
        }
    }

    pub fn forget(&mut self, id: &UserID) {
        self.last.remove(id);
    }
}

/// Handles the receiving handshake from a client and answers following protocol
pub async fn handle_user_handshake(
    stream: &mut TcpStream,
    server_info: NodeAckResponse,
) -> Result<(&mut TcpStream, ClientDefaultHandshake), Error> {
    handle_user_handshake_with(stream, server_info, |_| Ok(())).await
}

/// Same as [handle_user_handshake], but `admission` can still refuse the user (with a reason),
/// for example when the Node is full.
pub async fn handle_user_handshake_with<F>(
    stream: &mut TcpStream,
    server_info: NodeAckResponse,
    admission: F,
) -> Result<(&mut TcpStream, ClientDefaultHandshake), Error>
where
    F: FnOnce(&ClientDefaultHandshake) -> Result<(), String>,
{
    let wait = server_info.server_config.handshake_timeout();
    let message = timeout(wait, recv_message(stream))
        .await
        .map_err(|_| Error::new(TimedOut, "Peer took too long to send its handshake"))??;

    match message {
        Message::ClientMessage(ClientMessage::ClientDefaultHandshake(handshake)) => {
            process_user_handshake(stream, handshake, server_info, admission).await
        }
        _ => Err(Error::new(
            InvalidData,
            "Node received invalid/unknown ACK format",
        )),
    }
}

/// Resolves a handshake that was already read from `stream`, answering the user with:
/// - the Node's settings, if everything is fine
/// - a denial with a reason: the version differs, the user ID doesn't follow the `userid_format_rule` or `admission` refused it
/// - the supported types, if the Node doesn't serve the architecture the user wants
pub async fn process_user_handshake<F>(
    stream: &mut TcpStream,
    handshake: ClientDefaultHandshake,
    server_info: NodeAckResponse,
    admission: F,
) -> Result<(&mut TcpStream, ClientDefaultHandshake), Error>
where
    F: FnOnce(&ClientDefaultHandshake) -> Result<(), String>,
{
    let config = &server_info.server_config;

    if handshake.get_version() != SoftwareVersion::project_version() {
        return deny(
            stream,
            "Software version of this Node and connecting peer is mismatched",
        )
        .await;
    }

    if handshake.get_target_type().to_node() != Some(config.architecture) {
        let supported = Message::NodeMessage(NodeMessage::SupportedTypes(SupportedTypes {
            types: vec![config.architecture],
        }));
        send_message(stream, &supported).await?;
        return Err(Error::new(
            Other,
            "This Node doesn't support the type the user asked for",
        ));
    }

    if let Err(reason) = config.check_user_id(&handshake.get_own_id()) {
        return deny(stream, reason).await;
    }

    if let Err(reason) = admission(&handshake) {
        return deny(stream, &reason).await;
    }

    let answer = Message::NodeMessage(NodeMessage::NodeAckResponse(server_info));
    send_message(stream, &answer).await?;

    Ok((stream, handshake))
}

async fn deny<'a>(
    stream: &'a mut TcpStream,
    reason: &str,
) -> Result<(&'a mut TcpStream, ClientDefaultHandshake), Error> {
    send_message(stream, &NodeMessage::denial(reason)).await?;
    Err(Error::new(Other, reason.to_string()))
}

/// Answers a single ping received on `socket` with the types this Node supports. Datagrams that
/// are not pings are ignored (an [InvalidData] error is returned).
pub async fn handle_ping(socket: &UdpSocket, settings: &NodeSettings) -> Result<(), Error> {
    handle_ping_logged(socket, settings, &NodeLog::default()).await
}

/// Same as [handle_ping], writing to the `log` of the Node.
pub async fn handle_ping_logged(
    socket: &UdpSocket,
    settings: &NodeSettings,
    log: &NodeLog,
) -> Result<(), Error> {
    let mut buf = [0u8; BUFFER_DEFAULT_SIZE];
    let (read, from) = socket.recv_from(&mut buf).await?;

    match Message::deserialize(&buf[..read])? {
        Message::ClientMessage(ClientMessage::Ping(ping)) => {
            log.info(format_args!(
                "ping from {from}: version {:?}, peer {}",
                ping.version,
                quoted(&ping.peer)
            ));
            let answer = Message::NodeMessage(NodeMessage::SupportedTypes(SupportedTypes {
                types: vec![settings.architecture],
            }));
            let bytes = Message::serialize(&answer)
                .map_err(|_| Error::new(InvalidData, "Could not serialize supported types"))?;
            socket.send_to(&bytes, from).await?;
            Ok(())
        }
        _ => Err(Error::new(
            InvalidData,
            "Received something that is not a Ping",
        )),
    }
}

/// Answers pings forever, ignoring whatever else arrives. Only returns on a socket error.
pub async fn serve_ping(socket: UdpSocket, settings: NodeSettings) -> Result<(), Error> {
    serve_ping_logged(socket, settings, NodeLog::default()).await
}

/// Same as [serve_ping], writing to the `log` of the Node.
pub async fn serve_ping_logged(
    socket: UdpSocket,
    settings: NodeSettings,
    log: NodeLog,
) -> Result<(), Error> {
    loop {
        match handle_ping_logged(&socket, &settings, &log).await {
            Err(e) if e.kind() != InvalidData => return Err(e),
            _ => {}
        }
    }
}

/// Initiates the Node-to-Node handshake through `stream`: sends `{ version, type }` and waits for `{ version, "ok" }`.
/// - On error: the other Node denied it (with its reason) or said nothing (the connection was closed).
pub async fn node_initiate_handshake(
    stream: &mut TcpStream,
    architecture: NodePossibleArchitecture,
) -> Result<NodeHandshakeAck, Error> {
    let handshake =
        Message::NodeMessage(NodeMessage::NodeHandshake(NodeHandshake::new(architecture)));
    send_message(stream, &handshake).await?;

    match crate::client::recv_handshake_answer(stream).await? {
        Message::NodeMessage(NodeMessage::NodeHandshakeAck(ack)) => {
            if ack.version != SoftwareVersion::project_version() {
                return Err(Error::other("Paired Node's software version is mismatched"));
            }
            if ack.status != NODE_HANDSHAKE_OK {
                return Err(Error::other(format!(
                    "Paired Node did not answer ok: {}",
                    ack.status
                )));
            }
            Ok(ack)
        }
        Message::NodeMessage(NodeMessage::Denial(denial)) => Err(Error::other(format!(
            "Node denied the handshake: {}",
            denial.reason()
        ))),
        _ => Err(Error::new(
            InvalidData,
            "Did not receive a Node handshake answer",
        )),
    }
}

/// Resolves a Node-to-Node handshake that was already read from `stream`, answering with `{ version, "ok" }`
/// or with the reason it was denied (when the version or the type differs).
pub async fn node_respond_handshake(
    stream: &mut TcpStream,
    incoming: &NodeHandshake,
    architecture: NodePossibleArchitecture,
) -> Result<(), Error> {
    let denial = if incoming.version != SoftwareVersion::project_version() {
        Some("Software version of this Node and the pairing one is mismatched")
    } else if incoming.architecture != architecture {
        Some("Nodes of different types can't pair")
    } else {
        None
    };

    if let Some(reason) = denial {
        send_message(stream, &NodeMessage::denial(reason)).await?;
        return Err(Error::new(Other, reason));
    }

    send_message(
        stream,
        &Message::NodeMessage(NodeMessage::NodeHandshakeAck(NodeHandshakeAck::ok())),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::USER_ID_SIZE;

    fn id_from(text: &str) -> UserID {
        let mut id = [0u8; USER_ID_SIZE];
        id[..text.len()].copy_from_slice(text.as_bytes());
        id
    }

    #[test]
    fn default_rule_accepts_uuid_v7_only() {
        let settings = NodeSettings::new(NodePossibleArchitecture::Shout);
        let v7 = uuid::Uuid::now_v7().simple().to_string();
        let v4 = uuid::Uuid::new_v4().simple().to_string();

        assert!(settings.accepts_user_id(&id_from(&v7)));
        assert!(!settings.accepts_user_id(&id_from(&v4)));
        assert!(!settings.accepts_user_id(&id_from("not an id")));
    }

    #[test]
    fn user_ids_are_checked_strictly() {
        let loose =
            NodeSettings::new(NodePossibleArchitecture::Shout).with_userid_format_rule(".*");
        let empty = [0u8; USER_ID_SIZE];
        assert_eq!(loose.check_user_id(&empty), Err("User ID is empty"));

        let mut nul_inside = id_from("ab");
        nul_inside[4] = b'c';
        assert_eq!(
            loose.check_user_id(&nul_inside),
            Err("User ID has data after its padding")
        );

        for bad in ["has space", "tab\there", "caf\u{e9}"] {
            assert_eq!(
                loose.check_user_id(&id_from(bad)),
                Err("User ID must be printable ASCII"),
                "{bad}"
            );
        }
        assert!(loose.check_user_id(&[b'a'; USER_ID_SIZE]).is_ok());

        // a rule that only matches part of the ID is not enough
        let partial =
            NodeSettings::new(NodePossibleArchitecture::Shout).with_userid_format_rule("[a-z]{3}");
        assert!(partial.check_user_id(&id_from("abc")).is_ok());
        assert!(partial.check_user_id(&id_from("abcd")).is_err());
        assert!(partial.check_user_id(&id_from("1abc")).is_err());

        let v7 = uuid::Uuid::now_v7().simple().to_string();
        let default = NodeSettings::new(NodePossibleArchitecture::Shout);
        assert!(default.check_user_id(&id_from(&v7)).is_ok());
    }

    #[test]
    fn custom_rule_and_validation() {
        let settings = NodeSettings::new(NodePossibleArchitecture::Shout)
            .with_userid_format_rule("^[a-z]{3}$");
        assert!(settings.validate().is_ok());
        assert!(settings.accepts_user_id(&id_from("abc")));
        assert!(!settings.accepts_user_id(&id_from("abcd")));

        let broken = settings.clone().with_userid_format_rule("(");
        assert!(broken.validate().is_err());
        assert!(!broken.accepts_user_id(&id_from("abc")));

        let too_long = NodeSettings::new(NodePossibleArchitecture::Shout)
            .with_max_message_length(MESSAGE_MAX_SIZE as u32 + 1);
        assert!(too_long.validate().is_err());
    }

    #[test]
    fn rate_limiter_allows_one_message_per_interval() {
        let start = Instant::now();
        let id = id_from("a");
        let other = id_from("b");
        let mut limiter = RateLimiter::new(Duration::from_secs(2));

        assert!(limiter.check(id, start));
        assert!(!limiter.check(id, start + Duration::from_secs(1)));
        assert!(limiter.check(other, start + Duration::from_secs(1)));
        assert!(limiter.check(id, start + Duration::from_secs(2)));

        limiter.forget(&id);
        assert!(limiter.check(id, start + Duration::from_secs(2)));
    }

    #[test]
    fn disabled_rate_limiter_allows_everything() {
        let start = Instant::now();
        let mut limiter = RateLimiter::new(Duration::ZERO);
        assert!(limiter.check(id_from("a"), start));
        assert!(limiter.check(id_from("a"), start));
    }
}
