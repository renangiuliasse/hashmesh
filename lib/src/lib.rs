/*!
 * Low-level library that handles (at least should) many common
 * abstractions and features for both the Server (Node) and the Client.
 *
 * ## Some things aren't really to pay attention!
 * Classes, structs, and enums that end or start with "Archive", "Mocked", "Archived" or
 * "Resolved" are some examples, these classes are **generated** for
 * serialization and deserialization of abstract objects for sending
 * and receiving objects in TCP connections or for storing and encrypting
 * objects and information.
 */

use rkyv::{
    Archive, Archived, Deserialize, Serialize, access, deserialize, rancor, to_bytes,
    util::AlignedVec,
};
use std::{
    fmt::{self, Debug, Display},
    io::{Error, ErrorKind::InvalidData},
    str::FromStr,
};

use crate::{client::ClientMessage, node::NodeMessage};

pub mod client;
pub mod crypto;
pub mod node;
pub mod payload;
pub mod session;

#[derive(Archive, Serialize, Deserialize, Debug, PartialEq)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum ArchitectureType {
    ClientPossibleArchitecture,
    NodePossibleArchitecture,
}
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone, Copy)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum ClientPossibleArchitecture {
    P2P,
    WorstFlood,
    Shout,
    Neighbour,
}
impl ClientPossibleArchitecture {
    /// The Node architecture that serves this client architecture, if any.
    /// P2P and WorstFlood are Nodeless, so no Node can serve them.
    pub fn to_node(self) -> Option<NodePossibleArchitecture> {
        match self {
            Self::Shout => Some(NodePossibleArchitecture::Shout),
            Self::Neighbour => Some(NodePossibleArchitecture::Neighbour),
            Self::P2P | Self::WorstFlood => None,
        }
    }
}
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone, Copy)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum NodePossibleArchitecture {
    Shout,
    Neighbour,
}
impl Display for NodePossibleArchitecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shout => write!(f, "shout"),
            Self::Neighbour => write!(f, "neighbour"),
        }
    }
}
impl FromStr for NodePossibleArchitecture {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "shout" => Ok(Self::Shout),
            "neighbour" => Ok(Self::Neighbour),
            other => Err(format!(
                "unknown node architecture '{other}', expected 'shout' or 'neighbour'"
            )),
        }
    }
}

pub const BUFFER_DEFAULT_SIZE: usize = 4096;
pub const MAC_SIZE: usize = 64;
pub const USER_ID_SIZE: usize = 32;
pub const MESSAGE_MAX_SIZE: usize = 2048;
/// The value of the `peer` field of a [Ping] sent by (or answered by) a user.
pub const PING_PEER_USER: &str = "user";

pub fn get_free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("Failed to bind to an ephemeral port")
        .local_addr()
        .expect("Failed to get local address")
        .port()
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Archive, Copy, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct SoftwareVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SoftwareVersion {
    pub fn project_version() -> SoftwareVersion {
        let version_str = env!("CARGO_PKG_VERSION");
        let parts: Vec<&str> = version_str.split('.').collect();
        let major = parts[0].parse().expect("Failed to parse major version");
        let minor = parts[1].parse().expect("Failed to parse minor version");
        let patch = parts[2].parse().expect("Failed to parse patch version");

        SoftwareVersion {
            major,
            minor,
            patch,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Archive)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct Ping {
    pub version: SoftwareVersion,
    pub peer: String,
}

impl Ping {
    pub fn new(peer_type: &str) -> Self {
        Ping {
            version: SoftwareVersion::project_version(),
            peer: peer_type.to_string(),
        }
    }

    /// A ping coming from (or answered by) a user: `{ version, peer = "user" }`
    pub fn user() -> Self {
        Self::new(PING_PEER_USER)
    }
}

/// Why a peer denied or ended something. Every reason is a plain variant, so it costs a byte on the wire and the
/// receiver decides how to word it.
#[derive(Debug, Archive, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum DenialReason {
    Impossible, // for empty fields, unknown operations, etc.
    NodeAndClientVersionMismatch,
    EmptyUserID,
    UserIDHasDataAfterPadding,
    UserIDNotPrintableAscii,
    UserIDBreaksFormatRule,
    NodeInvalidUserIDFormatRule,
    UserIDAlreadyConnected,
    NodeFull,
    EmptyMessage,
    MessageTooLong,
    MessageToSelf,
    RateLimitExceeded,
    UnexpectedMessage,
    TooManyInvalidMessages,
    /// The Node reloaded its settings and ended the session. Users have to reconnect.
    NodeSettingsChanged,
    NodeVersionMismatch,
    NodeTypeMismatch,
    PeerVersionMismatch,
}

impl Display for DenialReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DenialReason::Impossible => "Impossible",
            DenialReason::NodeAndClientVersionMismatch => {
                "Software version of this Node and the client is mismatched"
            }
            DenialReason::EmptyUserID => "User ID is empty",
            DenialReason::UserIDHasDataAfterPadding => "User ID has data after its padding",
            DenialReason::UserIDNotPrintableAscii => "User ID must be printable ASCII",
            DenialReason::UserIDBreaksFormatRule => {
                "User ID doesn't follow this Node's userid_format_rule"
            }
            DenialReason::NodeInvalidUserIDFormatRule => {
                "This Node has an invalid userid_format_rule"
            }
            DenialReason::UserIDAlreadyConnected => "A user with this ID is already connected",
            DenialReason::NodeFull => "This Node is full",
            DenialReason::EmptyMessage => "Empty message",
            DenialReason::MessageTooLong => "Message is longer than this Node's max_message_length",
            DenialReason::MessageToSelf => "Can't send a message to yourself",
            DenialReason::RateLimitExceeded => "Rate limit exceeded",
            DenialReason::UnexpectedMessage => "Unexpected message",
            DenialReason::TooManyInvalidMessages => "Too many invalid messages",
            DenialReason::NodeSettingsChanged => {
                "Node changed its settings/rules. Please reconnect"
            }
            DenialReason::NodeVersionMismatch => {
                "Software version of this Node and the pairing one is mismatched"
            }
            DenialReason::NodeTypeMismatch => "Nodes of different types can't pair",
            DenialReason::PeerVersionMismatch => "Peer's software version is mismatched",
        })
    }
}

/// The "reason" of a denial or failure. Peers may also deny by simply saying nothing (closing the connection).
#[derive(Archive, Serialize, Deserialize, Debug, PartialEq, Clone)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub struct DenialReasonMessage {
    pub reason: DenialReason,
}
impl DenialReasonMessage {
    pub fn new(reason: DenialReason) -> Self {
        DenialReasonMessage { reason }
    }

    pub fn reason(&self) -> DenialReason {
        self.reason
    }
}
impl Display for DenialReasonMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Archive)]
#[rkyv(compare(PartialEq), derive(Debug))]
pub enum Message {
    ClientMessage(ClientMessage),
    NodeMessage(NodeMessage),
}
impl Message {
    pub fn serialize(msg: &Message) -> Result<AlignedVec, rancor::Error> {
        to_bytes::<rancor::Error>(msg)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Message, Error> {
        let bytes = aligned(bytes);
        let access_result: Result<&ArchivedMessage, rancor::Error> =
            access::<Archived<Message>, rancor::Error>(&bytes);
        if access_result.is_err() {
            return Err(Error::new(InvalidData, "Could not access Message"));
        }
        let archived: &<Message as Archive>::Archived = access_result.unwrap();
        let deserialize: Result<Message, rancor::Error> =
            deserialize::<Message, rancor::Error>(archived);
        if deserialize.is_err() {
            return Err(Error::new(
                InvalidData,
                "Could not deserialize Message".to_string(),
            ));
        }

        Ok(deserialize.unwrap())
    }
}

/// Copies `bytes` into an aligned buffer. rkyv needs aligned memory to access archived data, and
/// a slice taken from a network buffer gives no such guarantee.
pub fn aligned(bytes: &[u8]) -> AlignedVec {
    let mut vec = AlignedVec::with_capacity(bytes.len());
    vec.extend_from_slice(bytes);
    vec
}

/// Fixes byte array to length "size" and fills missing bytes
pub fn pad_bytes<const F: usize>(bytes: &[u8], size: usize) -> [u8; F] {
    let mut buffer = [0u8; F];
    let min_len = bytes.len().min(size);

    buffer[0..min_len].copy_from_slice(&bytes[0..min_len]);

    buffer
}

/// Shears byte array to length "size" and removes left bytes
pub fn shear_bytes<const F: usize>(bytes: &[u8]) -> Option<[u8; F]> {
    if bytes.len() < F {
        return None;
    }

    Some(bytes[0..F].try_into().unwrap())
}

/// Fixes byte array to length "size" by either removing or padding bytes
pub fn fix_byte_buffer<const F: usize>(bytes: &[u8], size: usize) -> [u8; F] {
    match shear_bytes::<F>(bytes) {
        None => pad_bytes::<F>(bytes, size),
        Some(new_bytes) => new_bytes,
    }
}
