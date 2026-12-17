use std::time::Duration;

use lib::{ClientPossibleArchitecture, MESSAGE_MAX_SIZE, USER_ID_SIZE, node::NodeSettings};

pub type ConnId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    P2P,
    WorstFlood,
    Shout,
    Neighbour,
}

impl Arch {
    pub fn from_label(label: &str) -> Option<Arch> {
        Arch::ALL
            .into_iter()
            .find(|a| a.label().eq_ignore_ascii_case(label))
    }

    pub const ALL: [Arch; 4] = [Arch::P2P, Arch::WorstFlood, Arch::Shout, Arch::Neighbour];

    pub fn label(self) -> &'static str {
        match self {
            Arch::P2P => "P2P",
            Arch::WorstFlood => "WorstFlood",
            Arch::Shout => "Shout",
            Arch::Neighbour => "Neighbour",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Arch::P2P => "Direct to a single peer, no nodes in between.",
            Arch::WorstFlood => "Every user is a node, the message floods the mesh.",
            Arch::Shout => "The node relays it to everybody connected to it.",
            Arch::Neighbour => {
                "Paired nodes route it to the destination without revealing who sent it."
            }
        }
    }

    pub fn needs_destination(self) -> bool {
        matches!(self, Arch::WorstFlood | Arch::Neighbour)
    }

    pub fn to_lib(self) -> ClientPossibleArchitecture {
        match self {
            Arch::P2P => ClientPossibleArchitecture::P2P,
            Arch::WorstFlood => ClientPossibleArchitecture::WorstFlood,
            Arch::Shout => ClientPossibleArchitecture::Shout,
            Arch::Neighbour => ClientPossibleArchitecture::Neighbour,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Connecting,
    Listening,
    Online,
    Failed(String),
    Closed,
}

impl Status {
    pub fn label(&self) -> &str {
        match self {
            Status::Connecting => "Connecting",
            Status::Online => "Online",
            Status::Failed(_) => "Error",
            Status::Closed => "Closed",
            Status::Listening => "Listening",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Bubble {
    pub text: String,
    pub mine: bool,
    pub verified: bool,
    pub node_refused: bool,
    /// who sent it (for incoming messages) or who it was sent to
    pub to: Option<String>,
    pub secure: Secure,
}

/// what GPG did to a message
#[derive(Debug, Clone, PartialEq)]
pub enum Secure {
    Plain,
    Working,
    Encrypted { signer: Option<String> },
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Connection {
    pub id: ConnId,
    pub name: String,
    pub arch: Arch,
    pub addr: String,
    pub status: Status,
    pub node: Option<NodeSettings>,
    pub peers: Vec<String>,
    pub chat: Vec<Bubble>,
    pub log: Vec<String>,
    pub latency: Option<Duration>,
    pub sent: usize,
    pub received: usize,
    /// Shared key, kept so the connection can be reopened
    pub key: String,
    /// P2P only: wait for the peer instead of dialing it
    pub listen: bool,
    pub temporary: bool,
    /// The ID this connection is currently using (empty until it connects)
    pub me: String,
    /// The ID asked for by the user, used in every handshake of this connection
    pub my_id: Option<String>,
    /// GPG keys in use
    pub gpg: Option<lib::client::gpg::Choice>,
}

impl Connection {
    pub fn new(id: ConnId, name: String, arch: Arch, addr: String) -> Self {
        Connection {
            id,
            name,
            arch,
            addr,
            status: Status::Connecting,
            node: None,
            peers: Vec::new(),
            chat: Vec::new(),
            log: Vec::new(),
            latency: None,
            sent: 0,
            received: 0,
            key: String::new(),
            listen: false,
            temporary: true,
            me: String::new(),
            my_id: None,
            gpg: None,
        }
    }

    pub fn max_message_len(&self) -> usize {
        self.node
            .as_ref()
            .map_or(MESSAGE_MAX_SIZE, |n| n.max_message_length as usize)
    }
}

/// the settings of a Node, one line each, as the Node announced them
pub fn describe(node: &NodeSettings) -> Vec<String> {
    vec![
        format!("architecture: {}", node.architecture),
        format!("rate_limit: {}", node.rate_limit),
        format!(
            "user_count: {}",
            node.user_count
                .map_or("unlimited".into(), |n| n.to_string())
        ),
        format!("timeout: {}", node.timeout),
        format!("userid_format_rule: {}", node.userid_format_rule),
        format!("max_message_length: {}", node.max_message_length),
    ]
}

/// what a Node enforces now that it didn't before, one line per setting that differs
pub fn differences(old: &NodeSettings, new: &NodeSettings) -> Vec<String> {
    describe(old)
        .into_iter()
        .zip(describe(new))
        .filter(|(before, after)| before != after)
        .map(|(before, after)| {
            let (name, before) = before.split_once(": ").unwrap_or(("", &before));
            let after = after.split_once(": ").map_or(after.as_str(), |(_, a)| a);
            format!("{name}: {before} → {after}")
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Online,
    Connecting,
    Failed,
    Arch(Arch),
}

impl Filter {
    pub fn accepts(self, conn: &Connection) -> bool {
        match self {
            Filter::All => true,
            Filter::Online => conn.status == Status::Online,
            Filter::Connecting => conn.status == Status::Connecting,
            Filter::Failed => matches!(conn.status, Status::Failed(_)),
            Filter::Arch(arch) => conn.arch == arch,
        }
    }
}

pub fn visible<'a>(conns: &'a [Connection], filter: Filter, query: &str) -> Vec<&'a Connection> {
    let query = query.trim().to_lowercase();
    conns
        .iter()
        .filter(|c| filter.accepts(c))
        .filter(|c| {
            query.is_empty()
                || c.name.to_lowercase().contains(&query)
                || c.addr.to_lowercase().contains(&query)
        })
        .collect()
}

pub fn count(conns: &[Connection], filter: Filter) -> usize {
    conns.iter().filter(|c| filter.accepts(c)).count()
}

pub fn check_outgoing(conn: &Connection, text: &str, dest: &str) -> Result<(), String> {
    if conn.status != Status::Online {
        return Err("The connection is not online".into());
    }
    if text.trim().is_empty() {
        return Err("Type a message".into());
    }
    let limit = conn.max_message_len();
    // with GPG the size that matters is the encrypted one, checked once it exists
    if conn.gpg.is_none() && text.len() > limit {
        return Err(format!(
            "The message is {} bytes, the limit is {limit}",
            text.len()
        ));
    }
    if conn.arch.needs_destination() {
        let dest = dest.trim();
        if dest.is_empty() {
            return Err("Enter the recipient's ID".into());
        }
        if dest.len() > USER_ID_SIZE {
            return Err(format!("An ID has at most {USER_ID_SIZE} characters"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(id: ConnId, name: &str, arch: Arch, status: Status) -> Connection {
        let mut c = Connection::new(id, name.into(), arch, format!("10.0.0.{id}:7777"));
        c.status = status;
        c
    }

    fn sample() -> Vec<Connection> {
        vec![
            conn(1, "Home", Arch::Shout, Status::Online),
            conn(2, "Renan", Arch::P2P, Status::Online),
            conn(3, "Lab", Arch::Neighbour, Status::Failed("denied".into())),
            conn(4, "Mesh", Arch::WorstFlood, Status::Connecting),
        ]
    }

    #[test]
    fn filters_by_status_and_architecture() {
        let all = sample();
        assert_eq!(count(&all, Filter::All), 4);
        assert_eq!(count(&all, Filter::Online), 2);
        assert_eq!(count(&all, Filter::Connecting), 1);
        assert_eq!(count(&all, Filter::Failed), 1);
        assert_eq!(count(&all, Filter::Arch(Arch::Shout)), 1);
        assert_eq!(count(&all, Filter::Arch(Arch::P2P)), 1);
    }

    #[test]
    fn search_matches_name_or_address_ignoring_case() {
        let all = sample();
        let names = |q| {
            visible(&all, Filter::All, q)
                .iter()
                .map(|c| c.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(names("ren"), vec![2]);
        assert_eq!(names("10.0.0.3"), vec![3]);
        assert_eq!(names("  "), vec![1, 2, 3, 4]);
        assert!(visible(&all, Filter::Online, "lab").is_empty());
    }

    #[test]
    fn outgoing_needs_an_online_connection_and_some_text() {
        let offline = conn(1, "x", Arch::Shout, Status::Connecting);
        assert!(check_outgoing(&offline, "hi", "").is_err());

        let online = conn(1, "x", Arch::Shout, Status::Online);
        assert!(check_outgoing(&online, "   ", "").is_err());
        assert!(check_outgoing(&online, "hi", "").is_ok());
    }

    #[test]
    fn outgoing_respects_the_node_limit() {
        let mut c = conn(1, "x", Arch::Shout, Status::Online);
        let long = "a".repeat(MESSAGE_MAX_SIZE + 1);
        assert!(check_outgoing(&c, &long, "").is_err());

        c.node = Some(
            NodeSettings::new(lib::NodePossibleArchitecture::Shout).with_max_message_length(4),
        );
        assert!(check_outgoing(&c, "abcd", "").is_ok());
        assert!(check_outgoing(&c, "abcde", "").is_err());
    }

    #[test]
    fn routed_architectures_need_a_destination() {
        let c = conn(1, "x", Arch::Neighbour, Status::Online);
        assert!(check_outgoing(&c, "hi", "").is_err());
        assert!(check_outgoing(&c, "hi", &"f".repeat(USER_ID_SIZE + 1)).is_err());
        assert!(check_outgoing(&c, "hi", "0193a7c2f0e57abc8def0123456789ab").is_ok());

        let flood = conn(2, "y", Arch::WorstFlood, Status::Online);
        assert!(check_outgoing(&flood, "hi", "").is_err());
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use lib::NodePossibleArchitecture;

    #[test]
    fn only_the_settings_that_changed_are_reported() {
        let old = NodeSettings::new(NodePossibleArchitecture::Shout);
        let new = old.clone().with_rate_limit(3).with_user_count(10);
        assert_eq!(
            differences(&old, &new),
            vec!["rate_limit: 0 → 3", "user_count: unlimited → 10"]
        );
        assert!(differences(&old, &old).is_empty());
    }
}
