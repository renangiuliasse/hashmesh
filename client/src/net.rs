use std::{
    collections::HashMap,
    io::{
        Error,
        ErrorKind::{TimedOut, WouldBlock},
    },
    thread,
    time::{Duration, Instant},
};

use lib::{
    BUFFER_DEFAULT_SIZE, DenialReasonMessage, MESSAGE_MAX_SIZE, Message, USER_ID_SIZE,
    client::{
        ClientMessage, PING_TIMEOUT, User, id_to_string,
        p2p::{
            EncryptedMessage, Fingerprint, MAC, p2p_initiate_handshake, p2p_payload_size,
            p2p_send_encrypted_message, treat_incoming_p2p_handshake,
        },
        ping_and_wait, send_default_hanshake,
        worst_flood::{FloodEvent, WorstFloodPeer},
    },
    crypto::{compute_mac, verify_mac},
    fix_byte_buffer,
    node::{NodeMessage, NodeSettings},
    payload::message_len,
    session::{recv_message, send_message},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    task::JoinHandle,
    time::timeout,
};

use crate::model::{Arch, Bubble, ConnId, Secure, Status};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

pub enum Command {
    Connect {
        id: ConnId,
        arch: Arch,
        addr: String,
        key: String,
        listen: bool,
        /// ID to join with, a random one is used when `None`.
        me: Option<String>,
    },
    /// Asks the Node of the connection to give this user a new ID.
    SetId {
        id: ConnId,
        new_id: String,
    },
    Send {
        id: ConnId,
        text: String,
        dest: String,
    },
    Ping {
        id: ConnId,
        addr: String,
    },
    Close {
        id: ConnId,
    },
}

#[derive(Debug)]
pub enum Event {
    Status(ConnId, Status),
    Node(ConnId, NodeSettings),
    NodeRefused(ConnId, DenialReasonMessage),
    Incoming(ConnId, Bubble),
    Peers(ConnId, Vec<String>),
    Latency(ConnId, Duration),
    Log(ConnId, String),
    /// The ID this connection joins with.
    Me(ConnId, String),
    /// The Node accepted a new ID for this user.
    IdChanged(ConnId, String),
    /// The Node ended the session on its own, with the reason it gave.
    Disconnected(ConnId, String),
}

type Events = UnboundedSender<Event>;

enum Outgoing {
    Text { text: String, dest: String },
    SetId(String),
}

struct Session {
    outbox: UnboundedSender<Outgoing>,
    task: JoinHandle<()>,
}

struct Mesh {
    id: ConnId,
    key: String,
    peer: WorstFloodPeer,
    tasks: Vec<JoinHandle<()>>,
}

pub fn start(user_id: String) -> (UnboundedSender<Command>, UnboundedReceiver<Event>) {
    let (commands, command_rx) = mpsc::unbounded_channel();
    let (events, event_rx) = mpsc::unbounded_channel();

    thread::Builder::new()
        .name("hashmesh-net".into())
        .spawn(move || {
            tokio::runtime::Runtime::new()
                .expect("tokio runtime")
                .block_on(run(user_id, command_rx, events));
        })
        .expect("network thread");

    (commands, event_rx)
}

fn user(id: &str) -> User {
    User::new().change_id(id.to_string())
}

async fn run(user_id: String, mut commands: UnboundedReceiver<Command>, events: Events) {
    let mut sessions: HashMap<ConnId, Session> = HashMap::new();
    let mut mesh: Option<Mesh> = None;

    while let Some(command) = commands.recv().await {
        match command {
            Command::Connect {
                id,
                arch: Arch::WorstFlood,
                addr,
                key,
                me,
                ..
            } => {
                if mesh.is_none() {
                    let me = me.unwrap_or_else(|| user_id.clone());
                    let _ = events.send(Event::Me(id, me.clone()));
                    match open_mesh(id, &me, key, &events).await {
                        Ok(m) => mesh = Some(m),
                        Err(e) => {
                            let _ = events.send(Event::Status(id, Status::Failed(e.to_string())));
                            continue;
                        }
                    }
                }
                if let Some(mesh) = &mesh
                    && !addr.trim().is_empty()
                {
                    pair(mesh, addr, &events);
                }
            }
            Command::Connect {
                id,
                arch,
                addr,
                key,
                listen,
                me,
            } => {
                let (outbox, rx) = mpsc::unbounded_channel();
                let events = events.clone();
                let me = me.unwrap_or_else(|| user_id.clone());
                let _ = events.send(Event::Me(id, me.clone()));
                let me = user(&me);
                if listen {
                    let _ = events.send(Event::Status(id, Status::Listening));
                }
                let task = tokio::spawn(async move {
                    let result = match arch {
                        Arch::P2P => p2p_session(id, addr, key, listen, me, rx, &events).await,
                        _ => node_session(id, arch, addr, key, me, rx, &events).await,
                    };
                    let status = match result {
                        Ok(()) => Status::Closed,
                        Err(e) => Status::Failed(e.to_string()),
                    };
                    let _ = events.send(Event::Status(id, status));
                });
                sessions.insert(id, Session { outbox, task });
            }
            Command::Send { id, text, dest } => {
                if let Some(session) = sessions.get(&id) {
                    let _ = session.outbox.send(Outgoing::Text { text, dest });
                } else if let Some(mesh) = mesh.as_ref().filter(|m| m.id == id) {
                    let (message, mac) = seal(&mesh.key, &text);
                    let handed = mesh.peer.send(
                        fix_byte_buffer(dest.trim().as_bytes(), USER_ID_SIZE),
                        message,
                        mac,
                    );
                    let note = match handed {
                        0 => "Nobody is paired, the message went nowhere".to_string(),
                        n => format!("Message handed to {n} peer(s)"),
                    };
                    let _ = events.send(Event::Log(id, note));
                }
            }
            Command::SetId { id, new_id } => match sessions.get(&id) {
                Some(session) => {
                    let _ = session.outbox.send(Outgoing::SetId(new_id));
                }
                None => {
                    let _ = events.send(Event::Log(
                        id,
                        "Can't change the ID: this connection has no Node session".into(),
                    ));
                }
            },
            Command::Ping { id, addr } => {
                let events = events.clone();
                tokio::spawn(async move { ping(id, addr, &events).await });
            }
            Command::Close { id } => {
                if let Some(session) = sessions.remove(&id) {
                    session.task.abort();
                }
                if mesh.as_ref().is_some_and(|m| m.id == id) {
                    mesh.take()
                        .into_iter()
                        .flat_map(|m| m.tasks)
                        .for_each(|t| t.abort());
                }
                let _ = events.send(Event::Status(id, Status::Closed));
            }
        }
    }
}

pub fn seal(key: &str, text: &str) -> (EncryptedMessage, MAC) {
    let message: EncryptedMessage = fix_byte_buffer(text.as_bytes(), MESSAGE_MAX_SIZE);
    let mac = compute_mac(key.as_bytes(), &message);
    (message, mac)
}

pub fn open(key: &str, message: &EncryptedMessage, mac: &MAC) -> Bubble {
    Bubble {
        text: String::from_utf8_lossy(&message[..message_len(message)]).into_owned(),
        mine: false,
        verified: verify_mac(key.as_bytes(), message, mac),
        node_refused: false,
        to: None,
        secure: Secure::Plain,
    }
}

async fn connect(addr: &str) -> Result<TcpStream, Error> {
    timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::new(TimedOut, format!("{addr} did not answer")))?
}

async fn node_session(
    id: ConnId,
    arch: Arch,
    addr: String,
    key: String,
    me: User,
    mut outbox: UnboundedReceiver<Outgoing>,
    events: &Events,
) -> Result<(), Error> {
    let mut stream = connect(&addr).await?;
    let (_, answer) = send_default_hanshake(&mut stream, &me, arch.to_lib()).await?;

    match answer {
        Message::NodeMessage(NodeMessage::NodeAckResponse(ack)) => {
            let _ = events.send(Event::Node(id, ack.get_config()));
        }
        Message::NodeMessage(NodeMessage::SupportedTypes(supported)) => {
            let types: Vec<String> = supported.types.iter().map(|t| t.to_string()).collect();
            return Err(Error::other(format!(
                "Client wants {}, Node serves {}",
                arch.label(),
                types.join(", ")
            )));
        }
        Message::NodeMessage(NodeMessage::Denial(denial)) => {
            return Err(Error::other(format!("Node denied: {denial}")));
        }
        _ => return Err(Error::other("The node answered with something unexpected")),
    }

    let _ = events.send(Event::Status(id, Status::Online));
    let _ = events.send(Event::Log(
        id,
        format!("Handshake accepted by {addr} as {}", me.id_string()),
    ));

    let (mut reader, mut writer) = stream.into_split();
    let incoming = {
        let events = events.clone();
        let key = key.clone();
        tokio::spawn(async move {
            loop {
                match recv_message(&mut reader).await? {
                    Message::NodeMessage(NodeMessage::Delivery(payload)) => {
                        let mut bubble = open(&key, &payload.encrypted_message, &payload.mac);
                        bubble.to = Some(id_to_string(&payload.sender_id));
                        let _ = events.send(Event::Incoming(id, bubble));
                    }
                    Message::NodeMessage(NodeMessage::Disconnect(reason)) => {
                        let _ = events.send(Event::Disconnected(id, reason.reason().to_string()));
                        // the session is over, and it ended well: the connection is simply Closed
                        return Ok(());
                    }
                    Message::NodeMessage(NodeMessage::IdChanged(new_id)) => {
                        let _ = events.send(Event::IdChanged(id, id_to_string(&new_id)));
                    }
                    Message::NodeMessage(NodeMessage::Denial(denial)) => {
                        let _ = events.send(Event::Log(id, format!("Node refused: {denial}")));
                        let _ = events.send(Event::NodeRefused(
                            id,
                            DenialReasonMessage::new(denial.reason()),
                        ));
                    }
                    other => {
                        let _ = events.send(Event::Log(id, format!("Ignored {other:?}")));
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), Error>(())
        })
    };
    tokio::pin!(incoming);

    loop {
        tokio::select! {
            out = outbox.recv() => {
                let Some(out) = out else { return Ok(()) };
                let (text, dest) = match out {
                    Outgoing::Text { text, dest } => (text, dest),
                    Outgoing::SetId(new_id) => {
                        let request = ClientMessage::ClientSetId(fix_byte_buffer(
                            new_id.as_bytes(),
                            USER_ID_SIZE,
                        ));
                        send_message(&mut writer, &Message::ClientMessage(request)).await?;
                        continue;
                    }
                };
                let (message, mac) = seal(&key, &text);
                let client_message = match arch {
                    Arch::Neighbour => ClientMessage::build_routed(
                        message,
                        mac,
                        fix_byte_buffer(dest.trim().as_bytes(), USER_ID_SIZE),
                    ),
                    _ => ClientMessage::build_shout(message, mac),
                };
                send_message(&mut writer, &Message::ClientMessage(client_message)).await?;
            }
            done = &mut incoming => {
                return match done {
                    Ok(result) => result,
                    Err(e) => Err(Error::other(e)),
                };
            }
        }
    }
}

async fn p2p_session(
    id: ConnId,
    addr: String,
    key: String,
    listen: bool,
    me: User,
    mut outbox: UnboundedReceiver<Outgoing>,
    events: &Events,
) -> Result<(), Error> {
    let fingerprint = Fingerprint { key: key.clone() };

    let mut stream = if listen {
        let listener = TcpListener::bind(&addr).await?;
        let local = listener.local_addr()?;
        let _ = events.send(Event::Log(id, format!("Waiting for a peer on {local}")));
        let (mut stream, from) = listener.accept().await?;

        let mut buf = [0u8; BUFFER_DEFAULT_SIZE];
        let read = stream.read(&mut buf).await?;
        let ClientMessage::ClientP2PAck(ack) = ClientMessage::deserialize(&buf[..read])? else {
            return Err(Error::other("The peer did not start a P2P handshake"));
        };
        let trusted = ack.fingerprint_matches(&fingerprint);
        treat_incoming_p2p_handshake(&mut stream, ack, fingerprint).await?;
        log_fingerprint(id, &from.to_string(), trusted, events);
        stream
    } else {
        let (stream, ack) = p2p_initiate_handshake(addr.clone(), fingerprint.clone()).await?;
        log_fingerprint(id, &addr, ack.fingerprint_matches(&fingerprint), events);
        stream
    };

    let _ = events.send(Event::Status(id, Status::Online));

    // TCP may split a payload (or merge two), so bytes pile up here until a whole one has arrived
    let payload_size = p2p_payload_size();
    let mut pending = Vec::with_capacity(payload_size * 2);

    loop {
        tokio::select! {
            out = outbox.recv() => {
                let Some(out) = out else { return Ok(()) };
                let Outgoing::Text { text, .. } = out else { continue };
                let (message, mac) = seal(&key, &text);
                p2p_send_encrypted_message(&mut stream, user(&me.id_string()), message, mac).await?;
            }
            ready = stream.readable() => {
                ready?;
                let mut buf = [0u8; BUFFER_DEFAULT_SIZE];
                match stream.try_read(&mut buf) {
                    Ok(0) => return Ok(()),
                    Ok(read) => pending.extend_from_slice(&buf[..read]),
                    Err(e) if e.kind() == WouldBlock => continue,
                    Err(e) => return Err(e),
                };
                while pending.len() >= payload_size {
                    let bytes: Vec<u8> = pending.drain(..payload_size).collect();
                    match ClientMessage::deserialize(&bytes)? {
                        ClientMessage::ClientP2PExchangePayload(payload) => {
                            let mut bubble = open(&key, payload.encrypted_message(), payload.mac());
                            bubble.to = Some(id_to_string(payload.peer_id()));
                            let _ = events.send(Event::Incoming(id, bubble));
                        }
                        other => {
                            let _ = events.send(Event::Log(id, format!("Ignored {other:?}")));
                        }
                    }
                }
            }
        }
    }
}

fn log_fingerprint(id: ConnId, who: &str, trusted: bool, events: &Events) {
    let note = if trusted {
        format!("Paired with {who}, the fingerprint matches yours")
    } else {
        format!("Paired with {who}, but the fingerprint is different from yours")
    };
    let _ = events.send(Event::Log(id, note));
}

async fn open_mesh(id: ConnId, user_id: &str, key: String, events: &Events) -> Result<Mesh, Error> {
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    let (peer, mut flood) = WorstFloodPeer::new(user(user_id));

    let listening = {
        let peer = peer.clone();
        tokio::spawn(async move {
            let _ = peer.listen(listener).await;
        })
    };

    let forwarding = {
        let peer = peer.clone();
        let events = events.clone();
        let key = key.clone();
        tokio::spawn(async move {
            while let Some(event) = flood.recv().await {
                let note = match event {
                    FloodEvent::Delivered(payload) => {
                        let mut bubble = open(&key, &payload.encrypted_message, &payload.mac);
                        bubble.to = Some(id_to_string(&payload.sender_id));
                        let _ = events.send(Event::Incoming(id, bubble));
                        continue;
                    }
                    FloodEvent::Paired(who) => format!("{} paired with you", id_to_string(&who)),
                    FloodEvent::Unpaired(who) => format!("{} left", id_to_string(&who)),
                    FloodEvent::FieldsAsked { from, .. } => {
                        format!("{} asked for fields", id_to_string(&from))
                    }
                    FloodEvent::FieldsAnswered { from, .. } => {
                        format!("{} answered the fields", id_to_string(&from))
                    }
                    FloodEvent::FieldsDenied { from, reason } => {
                        format!("{} denied the fields: {reason}", id_to_string(&from))
                    }
                };
                let _ = events.send(Event::Log(id, note));
                let _ = events.send(Event::Peers(id, peer_names(&peer)));
            }
        })
    };

    let _ = events.send(Event::Status(id, Status::Online));
    let _ = events.send(Event::Log(
        id,
        format!("Mesh open, accepting pairings on port {port}"),
    ));

    Ok(Mesh {
        id,
        key,
        peer,
        tasks: vec![listening, forwarding],
    })
}

fn pair(mesh: &Mesh, addr: String, events: &Events) {
    let peer = mesh.peer.clone();
    let events = events.clone();
    let id = mesh.id;
    tokio::spawn(async move {
        let note = match timeout(CONNECT_TIMEOUT, peer.connect(addr.clone())).await {
            Ok(Ok(who)) => format!("Paired with {} at {addr}", id_to_string(&who)),
            Ok(Err(e)) => format!("Could not pair with {addr}: {e}"),
            Err(_) => format!("{addr} did not answer"),
        };
        let _ = events.send(Event::Log(id, note));
        let _ = events.send(Event::Peers(id, peer_names(&peer)));
    });
}

fn peer_names(peer: &WorstFloodPeer) -> Vec<String> {
    peer.paired_peers().iter().map(id_to_string).collect()
}

async fn ping(id: ConnId, addr: String, events: &Events) {
    let started = Instant::now();
    let note = match ping_and_wait(addr.clone(), PING_TIMEOUT).await {
        Ok(answer) => {
            let _ = events.send(Event::Latency(id, started.elapsed()));
            match answer {
                Message::NodeMessage(NodeMessage::SupportedTypes(s)) => {
                    let types: Vec<String> = s.types.iter().map(|t| t.to_string()).collect();
                    format!("{addr} is a node serving {}", types.join(", "))
                }
                Message::ClientMessage(ClientMessage::Ping(_)) => {
                    format!("{addr} answered as a user")
                }
                _ => format!("{addr} answered"),
            }
        }
        Err(e) => format!("Ping to {addr} failed: {e}"),
    };
    let _ = events.send(Event::Log(id, note));
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib::{NodePossibleArchitecture, node::shout::ShoutNode};

    #[test]
    fn sealed_messages_open_with_the_same_key_only() {
        let (message, mac) = seal("secret", "meet me at noon");
        let bubble = open("secret", &message, &mac);
        assert_eq!(bubble.text, "meet me at noon");
        assert!(bubble.verified);
        assert!(!open("other", &message, &mac).verified);
    }

    fn wait_for(
        rx: &mut UnboundedReceiver<Event>,
        rt: &tokio::runtime::Runtime,
        mut found: impl FnMut(&Event) -> bool,
    ) {
        rt.block_on(async {
            timeout(Duration::from_secs(5), async {
                while let Some(event) = rx.recv().await {
                    if found(&event) {
                        return;
                    }
                }
                panic!("event channel closed");
            })
            .await
            .expect("event did not arrive")
        });
    }

    #[test]
    fn a_node_that_reloads_disconnects_the_client_with_its_reason() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (addr, node) = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let node = ShoutNode::new(NodeSettings::new(NodePossibleArchitecture::Shout)).unwrap();
            let serving = node.clone();
            tokio::spawn(async move { serving.serve(listener).await });
            (addr, node)
        });

        let (tx, mut events) = start(User::new().id_string());
        tx.send(Command::Connect {
            id: 1,
            arch: Arch::Shout,
            addr,
            key: "k".into(),
            listen: false,
            me: None,
        })
        .unwrap();
        wait_for(&mut events, &rt, |e| {
            matches!(e, Event::Status(1, Status::Online))
        });

        let settings = NodeSettings::new(NodePossibleArchitecture::Shout).with_rate_limit(7);
        assert!(node.reload(settings).unwrap());

        let mut reason = None;
        wait_for(&mut events, &rt, |e| match e {
            Event::Disconnected(1, why) => {
                reason = Some(why.clone());
                true
            }
            _ => false,
        });
        assert_eq!(
            reason,
            Some(lib::DenialReason::NodeSettingsChanged.to_string())
        );
        // it ended well, so it is Closed and not Failed
        wait_for(&mut events, &rt, |e| {
            matches!(e, Event::Status(1, Status::Closed))
        });
    }

    #[test]
    fn two_clients_talk_through_a_shout_node() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let node = ShoutNode::new(NodeSettings::new(NodePossibleArchitecture::Shout)).unwrap();
            tokio::spawn(async move { node.serve(listener).await });
            addr
        });

        let (alice, mut alice_events) = start(User::new().id_string());
        let (bob, mut bob_events) = start(User::new().id_string());

        for (tx, rx) in [(&alice, &mut alice_events), (&bob, &mut bob_events)] {
            tx.send(Command::Connect {
                id: 1,
                arch: Arch::Shout,
                addr: addr.clone(),
                key: "k".into(),
                listen: false,
                me: None,
            })
            .unwrap();
            wait_for(rx, &rt, |e| matches!(e, Event::Status(1, Status::Online)));
        }

        alice
            .send(Command::Send {
                id: 1,
                text: "hello bob".into(),
                dest: String::new(),
            })
            .unwrap();

        let mut got = None;
        wait_for(&mut bob_events, &rt, |e| match e {
            Event::Incoming(1, bubble) => {
                got = Some(bubble.clone());
                true
            }
            _ => false,
        });
        let bubble = got.unwrap();
        assert_eq!(bubble.text, "hello bob");
        assert!(bubble.verified);
    }

    fn incoming(
        rx: &mut UnboundedReceiver<Event>,
        rt: &tokio::runtime::Runtime,
        id: ConnId,
    ) -> Bubble {
        let mut got = None;
        wait_for(rx, rt, |e| match e {
            Event::Incoming(from, bubble) if *from == id => {
                got = Some(bubble.clone());
                true
            }
            _ => false,
        });
        got.unwrap()
    }

    #[test]
    fn neighbour_routes_to_the_destination_id() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let addr = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let node = lib::node::neighbour::NeighbourNode::new(NodeSettings::new(
                NodePossibleArchitecture::Neighbour,
            ))
            .unwrap();
            tokio::spawn(async move { node.serve(listener).await });
            addr
        });

        let bob_id = User::new().id_string();
        let (alice, mut alice_events) = start(User::new().id_string());
        let (bob, mut bob_events) = start(bob_id.clone());
        for (tx, rx) in [(&alice, &mut alice_events), (&bob, &mut bob_events)] {
            tx.send(Command::Connect {
                id: 1,
                arch: Arch::Neighbour,
                addr: addr.clone(),
                key: "k".into(),
                listen: false,
                me: None,
            })
            .unwrap();
            wait_for(rx, &rt, |e| matches!(e, Event::Status(1, Status::Online)));
        }

        alice
            .send(Command::Send {
                id: 1,
                text: "only for bob".into(),
                dest: bob_id,
            })
            .unwrap();
        let bubble = incoming(&mut bob_events, &rt, 1);
        assert_eq!(bubble.text, "only for bob");
        assert!(bubble.verified);
    }

    #[test]
    fn p2p_peers_talk_both_ways() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let port = lib::get_free_port();
        let addr = format!("127.0.0.1:{port}");

        let (host, mut host_events) = start(User::new().id_string());
        let (guest, mut guest_events) = start(User::new().id_string());

        host.send(Command::Connect {
            id: 1,
            arch: Arch::P2P,
            addr: addr.clone(),
            key: "k".into(),
            listen: true,
            me: None,
        })
        .unwrap();
        wait_for(&mut host_events, &rt, |e| matches!(e, Event::Log(1, _)));
        guest
            .send(Command::Connect {
                id: 2,
                arch: Arch::P2P,
                addr,
                key: "k".into(),
                listen: false,
                me: None,
            })
            .unwrap();
        wait_for(&mut guest_events, &rt, |e| {
            matches!(e, Event::Status(2, Status::Online))
        });
        wait_for(&mut host_events, &rt, |e| {
            matches!(e, Event::Status(1, Status::Online))
        });

        guest
            .send(Command::Send {
                id: 2,
                text: "knock knock".into(),
                dest: String::new(),
            })
            .unwrap();
        assert_eq!(incoming(&mut host_events, &rt, 1).text, "knock knock");

        host.send(Command::Send {
            id: 1,
            text: "who's there".into(),
            dest: String::new(),
        })
        .unwrap();
        let reply = incoming(&mut guest_events, &rt, 2);
        assert_eq!(reply.text, "who's there");
        assert!(reply.verified);
    }

    #[test]
    fn p2p_payload_split_across_tcp_segments_arrives_whole() {
        use tokio::io::AsyncWriteExt;

        let rt = tokio::runtime::Runtime::new().unwrap();
        let port = lib::get_free_port();
        let addr = format!("127.0.0.1:{port}");

        let (host, mut host_events) = start(User::new().id_string());
        host.send(Command::Connect {
            id: 1,
            arch: Arch::P2P,
            addr: addr.clone(),
            key: "k".into(),
            listen: true,
            me: None,
        })
        .unwrap();
        wait_for(&mut host_events, &rt, |e| matches!(e, Event::Log(1, _)));

        let (message, mac) = seal("k", "split in two");
        let payload = ClientMessage::build_p2p_payload(message, mac, User::new().id());
        let bytes = ClientMessage::serialize(&payload).unwrap();

        let _stream = rt.block_on(async {
            let (mut stream, _) = p2p_initiate_handshake(addr, Fingerprint { key: "k".into() })
                .await
                .unwrap();
            let half = bytes.len() / 2;
            stream.write_all(&bytes[..half]).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            stream.write_all(&bytes[half..]).await.unwrap();
            stream
        });

        let bubble = incoming(&mut host_events, &rt, 1);
        assert_eq!(bubble.text, "split in two");
        assert!(bubble.verified);
    }

    #[test]
    fn unreachable_address_fails_instead_of_hanging() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (tx, mut rx) = start(User::new().id_string());
        tx.send(Command::Connect {
            id: 7,
            arch: Arch::Shout,
            addr: "127.0.0.1:1".into(),
            key: "k".into(),
            listen: false,
            me: None,
        })
        .unwrap();
        wait_for(&mut rx, &rt, |e| {
            matches!(e, Event::Status(7, Status::Failed(_)))
        });
    }
}
