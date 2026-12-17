mod common;

use std::time::Duration;

use lib::{
    ClientPossibleArchitecture as Arch, Message,
    client::{
        ClientMessage, User,
        worst_flood::{
            FieldsRequest, FloodEvent, MAX_IGNORE_LIST, WorstFloodPeer, answer_fields_request,
        },
    },
    session::{recv_message, send_message},
};
use tokio::{net::TcpStream, sync::mpsc::Receiver, time::timeout};

use common::*;

struct Peer {
    peer: WorstFloodPeer,
    events: Receiver<FloodEvent>,
    addr: String,
}

async fn start_with(supported: &[&str], wanted: &[&str]) -> Peer {
    let (peer, events) = WorstFloodPeer::with_fields(
        User::new(),
        supported.iter().map(|s| s.to_string()).collect(),
        wanted.iter().map(|s| s.to_string()).collect(),
    );
    let (listener, addr) = bind_local().await;
    let listening = peer.clone();
    tokio::spawn(async move { listening.listen(listener).await });
    Peer { peer, events, addr }
}

async fn start() -> Peer {
    start_with(&[], &[]).await
}

impl Peer {
    /// Waits for the next event that is not about pairing.
    async fn next_event(&mut self) -> FloodEvent {
        loop {
            let event = timeout(WAIT, self.events.recv())
                .await
                .expect("timed out waiting for an event")
                .expect("events closed");
            if !matches!(event, FloodEvent::Paired(_) | FloodEvent::Unpaired(_)) {
                return event;
            }
        }
    }

    async fn delivered(&mut self) -> String {
        match self.next_event().await {
            FloodEvent::Delivered(payload) => text_of(&payload.encrypted_message),
            other => panic!("expected a delivery, got {other:?}"),
        }
    }

    async fn assert_nothing_lands(&mut self) {
        let result = timeout(Duration::from_millis(400), async {
            loop {
                match self.events.recv().await {
                    Some(FloodEvent::Delivered(_)) => return,
                    Some(_) => continue,
                    None => std::future::pending::<()>().await,
                }
            }
        })
        .await;
        assert!(result.is_err(), "a message landed where it shouldn't");
    }
}

async fn pair(a: &Peer, b: &Peer) {
    let id = a
        .peer
        .connect(b.addr.clone())
        .await
        .expect("could not pair");
    assert_eq!(id, b.peer.own_id());
    eventually("both to be paired", || {
        a.peer.paired_peers().contains(&b.peer.own_id())
            && b.peer.paired_peers().contains(&a.peer.own_id())
    })
    .await;
}

#[tokio::test]
async fn paired_users_exchange_messages() {
    let (mut a, mut b) = (start().await, start().await);
    pair(&a, &b).await;

    assert_eq!(a.peer.send(b.peer.own_id(), text("hi b"), mac_of(1)), 1);
    assert_eq!(b.delivered().await, "hi b");

    assert_eq!(b.peer.send(a.peer.own_id(), text("hi a"), mac_of(2)), 1);
    assert_eq!(a.delivered().await, "hi a");
}

/// a - b - c: the message travels through b until it lands on c, b is not the destination so it doesn't read it
#[tokio::test]
async fn messages_travel_through_paired_users() {
    let (a, mut b, mut c) = (start().await, start().await, start().await);
    pair(&a, &b).await;
    pair(&b, &c).await;

    a.peer.send(c.peer.own_id(), text("through b"), mac_of(1));

    assert_eq!(c.delivered().await, "through b");
    b.assert_nothing_lands().await;
}

/// the sender is in the ignore list, so a loop doesn't bring the message back to it
#[tokio::test]
async fn loops_do_not_echo_or_duplicate() {
    let (mut a, mut b, mut c) = (start().await, start().await, start().await);
    pair(&a, &b).await;
    pair(&b, &c).await;
    pair(&c, &a).await;

    assert_eq!(a.peer.send(c.peer.own_id(), text("around"), mac_of(1)), 2);

    assert_eq!(c.delivered().await, "around");
    c.assert_nothing_lands().await;
    a.assert_nothing_lands().await;
    b.assert_nothing_lands().await;
}

/// a destination that is not on the network: the message is flooded and then dies out
#[tokio::test]
async fn a_message_to_nowhere_dies_out() {
    let (mut a, b, c) = (start().await, start().await, start().await);
    pair(&a, &b).await;
    pair(&b, &c).await;
    pair(&c, &a).await;

    let nobody = User::new();
    a.peer.send(nobody.id(), text("anybody?"), mac_of(1));
    a.assert_nothing_lands().await;

    // everything keeps working
    b.peer.send(a.peer.own_id(), text("still here"), mac_of(2));
    assert_eq!(a.delivered().await, "still here");
}

#[tokio::test]
async fn sending_without_pairs_reaches_nobody() {
    let a = start().await;
    assert_eq!(a.peer.send(User::new().id(), text("hello?"), mac_of(1)), 0);
}

#[tokio::test]
async fn a_long_chain_stops_at_the_hop_limit() {
    // the ignore list grows with every hop, so a message can't go further than MAX_IGNORE_LIST users
    let mut peers = Vec::new();
    for _ in 0..(MAX_IGNORE_LIST + 4) {
        peers.push(start().await);
    }
    for pair_of_peers in peers.windows(2) {
        pair(&pair_of_peers[0], &pair_of_peers[1]).await;
    }

    let last = peers.len() - 1;
    let dest = peers[last].peer.own_id();
    let near = peers[MAX_IGNORE_LIST - 2].peer.own_id();

    peers[0].peer.send(near, text("close enough"), mac_of(1));
    peers[0].peer.send(dest, text("too far"), mac_of(2));

    let mut near_peer = peers.swap_remove(MAX_IGNORE_LIST - 2);
    assert_eq!(near_peer.delivered().await, "close enough");
    let last_peer = peers.last_mut().unwrap();
    last_peer.assert_nothing_lands().await;
}

#[tokio::test]
async fn a_user_can_only_be_paired_once_and_not_with_itself() {
    let (a, b) = (start().await, start().await);
    pair(&a, &b).await;

    assert!(a.peer.connect(b.addr.clone()).await.is_err());
    assert!(a.peer.connect(a.addr.clone()).await.is_err());
    assert_eq!(a.peer.paired_peers().len(), 1);
}

#[tokio::test]
async fn pairing_with_a_peer_that_says_nothing_fails() {
    let a = start().await;
    let (listener, addr) = bind_local().await;
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = recv_message(&mut stream).await;
    });

    let err = a.peer.connect(addr).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(a.peer.paired_peers().is_empty());
}

#[tokio::test]
async fn peers_only_pair_for_the_worst_flood_type() {
    let a = start().await;

    // someone asking for another architecture is answered with nothing
    let mut stream = TcpStream::connect(&a.addr).await.unwrap();
    let answer = lib::client::send_default_hanshake(&mut stream, &User::new(), Arch::Neighbour)
        .await
        .map(|_| ());
    assert_eq!(
        answer.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionAborted
    );
    assert!(a.peer.paired_peers().is_empty());
}

#[tokio::test]
async fn unpairing_is_noticed() {
    let (a, b) = (start().await, start().await);
    pair(&a, &b).await;

    // a user pairs with a (by hand) and then leaves
    let mut raw = TcpStream::connect(&a.addr).await.unwrap();
    let handshake = Message::ClientMessage(ClientMessage::ClientDefaultHandshake(
        lib::client::ClientDefaultHandshake::new(&User::new(), Arch::WorstFlood),
    ));
    send_message(&mut raw, &handshake).await.unwrap();
    let _answer = recv_message(&mut raw).await.unwrap();
    eventually("the user to be paired", || a.peer.paired_peers().len() == 2).await;

    drop(raw);
    eventually("the user to be forgotten", || {
        a.peer.paired_peers().len() == 1
    })
    .await;
    assert_eq!(a.peer.paired_peers(), vec![b.peer.own_id()]);
}

#[tokio::test]
async fn garbage_from_a_peer_unpairs_it_but_not_the_others() {
    let (a, b) = (start().await, start().await);
    pair(&a, &b).await;

    let mut raw = TcpStream::connect(&a.addr).await.unwrap();
    lib::session::write_frame(&mut raw, b"garbage")
        .await
        .unwrap();
    assert!(recv_message(&mut raw).await.is_err());

    assert_eq!(a.peer.paired_peers(), vec![b.peer.own_id()]);
}

// ---------- fields ----------

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

#[test]
fn fields_answer_says_what_is_missing_and_what_is_wanted() {
    let request = FieldsRequest {
        missing_fields: names(&["own_uid"]),
        asking_fields: names(&["nickname", "avatar"]),
    };

    let answer =
        answer_fields_request(&request, &names(&["nickname"]), &names(&["own_uid"])).unwrap();
    assert_eq!(answer.missing_fields, names(&["avatar"]));
    assert_eq!(answer.asking_fields, names(&["own_uid"]));
}

#[test]
fn fields_request_for_nothing_we_have_is_answered_with_no() {
    let request = FieldsRequest {
        missing_fields: vec![],
        asking_fields: names(&["secret"]),
    };

    let denial = answer_fields_request(&request, &names(&["nickname"]), &[]).unwrap_err();
    assert_eq!(denial.reason(), lib::DenialReason::Impossible);
}

#[test]
fn an_empty_fields_request_is_just_answered() {
    let answer = answer_fields_request(&FieldsRequest::default(), &[], &names(&["a"])).unwrap();
    assert!(answer.missing_fields.is_empty());
    assert_eq!(answer.asking_fields, names(&["a"]));
}

#[tokio::test]
async fn paired_users_ask_each_other_for_fields() {
    let mut a = start_with(&[], &[]).await;
    let mut b = start_with(&["nickname"], &["avatar"]).await;
    pair(&a, &b).await;

    let request = FieldsRequest {
        missing_fields: names(&["own_uid"]),
        asking_fields: names(&["nickname", "avatar"]),
    };
    assert!(a.peer.request_fields(&b.peer.own_id(), request.clone()));

    assert_eq!(
        b.next_event().await,
        FloodEvent::FieldsAsked {
            from: a.peer.own_id(),
            request
        }
    );
    assert_eq!(
        a.next_event().await,
        FloodEvent::FieldsAnswered {
            from: b.peer.own_id(),
            answer: FieldsRequest {
                missing_fields: names(&["avatar"]),
                asking_fields: names(&["avatar"]),
            }
        }
    );
}

#[tokio::test]
async fn a_peer_can_deny_a_fields_request() {
    let mut a = start().await;
    let b = start().await;
    pair(&a, &b).await;

    let request = FieldsRequest {
        missing_fields: vec![],
        asking_fields: names(&["anything"]),
    };
    assert!(a.peer.request_fields(&b.peer.own_id(), request));

    assert_eq!(
        a.next_event().await,
        FloodEvent::FieldsDenied {
            from: b.peer.own_id(),
            reason: lib::DenialReason::Impossible
        }
    );
}

#[tokio::test]
async fn asking_fields_from_someone_not_paired_fails() {
    let a = start().await;
    assert!(
        !a.peer
            .request_fields(&User::new().id(), FieldsRequest::default())
    );
}
