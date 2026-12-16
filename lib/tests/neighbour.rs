mod common;

use std::time::Duration;

use lib::{
    ClientPossibleArchitecture as Arch, Message, NodePossibleArchitecture,
    client::User,
    node::{
        NodeMessage, NodeSettings, SupportedTypes, UserAnnounce, neighbour::NeighbourNode,
        node_initiate_handshake,
    },
};
use tokio::net::TcpStream;

use common::*;

async fn start(settings: NodeSettings) -> (NeighbourNode, String) {
    let node = NeighbourNode::new(settings).unwrap();
    let (listener, addr) = bind_local().await;
    let serving = node.clone();
    tokio::spawn(async move { serving.serve(listener).await });
    (node, addr)
}

fn settings() -> NodeSettings {
    NodeSettings::new(NodePossibleArchitecture::Neighbour)
}

#[tokio::test]
async fn users_on_the_same_node_talk_without_pairing() {
    let (node, addr) = start(settings()).await;
    let (alice, bob) = (User::new(), User::new());

    let mut alice_stream = join(&addr, &alice, Arch::Neighbour).await;
    let mut bob_stream = join(&addr, &bob, Arch::Neighbour).await;
    assert_eq!(node.local_user_count(), 2);

    post(&mut alice_stream, bob.id(), "hi bob", 1).await;
    let delivery = recv_delivery(&mut bob_stream).await;
    assert_eq!(text_of(&delivery.encrypted_message), "hi bob");
    assert_eq!(delivery.mac, mac_of(1));
    assert_eq!(delivery.sender_id, alice.id());

    // the sender isn't revealed, and nobody else gets it
    assert_silent(&mut alice_stream).await;
}

#[tokio::test]
async fn node_only_serves_neighbour_users() {
    let (_node, addr) = start(settings()).await;

    let (_stream, answer) = handshake(&addr, &User::new(), Arch::Shout).await;
    assert_eq!(
        answer,
        Message::NodeMessage(NodeMessage::SupportedTypes(SupportedTypes {
            types: vec![NodePossibleArchitecture::Neighbour]
        }))
    );
}

/// users get discovered, and the network is mapped between paired nodes
#[tokio::test]
async fn paired_nodes_map_each_others_users() {
    let (a, a_addr) = start(settings()).await;
    let (b, b_addr) = start(settings()).await;

    // a user that was already there before the nodes pair
    let early = User::new();
    let _early_stream = join(&a_addr, &early, Arch::Neighbour).await;

    a.pair_with(b_addr.clone())
        .await
        .expect("could not pair nodes");
    eventually("both nodes to see the pairing", || {
        a.neighbour_count() == 1 && b.neighbour_count() == 1
    })
    .await;
    eventually("b to learn the early user", || b.knows_user(&early.id())).await;

    // a user that arrives afterwards
    let late = User::new();
    let _late_stream = join(&b_addr, &late, Arch::Neighbour).await;
    eventually("a to learn the late user", || a.knows_user(&late.id())).await;

    assert_eq!(a.known_user_count(), 2);
    assert_eq!(b.known_user_count(), 2);
    assert_eq!(a.local_user_count(), 1);
    assert_eq!(b.local_user_count(), 1);
}

#[tokio::test]
async fn messages_cross_paired_nodes() {
    let (a, a_addr) = start(settings()).await;
    let (b, b_addr) = start(settings()).await;
    a.pair_with(b_addr.clone()).await.unwrap();

    let (alice, bob) = (User::new(), User::new());
    let mut alice_stream = join(&a_addr, &alice, Arch::Neighbour).await;
    let mut bob_stream = join(&b_addr, &bob, Arch::Neighbour).await;
    eventually("the network to be mapped", || {
        a.knows_user(&bob.id()) && b.knows_user(&alice.id())
    })
    .await;

    post(&mut alice_stream, bob.id(), "across nodes", 1).await;
    let delivery = recv_delivery(&mut bob_stream).await;
    assert_eq!(text_of(&delivery.encrypted_message), "across nodes");
    // the ID travels with the message between the Nodes
    assert_eq!(delivery.sender_id, alice.id());

    post(&mut bob_stream, alice.id(), "and back", 2).await;
    assert_eq!(
        text_of(&recv_delivery(&mut alice_stream).await.encrypted_message),
        "and back"
    );
}

/// a - b - c: a and c don't know each other, the mapping travels through b
#[tokio::test]
async fn messages_travel_through_a_chain_of_nodes() {
    let (a, a_addr) = start(settings()).await;
    let (b, b_addr) = start(settings()).await;
    let (c, c_addr) = start(settings()).await;
    a.pair_with(b_addr.clone()).await.unwrap();
    c.pair_with(b_addr).await.unwrap();
    eventually("b to be paired with both", || b.neighbour_count() == 2).await;
    assert_eq!(a.neighbour_count(), 1);

    let (alice, carol) = (User::new(), User::new());
    let mut alice_stream = join(&a_addr, &alice, Arch::Neighbour).await;
    let mut carol_stream = join(&c_addr, &carol, Arch::Neighbour).await;
    eventually("the whole chain to be mapped", || {
        a.knows_user(&carol.id()) && c.knows_user(&alice.id())
    })
    .await;

    post(&mut alice_stream, carol.id(), "through b", 1).await;
    assert_eq!(
        text_of(&recv_delivery(&mut carol_stream).await.encrypted_message),
        "through b"
    );
}

/// every node is paired with every other: loops must neither duplicate nor hang a message
#[tokio::test]
async fn a_ring_of_nodes_delivers_exactly_once() {
    let (a, a_addr) = start(settings()).await;
    let (b, b_addr) = start(settings()).await;
    let (c, c_addr) = start(settings()).await;
    a.pair_with(b_addr.clone()).await.unwrap();
    b.pair_with(c_addr.clone()).await.unwrap();
    c.pair_with(a_addr.clone()).await.unwrap();
    eventually("every node to be paired twice", || {
        a.neighbour_count() == 2 && b.neighbour_count() == 2 && c.neighbour_count() == 2
    })
    .await;

    let (alice, carol) = (User::new(), User::new());
    let mut alice_stream = join(&a_addr, &alice, Arch::Neighbour).await;
    let mut carol_stream = join(&c_addr, &carol, Arch::Neighbour).await;
    eventually("the ring to be mapped", || a.knows_user(&carol.id())).await;

    post(&mut alice_stream, carol.id(), "around the ring", 1).await;
    assert_eq!(
        text_of(&recv_delivery(&mut carol_stream).await.encrypted_message),
        "around the ring"
    );
    assert_silent(&mut carol_stream).await;
    assert_silent(&mut alice_stream).await;
}

/// a destination nobody has mapped yet: the message is flooded to nodes yet to map, and not delivered anywhere,
/// while the network keeps working
#[tokio::test]
async fn messages_to_unknown_users_are_dropped_without_looping() {
    let (a, a_addr) = start(settings()).await;
    let (b, b_addr) = start(settings()).await;
    let (c, c_addr) = start(settings()).await;
    a.pair_with(b_addr.clone()).await.unwrap();
    b.pair_with(c_addr.clone()).await.unwrap();
    c.pair_with(a_addr.clone()).await.unwrap();
    eventually("the ring", || {
        a.neighbour_count() == 2 && b.neighbour_count() == 2 && c.neighbour_count() == 2
    })
    .await;

    let mut alice_stream = join(&a_addr, &User::new(), Arch::Neighbour).await;
    let nobody = User::new();
    post(&mut alice_stream, nobody.id(), "into the void", 1).await;
    assert_silent(&mut alice_stream).await;

    // the nodes are fine: a user that shows up later is reachable
    let mut late_stream = join(&c_addr, &nobody, Arch::Neighbour).await;
    eventually("a to learn the new user", || a.knows_user(&nobody.id())).await;
    post(&mut alice_stream, nobody.id(), "now you exist", 2).await;
    assert_eq!(
        text_of(&recv_delivery(&mut late_stream).await.encrypted_message),
        "now you exist"
    );
}

#[tokio::test]
async fn disconnections_are_forgotten() {
    let (a, a_addr) = start(settings()).await;
    let (b, b_addr) = start(settings()).await;
    a.pair_with(b_addr).await.unwrap();

    let user = User::new();
    let stream = join(&a_addr, &user, Arch::Neighbour).await;
    eventually("b to know the user", || b.knows_user(&user.id())).await;

    drop(stream);
    eventually("a to forget the user", || !a.knows_user(&user.id())).await;
    assert_eq!(a.local_user_count(), 0);
}

#[tokio::test]
async fn nodes_forget_neighbours_that_leave_and_the_users_behind_them() {
    let (b, b_addr) = start(settings()).await;

    // a hand-made neighbour that pairs, tells about a user and then goes away
    let user = User::new();
    let mut stream = TcpStream::connect(&b_addr).await.unwrap();
    node_initiate_handshake(&mut stream, NodePossibleArchitecture::Neighbour)
        .await
        .unwrap();
    let announce = Message::NodeMessage(NodeMessage::UserAnnounce(UserAnnounce {
        user_id: user.id(),
    }));
    lib::session::send_message(&mut stream, &announce)
        .await
        .unwrap();

    eventually("b to know the user", || b.knows_user(&user.id())).await;
    assert_eq!(b.neighbour_count(), 1);

    drop(stream);
    eventually("b to lose the neighbour", || b.neighbour_count() == 0).await;
    assert!(
        !b.knows_user(&user.id()),
        "users behind a lost neighbour must be forgotten"
    );
}

#[tokio::test]
async fn pairing_is_refused_with_a_node_of_another_type_or_nobody() {
    let (_node, addr) = start(settings()).await;

    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let err = node_initiate_handshake(&mut stream, NodePossibleArchitecture::Shout)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("different types"), "{err}");

    let (listener, dead_addr) = bind_local().await;
    drop(listener);
    let (other, _) = start(settings()).await;
    assert!(other.pair_with(dead_addr).await.is_err());
}

#[tokio::test]
async fn rate_limit_max_length_and_capacity_apply_to_neighbour_users_too() {
    let (_node, addr) = start(
        settings()
            .with_rate_limit(1)
            .with_max_message_length(8)
            .with_user_count(2),
    )
    .await;
    let (alice, bob) = (User::new(), User::new());
    let mut alice_stream = join(&addr, &alice, Arch::Neighbour).await;
    let mut bob_stream = join(&addr, &bob, Arch::Neighbour).await;

    post(&mut alice_stream, bob.id(), "12345678", 1).await;
    assert_eq!(
        text_of(&recv_delivery(&mut bob_stream).await.encrypted_message),
        "12345678"
    );

    post(&mut alice_stream, bob.id(), "again", 2).await;
    assert_eq!(recv_denial(&mut alice_stream).await, "Rate limit exceeded");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    post(&mut alice_stream, bob.id(), "123456789", 3).await;
    assert!(
        recv_denial(&mut alice_stream)
            .await
            .contains("max_message_length")
    );
    assert_silent(&mut bob_stream).await;

    let (_stream, answer) = handshake(&addr, &User::new(), Arch::Neighbour).await;
    assert!(matches!(
        answer,
        Message::NodeMessage(NodeMessage::Denial(_))
    ));
}

#[tokio::test]
async fn neighbour_node_only_serves_neighbour() {
    let node = NeighbourNode::new(NodeSettings::new(NodePossibleArchitecture::Shout)).unwrap();
    assert_eq!(
        node.settings().architecture,
        NodePossibleArchitecture::Neighbour
    );
}

#[tokio::test]
async fn reload_disconnects_users_but_keeps_pairings() {
    use lib::node::DEFAULT_RELOAD_NOTICE;

    let (a, a_addr) = start(settings()).await;
    let (b, _b_addr) = start(settings()).await;
    a.pair_with(_b_addr.clone()).await.unwrap();
    eventually("the nodes to pair", || {
        a.neighbour_count() == 1 && b.neighbour_count() == 1
    })
    .await;

    let mut user = join(&a_addr, &User::new(), Arch::Neighbour).await;
    assert!(
        a.reload(settings().with_rate_limit(3), DEFAULT_RELOAD_NOTICE)
            .unwrap()
    );
    let Message::NodeMessage(NodeMessage::Disconnect(reason)) = recv(&mut user).await else {
        panic!("expected a disconnect notice");
    };
    assert_eq!(reason.reason(), DEFAULT_RELOAD_NOTICE);
    eventually("the user to be gone", || a.local_user_count() == 0).await;
    assert_eq!(a.neighbour_count(), 1);
    assert_eq!(a.settings().rate_limit, 3);

    // no change, nobody is disconnected
    let _user = join(&a_addr, &User::new(), Arch::Neighbour).await;
    assert!(
        !a.reload(settings().with_rate_limit(3), DEFAULT_RELOAD_NOTICE)
            .unwrap()
    );
    assert_eq!(a.local_user_count(), 1);
}
