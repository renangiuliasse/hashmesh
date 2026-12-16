mod common;

use lib::{
    ClientPossibleArchitecture as Arch, Message, NodePossibleArchitecture,
    client::User,
    crypto::{compute_mac, verify_mac},
    node::{NodeMessage, NodeSettings, shout::ShoutNode},
};
use tokio::io::AsyncWriteExt;

use common::*;

async fn start(settings: NodeSettings) -> (ShoutNode, String) {
    let node = ShoutNode::new(settings).unwrap();
    let (listener, addr) = bind_local().await;
    let serving = node.clone();
    tokio::spawn(async move { serving.serve(listener).await });
    (node, addr)
}

fn settings() -> NodeSettings {
    NodeSettings::new(NodePossibleArchitecture::Shout)
}

/// the node in the middle sends the message to everybody but the sender
#[tokio::test]
async fn shout_reaches_every_other_user() {
    let (node, addr) = start(settings()).await;

    let sender_user = User::new();
    let mut sender = join(&addr, &sender_user, Arch::Shout).await;
    let mut a = join(&addr, &User::new(), Arch::Shout).await;
    let mut b = join(&addr, &User::new(), Arch::Shout).await;
    let mut c = join(&addr, &User::new(), Arch::Shout).await;
    assert_eq!(node.user_count(), 4);

    shout(&mut sender, "hello everybody", 1).await;

    for receiver in [&mut a, &mut b, &mut c] {
        let delivery = recv_delivery(receiver).await;
        assert_eq!(text_of(&delivery.encrypted_message), "hello everybody");
        assert_eq!(delivery.mac, mac_of(1));
        // every receiver is told who sent it
        assert_eq!(delivery.sender_id, sender_user.id());
    }
    // no echo
    assert_silent(&mut sender).await;
}

#[tokio::test]
async fn shout_alone_reaches_nobody_and_does_not_fail() {
    let (_node, addr) = start(settings()).await;
    let mut lonely = join(&addr, &User::new(), Arch::Shout).await;

    shout(&mut lonely, "anybody there?", 1).await;
    assert_silent(&mut lonely).await;
}

/// users that hold the key reveal the message, the MAC tells whether it was tampered with
#[tokio::test]
async fn shout_with_a_shared_key_end_to_end() {
    let (_node, addr) = start(settings()).await;
    let key = b"out-of-band shared key";

    let mut alice = join(&addr, &User::new(), Arch::Shout).await;
    let mut bob = join(&addr, &User::new(), Arch::Shout).await;

    // "encryption" is up to the users, a xor will do for the test
    let mut encrypted = text("meet me at noon");
    encrypted.iter_mut().for_each(|b| *b ^= 0x5a);
    let mac = compute_mac(key, &encrypted);
    let message = Message::ClientMessage(lib::client::ClientMessage::build_shout(encrypted, mac));
    lib::session::send_message(&mut alice, &message)
        .await
        .unwrap();

    let delivery = recv_delivery(&mut bob).await;
    assert!(verify_mac(key, &delivery.encrypted_message, &delivery.mac));

    let mut revealed = delivery.encrypted_message;
    revealed.iter_mut().for_each(|b| *b ^= 0x5a);
    assert_eq!(text_of(&revealed), "meet me at noon");
}

#[tokio::test]
async fn rate_limit_denies_messages_sent_too_fast() {
    let (_node, addr) = start(settings().with_rate_limit(1)).await;
    let mut spammer = join(&addr, &User::new(), Arch::Shout).await;
    let mut listener = join(&addr, &User::new(), Arch::Shout).await;

    shout(&mut spammer, "first", 1).await;
    shout(&mut spammer, "second", 2).await;

    assert_eq!(recv_denial(&mut spammer).await, "Rate limit exceeded");
    // only the first one was broadcast
    let delivery = recv_delivery(&mut listener).await;
    assert_eq!(text_of(&delivery.encrypted_message), "first");
    assert_silent(&mut listener).await;

    // the limit is per user
    shout(&mut listener, "from the other user", 3).await;
    assert_eq!(
        text_of(&recv_delivery(&mut spammer).await.encrypted_message),
        "from the other user"
    );

    // and goes away once the interval passes
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    shout(&mut spammer, "third", 4).await;
    assert_eq!(
        text_of(&recv_delivery(&mut listener).await.encrypted_message),
        "third"
    );
}

#[tokio::test]
async fn max_message_length_is_enforced() {
    let (_node, addr) = start(settings().with_max_message_length(10)).await;
    let mut sender = join(&addr, &User::new(), Arch::Shout).await;
    let mut listener = join(&addr, &User::new(), Arch::Shout).await;

    shout(&mut sender, "0123456789", 1).await; // exactly at the limit
    assert_eq!(
        text_of(&recv_delivery(&mut listener).await.encrypted_message),
        "0123456789"
    );

    shout(&mut sender, "0123456789A", 2).await;
    assert!(
        recv_denial(&mut sender)
            .await
            .contains("max_message_length")
    );
    assert_silent(&mut listener).await;
}

#[tokio::test]
async fn empty_messages_are_denied() {
    let (_node, addr) = start(settings()).await;
    let mut sender = join(&addr, &User::new(), Arch::Shout).await;

    shout(&mut sender, "", 1).await;
    assert_eq!(recv_denial(&mut sender).await, "Empty message");
}

#[tokio::test]
async fn node_denies_users_when_full_and_admits_again_after_someone_leaves() {
    let (node, addr) = start(settings().with_user_count(2)).await;

    let first = join(&addr, &User::new(), Arch::Shout).await;
    let _second = join(&addr, &User::new(), Arch::Shout).await;

    let (_stream, answer) = handshake(&addr, &User::new(), Arch::Shout).await;
    let Message::NodeMessage(NodeMessage::Denial(denial)) = answer else {
        panic!("expected a denial, got {answer:?}");
    };
    assert_eq!(denial.reason(), "This Node is full");
    assert_eq!(node.user_count(), 2);

    drop(first);
    eventually("the user to be removed", || node.user_count() == 1).await;
    let _third = join(&addr, &User::new(), Arch::Shout).await;
    assert_eq!(node.user_count(), 2);
}

#[tokio::test]
async fn node_denies_an_id_that_is_already_connected() {
    let (node, addr) = start(settings()).await;

    let user = User::new();
    let _first = join(&addr, &user, Arch::Shout).await;
    let (_stream, answer) = handshake(&addr, &user, Arch::Shout).await;
    let Message::NodeMessage(NodeMessage::Denial(denial)) = answer else {
        panic!("expected a denial, got {answer:?}");
    };
    assert!(denial.reason().contains("already connected"));
    assert_eq!(node.user_count(), 1);
}

#[tokio::test]
async fn disconnected_users_stop_receiving_and_do_not_break_the_node() {
    let (node, addr) = start(settings()).await;

    let mut sender = join(&addr, &User::new(), Arch::Shout).await;
    let gone = join(&addr, &User::new(), Arch::Shout).await;
    let mut stays = join(&addr, &User::new(), Arch::Shout).await;
    drop(gone);
    eventually("the user to be removed", || node.user_count() == 2).await;

    shout(&mut sender, "still works", 1).await;
    assert_eq!(
        text_of(&recv_delivery(&mut stays).await.encrypted_message),
        "still works"
    );
}

#[tokio::test]
async fn a_peer_sending_garbage_after_the_handshake_only_hurts_itself() {
    let (node, addr) = start(settings()).await;
    let mut good = join(&addr, &User::new(), Arch::Shout).await;
    let mut bad = join(&addr, &User::new(), Arch::Shout).await;

    // a frame announcing more than is allowed
    bad.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
    eventually("the bad user to be removed", || node.user_count() == 1).await;

    shout(&mut good, "fine", 1).await;
    assert_silent(&mut good).await;
}

#[tokio::test]
async fn shout_node_only_serves_shout() {
    let node = ShoutNode::new(NodeSettings::new(NodePossibleArchitecture::Neighbour)).unwrap();
    assert_eq!(
        node.settings().architecture,
        NodePossibleArchitecture::Shout
    );

    assert!(
        ShoutNode::new(settings().with_userid_format_rule("(")).is_err(),
        "an invalid rule must be refused up front"
    );
}

mod set_id {
    use super::*;
    use lib::{client::ClientMessage, session::send_message};

    fn id_of(text: &str) -> [u8; lib::USER_ID_SIZE] {
        let mut id = [0u8; lib::USER_ID_SIZE];
        id[..text.len()].copy_from_slice(text.as_bytes());
        id
    }

    async fn set_id(stream: &mut tokio::net::TcpStream, id: [u8; lib::USER_ID_SIZE]) -> Message {
        send_message(
            stream,
            &Message::ClientMessage(ClientMessage::ClientSetId(id)),
        )
        .await
        .unwrap();
        recv(stream).await
    }

    #[tokio::test]
    async fn node_changes_the_id_of_a_user() {
        let (_node, addr) = start(settings().with_userid_format_rule("^[a-z]{3,8}$")).await;
        let mut alice = join(&addr, &User::new().change_id("alice".into()), Arch::Shout).await;
        let answer = set_id(&mut alice, id_of("alicia")).await;
        assert_eq!(
            answer,
            Message::NodeMessage(NodeMessage::IdChanged(id_of("alicia")))
        );
        // the old ID is free again, the new one is taken
        let _second = join(&addr, &User::new().change_id("alice".into()), Arch::Shout).await;
        let mut bob = join(&addr, &User::new().change_id("bob".into()), Arch::Shout).await;
        let Message::NodeMessage(NodeMessage::Denial(_)) = set_id(&mut bob, id_of("alicia")).await
        else {
            panic!("a taken ID must be denied");
        };
    }

    #[tokio::test]
    async fn node_denies_invalid_ids() {
        let (_node, addr) = start(settings().with_userid_format_rule("^[a-z]{3,8}$")).await;
        let mut nul_inside = id_of("ab");
        nul_inside[5] = b'c';
        for bad in [
            [0u8; lib::USER_ID_SIZE],
            nul_inside,
            id_of("has space"),
            id_of("ALICE"),
            id_of("toolongforthisrule"),
            id_of("caf\u{e9}"),
        ] {
            // every denial is a strike, so each ID gets its own user
            let mut alice = join(&addr, &User::new().change_id("alice".into()), Arch::Shout).await;
            let Message::NodeMessage(NodeMessage::Denial(_)) = set_id(&mut alice, bad).await else {
                panic!("{bad:?} must be denied");
            };
            drop(alice);
            eventually("alice leaves", || _node.user_count() == 0).await;
        }
    }

    #[tokio::test]
    async fn node_disconnects_users_that_keep_sending_garbage() {
        let (node, addr) = start(settings()).await;
        let mut user = join(&addr, &User::new(), Arch::Shout).await;
        for _ in 0..lib::session::MAX_STRIKES {
            send_message(&mut user, &Message::ClientMessage(ClientMessage::ClientAck))
                .await
                .unwrap();
        }
        eventually("the user is dropped", || node.user_count() == 0).await;
    }
}

mod reload {
    use super::*;
    use lib::node::DEFAULT_RELOAD_NOTICE;

    /// What the user is told before the connection ends.
    async fn disconnect_reason(stream: &mut tokio::net::TcpStream) -> String {
        let Message::NodeMessage(NodeMessage::Disconnect(reason)) = recv(stream).await else {
            panic!("expected a disconnect notice");
        };
        reason.reason().to_string()
    }

    #[tokio::test]
    async fn changed_settings_disconnect_users_with_the_notice() {
        let (node, addr) = start(settings()).await;
        let mut a = join(&addr, &User::new(), Arch::Shout).await;
        let mut b = join(&addr, &User::new(), Arch::Shout).await;

        assert!(
            node.reload(settings().with_rate_limit(5), DEFAULT_RELOAD_NOTICE)
                .unwrap()
        );
        assert_eq!(disconnect_reason(&mut a).await, DEFAULT_RELOAD_NOTICE);
        assert_eq!(disconnect_reason(&mut b).await, DEFAULT_RELOAD_NOTICE);
        eventually("everybody to be gone", || node.user_count() == 0).await;
        assert_eq!(node.settings().rate_limit, 5);

        // the Node is still up, and tells new users what it enforces now
        let (_stream, answer) = handshake(&addr, &User::new(), Arch::Shout).await;
        let Message::NodeMessage(NodeMessage::NodeAckResponse(ack)) = answer else {
            panic!("expected the settings, got {answer:?}");
        };
        assert_eq!(ack.get_config().rate_limit, 5);
    }

    #[tokio::test]
    async fn the_notice_is_the_one_given() {
        let (node, addr) = start(settings()).await;
        let mut user = join(&addr, &User::new(), Arch::Shout).await;
        node.reload(settings().with_timeout(9), "maintenance, back soon")
            .unwrap();
        assert_eq!(disconnect_reason(&mut user).await, "maintenance, back soon");
    }

    #[tokio::test]
    async fn unchanged_settings_keep_everybody_connected() {
        let (node, addr) = start(settings()).await;
        let mut a = join(&addr, &User::new(), Arch::Shout).await;
        let mut b = join(&addr, &User::new(), Arch::Shout).await;

        assert!(!node.reload(settings(), DEFAULT_RELOAD_NOTICE).unwrap());
        assert_eq!(node.user_count(), 2);
        shout(&mut a, "still here", 1).await;
        assert_eq!(
            text_of(&recv_delivery(&mut b).await.encrypted_message),
            "still here"
        );
    }

    #[tokio::test]
    async fn an_invalid_reload_changes_nothing() {
        let (node, addr) = start(settings()).await;
        let mut a = join(&addr, &User::new(), Arch::Shout).await;
        let mut b = join(&addr, &User::new(), Arch::Shout).await;

        assert!(
            node.reload(settings().with_userid_format_rule("("), "x")
                .is_err()
        );
        assert!(node.reload(settings().with_timeout(0), "x").is_err());
        assert_eq!(node.user_count(), 2);
        shout(&mut a, "unaffected", 1).await;
        assert_eq!(
            text_of(&recv_delivery(&mut b).await.encrypted_message),
            "unaffected"
        );
    }

    #[tokio::test]
    async fn new_rules_apply_to_the_next_handshake_and_message() {
        let (node, addr) = start(settings()).await;
        let old = User::new();
        let _joined = join(&addr, &old, Arch::Shout).await;

        node.reload(
            settings()
                .with_userid_format_rule("^[a-z]{3}$")
                .with_max_message_length(4),
            DEFAULT_RELOAD_NOTICE,
        )
        .unwrap();
        eventually("the old user to be gone", || node.user_count() == 0).await;

        // a UUID doesn't follow the new rule anymore
        let (_stream, answer) = handshake(&addr, &old, Arch::Shout).await;
        assert!(matches!(
            answer,
            Message::NodeMessage(NodeMessage::Denial(_))
        ));

        let mut a = join(&addr, &User::new().change_id("abc".into()), Arch::Shout).await;
        let mut b = join(&addr, &User::new().change_id("def".into()), Arch::Shout).await;
        shout(&mut a, "too long now", 1).await;
        assert!(recv_denial(&mut a).await.contains("max_message_length"));
        shout(&mut a, "ok", 2).await;
        assert_eq!(
            text_of(&recv_delivery(&mut b).await.encrypted_message),
            "ok"
        );
    }

    #[tokio::test]
    async fn the_rate_limit_changes_without_forgetting_nobody() {
        let (node, addr) = start(settings()).await;
        let mut a = join(&addr, &User::new(), Arch::Shout).await;
        node.reload(settings().with_rate_limit(60), DEFAULT_RELOAD_NOTICE)
            .unwrap();
        let _ = disconnect_reason(&mut a).await;
        eventually("a to be gone", || node.user_count() == 0).await;

        let mut a = join(&addr, &User::new(), Arch::Shout).await;
        let mut b = join(&addr, &User::new(), Arch::Shout).await;
        shout(&mut a, "one", 1).await;
        let _ = recv_delivery(&mut b).await;
        shout(&mut a, "two", 2).await;
        assert!(recv_denial(&mut a).await.contains("Rate limit"));
    }
}
