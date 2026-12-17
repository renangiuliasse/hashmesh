mod common;

#[cfg(test)]
mod node_tests {
    use std::time::Duration;

    use lib::{
        ClientPossibleArchitecture, Message, NodePossibleArchitecture, SoftwareVersion,
        client::{User, send_default_hanshake},
        get_free_port,
        node::{NodeAckResponse, NodeMessage, NodeSettings, handle_user_handshake},
    };
    use tokio::{
        net::{TcpListener, TcpStream},
        time::sleep,
    };

    #[tokio::test]
    async fn user_node_handshake() {
        let target_type = NodePossibleArchitecture::Neighbour;
        let server_info = NodeAckResponse::new(NodeSettings::new(target_type));

        let port = get_free_port();

        let sv_thread = tokio::spawn(async move {
            let listener = TcpListener::bind(format!("127.0.0.1:{}", port))
                .await
                .unwrap();

            match listener.accept().await {
                Err(_e) => panic!("error on accepting incoming connection"),
                Ok((mut stream, _socket)) => {
                    let (_stream, clienthandshake) =
                        handle_user_handshake(&mut stream, server_info)
                            .await
                            .unwrap();
                    assert_eq!(
                        clienthandshake.get_version(),
                        SoftwareVersion::project_version()
                    );
                    assert_eq!(
                        clienthandshake.get_target_type(),
                        ClientPossibleArchitecture::Neighbour
                    );
                }
            }
        });

        sleep(Duration::from_secs(1)).await;

        let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
            .await
            .unwrap();

        let user = User::default();
        let (_stream, message) =
            send_default_hanshake(&mut stream, &user, ClientPossibleArchitecture::Neighbour)
                .await
                .unwrap();

        if let Message::NodeMessage(nodemessage) = message {
            if let NodeMessage::NodeAckResponse(handshake) = nodemessage {
                assert_eq!(
                    handshake.get_config().architecture,
                    NodePossibleArchitecture::Neighbour
                );
            } else {
                panic!("Not a client handshake")
            }
        } else {
            panic!("Not a client message")
        }

        sv_thread.await.unwrap();
    }
}

#[cfg(test)]
mod node_handshake_failure_tests {
    use std::time::Duration;

    use lib::{
        ClientPossibleArchitecture as Arch, Message, NodePossibleArchitecture as NodeArch,
        SoftwareVersion,
        client::{ClientDefaultHandshake, ClientMessage, User, ping_and_wait},
        node::{NodeMessage, NodeSettings, SupportedTypes, serve_ping, shout::ShoutNode},
        session::{recv_message, send_message},
    };
    use tokio::net::{TcpStream, UdpSocket};

    use crate::common::{bind_local, handshake, join, recv_denial};

    async fn shout_node(settings: NodeSettings) -> (ShoutNode, String) {
        let node = ShoutNode::new(settings).unwrap();
        let (listener, addr) = bind_local().await;
        let serving = node.clone();
        tokio::spawn(async move { serving.serve(listener).await });
        (node, addr)
    }

    #[tokio::test]
    async fn node_sends_its_whole_config() {
        let settings = NodeSettings::new(NodeArch::Shout)
            .with_rate_limit(7)
            .with_user_count(3)
            .with_timeout(11)
            .with_max_message_length(100)
            .with_userid_format_rule("^[0-9a-f]{32}$");
        let (_node, addr) = shout_node(settings.clone()).await;

        let (_stream, answer) = handshake(&addr, &User::new(), Arch::Shout).await;
        let Message::NodeMessage(NodeMessage::NodeAckResponse(ack)) = answer else {
            panic!("expected the node's ack, got {answer:?}");
        };
        assert_eq!(ack.get_config(), settings);
    }

    #[tokio::test]
    async fn node_denies_mismatched_version_with_a_reason() {
        let (_node, addr) = shout_node(NodeSettings::new(NodeArch::Shout)).await;

        let user = User::new();
        let mut stream = TcpStream::connect(&addr).await.unwrap();
        let old = SoftwareVersion {
            major: 99,
            minor: 0,
            patch: 0,
        };
        let handshake = Message::ClientMessage(ClientMessage::ClientDefaultHandshake(
            ClientDefaultHandshake::with_version(old, &user, Arch::Shout),
        ));
        send_message(&mut stream, &handshake).await.unwrap();

        assert_eq!(
            recv_denial(&mut stream).await,
            lib::DenialReason::NodeAndClientVersionMismatch
        );
    }

    /// if the server doesn't support such type, it answers with its supported types
    #[tokio::test]
    async fn node_answers_supported_types_when_type_is_not_served() {
        let (_node, addr) = shout_node(NodeSettings::new(NodeArch::Shout)).await;

        for unsupported in [Arch::Neighbour, Arch::P2P, Arch::WorstFlood] {
            let (_stream, answer) = handshake(&addr, &User::new(), unsupported).await;
            assert_eq!(
                answer,
                Message::NodeMessage(NodeMessage::SupportedTypes(SupportedTypes {
                    types: vec![NodeArch::Shout]
                })),
                "asking for {unsupported:?}"
            );
        }
    }

    #[tokio::test]
    async fn node_denies_user_ids_that_break_the_format_rule() {
        let (_node, addr) = shout_node(NodeSettings::new(NodeArch::Shout)).await;

        let bad_user = User::new().change_id("definitely-not-a-uuid-v7".into());
        let (mut stream, answer) = handshake(&addr, &bad_user, Arch::Shout).await;
        let Message::NodeMessage(NodeMessage::Denial(denial)) = answer else {
            panic!("expected a denial, got {answer:?}");
        };
        assert_eq!(denial.reason(), lib::DenialReason::UserIDBreaksFormatRule);
        // and the connection is over
        assert!(recv_message(&mut stream).await.is_err());
    }

    #[tokio::test]
    async fn node_ignores_garbage_and_stays_up() {
        let (_node, addr) = shout_node(NodeSettings::new(NodeArch::Shout)).await;

        let mut stream = TcpStream::connect(&addr).await.unwrap();
        lib::session::write_frame(&mut stream, b"this is not a message")
            .await
            .unwrap();
        assert!(recv_message(&mut stream).await.is_err());

        // ...and keeps serving
        let _ok = join(&addr, &User::new(), Arch::Shout).await;
    }

    #[tokio::test]
    async fn node_times_out_silent_peers() {
        let (_node, addr) = shout_node(NodeSettings::new(NodeArch::Shout).with_timeout(1)).await;

        let mut stream = TcpStream::connect(&addr).await.unwrap();
        // we say nothing, the node ends up giving up on us
        let result = tokio::time::timeout(Duration::from_secs(4), recv_message(&mut stream)).await;
        assert!(result.expect("node never gave up").is_err());
    }

    #[tokio::test]
    async fn pinging_a_node_returns_its_supported_types() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        let settings = NodeSettings::new(NodeArch::Neighbour);
        tokio::spawn(serve_ping(socket, settings));

        let answer = ping_and_wait(addr.clone(), Duration::from_secs(3))
            .await
            .unwrap();
        let expected = Message::NodeMessage(NodeMessage::SupportedTypes(SupportedTypes {
            types: vec![NodeArch::Neighbour],
        }));
        assert_eq!(answer, expected);

        // junk doesn't take the pinging service down
        let junk = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        junk.send_to(b"junk", &addr).await.unwrap();
        let answer = ping_and_wait(addr, Duration::from_secs(3)).await.unwrap();
        assert_eq!(answer, expected);
    }

    #[test]
    fn settings_defaults_follow_the_protocol() {
        let settings = NodeSettings::new(NodeArch::Neighbour);
        assert_eq!(settings.rate_limit, 0);
        assert_eq!(settings.user_count, None);
        assert_eq!(settings.max_message_length as usize, lib::MESSAGE_MAX_SIZE);
        assert_eq!(
            settings.userid_format_rule,
            lib::node::DEFAULT_USERID_FORMAT_RULE
        );
        assert!(settings.validate().is_ok());
    }
}

#[cfg(test)]
mod node_to_node_handshake_tests {
    use lib::{
        Message, NodePossibleArchitecture as NodeArch, SoftwareVersion,
        node::{
            NODE_HANDSHAKE_OK, NodeHandshake, NodeMessage, node_initiate_handshake,
            node_respond_handshake,
        },
        session::{recv_message, send_message},
    };
    use tokio::net::TcpStream;

    use crate::common::bind_local;

    /// `{ version, type }` is answered with `{ version, "ok" }`
    #[tokio::test]
    async fn nodes_pair() {
        let (listener, addr) = bind_local().await;
        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let Message::NodeMessage(NodeMessage::NodeHandshake(incoming)) =
                recv_message(&mut stream).await.unwrap()
            else {
                panic!("not a node handshake");
            };
            assert_eq!(incoming.architecture, NodeArch::Neighbour);
            node_respond_handshake(&mut stream, &incoming, NodeArch::Neighbour)
                .await
                .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let ack = node_initiate_handshake(&mut stream, NodeArch::Neighbour)
            .await
            .unwrap();
        assert_eq!(ack.status, NODE_HANDSHAKE_OK);
        assert_eq!(ack.version, SoftwareVersion::project_version());
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn nodes_of_different_types_denied_with_a_reason() {
        let (listener, addr) = bind_local().await;
        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let Message::NodeMessage(NodeMessage::NodeHandshake(incoming)) =
                recv_message(&mut stream).await.unwrap()
            else {
                panic!("not a node handshake");
            };
            node_respond_handshake(&mut stream, &incoming, NodeArch::Neighbour)
                .await
                .is_err()
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = node_initiate_handshake(&mut stream, NodeArch::Shout)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("different types"), "{err}");
        assert!(responder.await.unwrap());
    }

    #[tokio::test]
    async fn mismatched_node_version_is_denied() {
        let (listener, addr) = bind_local().await;
        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let incoming = NodeHandshake {
                version: SoftwareVersion {
                    major: 99,
                    minor: 0,
                    patch: 0,
                },
                architecture: NodeArch::Neighbour,
            };
            let result = node_respond_handshake(&mut stream, &incoming, NodeArch::Neighbour).await;
            let _ = recv_message(&mut stream).await;
            result.is_err()
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = node_initiate_handshake(&mut stream, NodeArch::Neighbour)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("mismatched"), "{err}");
        drop(stream);
        assert!(responder.await.unwrap());
    }

    /// ...or nothing
    #[tokio::test]
    async fn node_denying_with_nothing_is_an_error() {
        let (listener, addr) = bind_local().await;
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = recv_message(&mut stream).await;
            // closes the connection without answering
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = node_initiate_handshake(&mut stream, NodeArch::Neighbour)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn an_answer_that_is_not_a_handshake_is_an_error() {
        let (listener, addr) = bind_local().await;
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = recv_message(&mut stream).await;
            send_message(
                &mut stream,
                &Message::ClientMessage(lib::client::ClientMessage::build_ping()),
            )
            .await
            .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        assert!(
            node_initiate_handshake(&mut stream, NodeArch::Neighbour)
                .await
                .is_err()
        );
    }
}
