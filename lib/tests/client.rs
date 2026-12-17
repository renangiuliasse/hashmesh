mod common;

#[cfg(test)]
mod general_client_tests {
    use std::time::Duration;

    use lib::{
        ClientPossibleArchitecture, DenialReasonMessage, Message, PING_PEER_USER, SoftwareVersion,
        client::{ClientMessage, User, ping, ping_and_wait, respond_to_ping},
    };
    use tokio::{net::UdpSocket, time::timeout};

    #[test]
    fn serialization_sanity_check() {
        let ping = ClientMessage::build_ping();
        let bytes = ClientMessage::serialize(&ping)
            .expect("Could not serialize")
            .to_vec();

        let pong = ClientMessage::deserialize(&bytes).expect("Could not deserialize");
        assert!(
            matches!(pong, ClientMessage::Ping(_)),
            "Incorrect type match after deserialization"
        );
    }

    #[test]
    fn deserialization_does_not_depend_on_buffer_alignment() {
        let bytes = ClientMessage::serialize(&ClientMessage::build_ping())
            .unwrap()
            .to_vec();

        // shifts the data by one byte, so it can't be aligned at the same time as before
        let mut shifted = vec![0u8];
        shifted.extend_from_slice(&bytes);
        assert!(ClientMessage::deserialize(&shifted[1..]).is_ok());
    }

    #[test]
    fn garbage_is_not_a_message() {
        assert!(ClientMessage::deserialize(&[1, 2, 3, 4, 5]).is_err());
        assert!(Message::deserialize(&[0xff; 64]).is_err());
    }

    #[test]
    fn every_new_message_roundtrips() {
        use lib::{
            client::worst_flood::{FieldsRequest, FloodPayload},
            payload::{EncryptedPayload, RoutedPayload},
        };

        let user = User::new();
        let messages = vec![
            ClientMessage::ClientDenial(DenialReasonMessage::new(lib::DenialReason::Impossible)),
            ClientMessage::build_shout([1; 2048], [2; 64]),
            ClientMessage::build_routed([1; 2048], [2; 64], user.id()),
            ClientMessage::ClientFloodPayload(Box::new(FloodPayload::new(
                [1; 2048],
                [2; 64],
                user.id(),
                vec![user.id(), user.id()],
            ))),
            ClientMessage::ClientFieldsRequest(FieldsRequest {
                missing_fields: vec!["a".into()],
                asking_fields: vec!["b".into()],
            }),
            ClientMessage::ClientFieldsAnswer(FieldsRequest::default()),
        ];
        for message in messages {
            let bytes = Message::serialize(&Message::ClientMessage(message))
                .unwrap()
                .to_vec();
            assert!(Message::deserialize(&bytes).is_ok());
        }

        // the payloads fit on a frame
        let payload = RoutedPayload::new([1; 2048], [2; 64], user.id());
        let bytes = Message::serialize(&Message::NodeMessage(lib::node::NodeMessage::Route(
            Box::new(payload),
        )))
        .unwrap();
        assert!(bytes.len() <= lib::session::FRAME_MAX_SIZE);
        let _ = EncryptedPayload::new([0; 2048], [0; 64]);
    }

    #[test]
    fn users_have_valid_unique_ids() {
        let (a, b) = (User::new(), User::new());
        assert_ne!(a.id(), b.id());
        assert_eq!(a.id_string().len(), 32);
        // UUID v7
        assert_eq!(a.id_string().as_bytes()[12], b'7');
    }

    #[test]
    fn architectures_map_to_node_types() {
        use lib::NodePossibleArchitecture as Node;
        assert_eq!(
            ClientPossibleArchitecture::Shout.to_node(),
            Some(Node::Shout)
        );
        assert_eq!(
            ClientPossibleArchitecture::Neighbour.to_node(),
            Some(Node::Neighbour)
        );
        assert_eq!(ClientPossibleArchitecture::P2P.to_node(), None);
        assert_eq!(ClientPossibleArchitecture::WorstFlood.to_node(), None);

        assert_eq!("Shout".parse::<Node>(), Ok(Node::Shout));
        assert_eq!("neighbour".parse::<Node>(), Ok(Node::Neighbour));
        assert!("flood".parse::<Node>().is_err());
        assert_eq!(Node::Neighbour.to_string(), "neighbour");
    }

    /// user -> user: `{ version, peer = "user" }`, answered with the same.
    #[tokio::test]
    async fn ping_user_to_user() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = responder.local_addr().unwrap().to_string();

        let responder_task = tokio::spawn(async move {
            timeout(Duration::from_secs(5), respond_to_ping(&responder))
                .await
                .expect("responder timed out")
                .expect("could not answer ping");
        });

        let answer = ping_and_wait(addr, Duration::from_secs(5))
            .await
            .expect("did not get an answer");
        responder_task.await.unwrap();

        let Message::ClientMessage(ClientMessage::Ping(pong)) = answer else {
            panic!("Received a response other than a Ping");
        };
        assert_eq!(pong.peer, PING_PEER_USER);
        assert_eq!(pong.version, SoftwareVersion::project_version());
    }

    #[tokio::test]
    async fn ping_fires_a_datagram_with_a_user_ping() {
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap().to_string();

        let _socket = ping(addr).await.expect("could not ping");

        let mut buf = [0u8; 4096];
        let read = timeout(Duration::from_secs(5), target.recv(&mut buf))
            .await
            .expect("no ping arrived")
            .unwrap();
        let Message::ClientMessage(ClientMessage::Ping(ping)) =
            Message::deserialize(&buf[..read]).unwrap()
        else {
            panic!("not a ping");
        };
        assert_eq!(ping.peer, "user");
    }

    #[tokio::test]
    async fn ping_nobody_times_out() {
        // nobody answers on this socket
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap().to_string();

        let err = ping_and_wait(addr, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn responder_ignores_what_is_not_a_ping() {
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = responder.local_addr().unwrap();

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(b"not a ping at all", addr).await.unwrap();

        assert!(respond_to_ping(&responder).await.is_err());
    }
}

#[cfg(test)]
mod default_handshake_tests {
    use lib::{
        ClientPossibleArchitecture as Arch, Message, SoftwareVersion,
        client::{
            ClientDefaultHandshake, ClientMessage, User, send_default_hanshake,
            treat_incoming_default_handshake,
        },
        session::recv_message,
    };
    use tokio::net::TcpStream;

    use crate::common::bind_local;

    /// Runs the receiving side of the user-user handshake, returning whether it was accepted.
    async fn responder(
        listener: tokio::net::TcpListener,
        user: User,
        target: Arch,
    ) -> Result<(), std::io::Error> {
        let (mut stream, _) = listener.accept().await.unwrap();
        let Message::ClientMessage(ClientMessage::ClientDefaultHandshake(incoming)) =
            recv_message(&mut stream).await.unwrap()
        else {
            panic!("not a handshake");
        };
        treat_incoming_default_handshake(&mut stream, incoming, &user, target)
            .await
            .map(|_| ())
    }

    #[tokio::test]
    async fn user_user_handshake_success() {
        let (listener, addr) = bind_local().await;
        let responding_user = User::new();
        let responding_id = responding_user.id();
        let task = tokio::spawn(responder(listener, responding_user, Arch::WorstFlood));

        let initiator = User::new();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let (_, answer) = send_default_hanshake(&mut stream, &initiator, Arch::WorstFlood)
            .await
            .expect("handshake failed");

        let Message::ClientMessage(ClientMessage::ClientDefaultHandshake(answer)) = answer else {
            panic!("expected the other user's handshake");
        };
        assert_eq!(answer.get_own_id(), responding_id);
        assert_eq!(answer.get_version(), SoftwareVersion::project_version());
        assert_eq!(answer.get_target_type(), Arch::WorstFlood);

        assert!(task.await.unwrap().is_ok());
    }

    /// in case of failure the other user says nothing: the connection is just closed
    #[tokio::test]
    async fn user_user_handshake_mismatched_type_is_answered_with_nothing() {
        let (listener, addr) = bind_local().await;
        let task = tokio::spawn(responder(listener, User::new(), Arch::WorstFlood));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let err = send_default_hanshake(&mut stream, &User::new(), Arch::Neighbour)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);

        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn user_user_handshake_mismatched_version_is_answered_with_nothing() {
        let (listener, addr) = bind_local().await;
        let task = tokio::spawn(responder(listener, User::new(), Arch::WorstFlood));

        let initiator = User::new();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let old = SoftwareVersion {
            major: 99,
            minor: 0,
            patch: 0,
        };
        let handshake = Message::ClientMessage(ClientMessage::ClientDefaultHandshake(
            ClientDefaultHandshake::with_version(old, &initiator, Arch::WorstFlood),
        ));
        lib::session::send_message(&mut stream, &handshake)
            .await
            .unwrap();

        let err = recv_message(&mut stream).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        assert!(task.await.unwrap().is_err());
    }
}

#[cfg(test)]
mod p2p_tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::sleep,
    };

    use lib::{
        BUFFER_DEFAULT_SIZE, MAC_SIZE, SoftwareVersion,
        client::{
            ClientMessage, User, listen_for_clientmessage,
            p2p::{
                EncryptedMessage, Fingerprint, MAC, p2p_initiate_handshake,
                p2p_send_encrypted_message, treat_incoming_p2p_handshake,
            },
        },
        fix_byte_buffer, get_free_port,
    };

    #[tokio::test]
    async fn p2p_handshake_success() {
        let port = get_free_port();
        let local_addr = format!("127.0.0.1:{}", port);
        let client_fingerprint = Fingerprint {
            key: "client_key".to_string(),
        };
        let server_fingerprint = Fingerprint {
            key: "server_key".to_string(),
        };

        let addr = local_addr.clone();
        let sv_fingerprint = server_fingerprint.clone();
        let cl_fingerprint = client_fingerprint.clone();

        let server_handle = tokio::spawn(async move {
            let (mut stream, message) = listen_for_clientmessage(addr)
                .await
                .expect("Server failed to wait for handshake");
            if let ClientMessage::ClientP2PAck(ack) = message {
                assert_eq!(ack.fingerprint.key, cl_fingerprint.key);
                assert_eq!(ack.version, SoftwareVersion::project_version());

                treat_incoming_p2p_handshake(&mut stream, ack, server_fingerprint)
                    .await
                    .expect("Could not treat incoming p2p handshake");
            }
        });

        sleep(Duration::from_millis(100)).await;

        let (_client_stream, received_ack) = p2p_initiate_handshake(local_addr, client_fingerprint)
            .await
            .expect("Client failed to initiate handshake");

        assert_eq!(received_ack.fingerprint.key, sv_fingerprint.key);
        assert_eq!(received_ack.version, SoftwareVersion::project_version());

        server_handle.await.expect("Server task failed");
    }

    #[tokio::test]
    async fn p2p_handshake_message_type_detection() {
        let port = get_free_port();
        let local_addr = format!("127.0.0.1:{}", port);
        let client_fingerprint = Fingerprint {
            key: "client_key".to_string(),
        };

        let local_addr2 = local_addr.clone();
        let server_handle = tokio::spawn(async move {
            let listener = TcpListener::bind(local_addr.clone())
                .await
                .expect("Server failed to bind");
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("Server failed to accept connection");

            let mut buf = vec![0; BUFFER_DEFAULT_SIZE];
            let n = stream
                .read(&mut buf)
                .await
                .expect("Server failed to read from client");
            let _received_message =
                ClientMessage::deserialize(&buf[..n]).expect("Server failed to deserialize");

            // server sends a Ping message instead of ClientP2PAck
            let ping_message = ClientMessage::build_ping();
            let ping_bytes = ClientMessage::serialize(&ping_message).unwrap();
            stream
                .write_all(&ping_bytes)
                .await
                .expect("Server failed to send Ping response");
        });

        sleep(Duration::from_millis(100)).await;

        let result = p2p_initiate_handshake(local_addr2.clone(), client_fingerprint).await;

        assert!(result.is_err()); // has to throw because of incorrect type

        server_handle.await.expect("Server task failed");
    }

    #[tokio::test]
    async fn p2p_messaging() {
        let port = get_free_port();
        let local_addr = format!("127.0.0.1:{}", port);
        let client_fingerprint = Fingerprint {
            key: "client_key".to_string(),
        };

        let server_fingerprint = Fingerprint {
            key: "server_key".to_string(),
        };

        let local_addr2 = local_addr.clone();

        let waiter_thread = tokio::spawn(async move {
            let (mut stream, message) = listen_for_clientmessage(local_addr2)
                .await
                .expect("Could not listen for handshakes");
            if let ClientMessage::ClientP2PAck(ack) = message {
                treat_incoming_p2p_handshake(&mut stream, ack, server_fingerprint)
                    .await
                    .expect("Could not treat incoming p2p handshake");
            };
            stream
        });

        sleep(Duration::from_millis(500)).await;

        let mut buf: [u8; BUFFER_DEFAULT_SIZE] = [0; BUFFER_DEFAULT_SIZE];

        const MESSAGE: &str = "a random unencrypted message.";

        let sender_thread = tokio::spawn(async move {
            let (mut stream, _) = p2p_initiate_handshake(local_addr, client_fingerprint)
                .await
                .expect("Could not start initiator client on sender thread");

            let message = MESSAGE.to_string();

            let mac = fix_byte_buffer(&[9u8; MAC_SIZE], size_of::<MAC>());
            let msg_bytes = fix_byte_buffer(message.as_bytes(), size_of::<EncryptedMessage>());

            let user = User::new();
            let stream = p2p_send_encrypted_message(&mut stream, user, msg_bytes, mac)
                .await
                .expect("Could not send message on sender thread");

            let _ = stream.shutdown().await;
        });

        let mut stream = waiter_thread.await.expect("Could not finish waiter thread");

        let bytes_read = stream
            .read(&mut buf)
            .await
            .expect("Could not receive data on main thread");
        let data = &buf[..bytes_read];
        let data_message = ClientMessage::deserialize(data).expect("Could not deserialize object");

        sender_thread.await.expect("could not join thread");

        if let ClientMessage::ClientP2PExchangePayload(payload) = data_message {
            let message_received = payload
                .read_message()
                .expect("Could not read string, invalid");

            // as we know it is unencrypted, we can just filter null bytes and read it as a string
            let message_bytes = message_received.into_bytes();
            let message = str::from_utf8(&message_bytes).unwrap();
            let fixed_message: String = message.chars().filter(|c| *c != '\0').collect();
            assert_eq!(fixed_message, MESSAGE.to_string());
        }
    }
}

#[cfg(test)]
mod p2p_failure_and_security_tests {
    use lib::{
        SoftwareVersion,
        client::{
            ClientMessage, User,
            p2p::{
                ClientP2PAck, Fingerprint, p2p_initiate_handshake, p2p_receive_encrypted_message,
                p2p_send_encrypted_message, treat_incoming_p2p_handshake,
            },
        },
        crypto::{compute_mac, verify_mac},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    use crate::common::{bind_local, text, text_of};

    fn fingerprint(key: &str) -> Fingerprint {
        Fingerprint {
            key: key.to_string(),
        }
    }

    #[test]
    fn fingerprints_are_compared_by_value() {
        assert!(fingerprint("abc").matches(&fingerprint("abc")));
        assert!(!fingerprint("abc").matches(&fingerprint("abd")));
        assert!(!fingerprint("abc").matches(&fingerprint("abcd")));
        assert!(!fingerprint("").matches(&fingerprint("a")));

        let ack = ClientP2PAck::new(fingerprint("peer key"));
        assert!(ack.fingerprint_matches(&fingerprint("peer key")));
        assert!(!ack.fingerprint_matches(&fingerprint("someone else's key")));
    }

    /// in case of denial the initiator is told the reason
    #[tokio::test]
    async fn p2p_handshake_version_mismatch_is_denied_with_a_reason() {
        let (listener, addr) = bind_local().await;

        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let read = stream.read(&mut buf).await.unwrap();
            let ClientMessage::ClientP2PAck(mut ack) =
                ClientMessage::deserialize(&buf[..read]).unwrap()
            else {
                panic!("not an ack");
            };
            // the initiator claims to run a version that this peer doesn't
            ack.version = SoftwareVersion {
                major: 99,
                minor: 0,
                patch: 0,
            };
            treat_incoming_p2p_handshake(&mut stream, ack, fingerprint("responder"))
                .await
                .is_err()
        });

        let err = p2p_initiate_handshake(addr, fingerprint("initiator"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("denied") && err.to_string().contains("mismatched"),
            "unexpected error: {err}"
        );
        assert!(responder.await.unwrap());
    }

    /// ... or with nothing at all
    #[tokio::test]
    async fn p2p_handshake_denied_with_nothing() {
        let (listener, addr) = bind_local().await;
        let responder = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let err = p2p_initiate_handshake(addr, fingerprint("initiator"))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionAborted);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn p2p_handshake_nobody_listening_fails() {
        let (listener, addr) = bind_local().await;
        drop(listener);
        assert!(
            p2p_initiate_handshake(addr, fingerprint("initiator"))
                .await
                .is_err()
        );
    }

    /// the whole P2P flow: handshake, fingerprint check out-of-band, MAC-ed message
    #[tokio::test]
    async fn p2p_message_with_mac_end_to_end() {
        let (listener, addr) = bind_local().await;
        let key = b"shared symmetric key";

        let receiver = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let read = stream.read(&mut buf).await.unwrap();
            let ClientMessage::ClientP2PAck(ack) =
                ClientMessage::deserialize(&buf[..read]).unwrap()
            else {
                panic!("not an ack");
            };
            assert!(ack.fingerprint_matches(&fingerprint("sender")));
            treat_incoming_p2p_handshake(&mut stream, ack, fingerprint("receiver"))
                .await
                .unwrap();

            p2p_receive_encrypted_message(&mut stream).await.unwrap()
        });

        let (mut stream, ack) = p2p_initiate_handshake(addr, fingerprint("sender"))
            .await
            .unwrap();
        assert!(ack.fingerprint_matches(&fingerprint("receiver")));

        let sender = User::new();
        let sender_id = sender.id();
        let message = text("hello over p2p");
        let mac = compute_mac(key, &message);
        p2p_send_encrypted_message(&mut stream, sender, message, mac)
            .await
            .unwrap();

        let payload = receiver.await.unwrap();
        assert_eq!(*payload.peer_id(), sender_id);
        assert!(verify_mac(key, payload.encrypted_message(), payload.mac()));
        assert!(!verify_mac(
            b"wrong key",
            payload.encrypted_message(),
            payload.mac()
        ));
        assert_eq!(text_of(payload.encrypted_message()), "hello over p2p");
    }

    #[tokio::test]
    async fn receiving_from_a_closed_connection_fails() {
        let (listener, addr) = bind_local().await;
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        task.await.unwrap();

        assert!(p2p_receive_encrypted_message(&mut stream).await.is_err());
    }
}
