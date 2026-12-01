#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use pigcode_relay::config::RelayConfig;
use pigcode_relay::protocol::{
    ApnsExtensionDescriptor, ApnsPushStatus, CAPABILITY_STATUS, ClientInitFrame,
    DEFAULT_CONTROL_TIMEOUT_SECONDS, DEFAULT_HEARTBEAT_SECONDS, DEFAULT_MAX_PEERS_PER_HOST,
    DEFAULT_MAX_WATCHERS_PER_HOST, DEFAULT_OUTBOUND_QUEUE_CAPACITY, HealthzResponse,
    HostControlFrame, HostState, MAX_CIPHERTEXT_BYTES, MAX_CONTROL_BYTES, MAX_HOST_BINARY_BYTES,
    PROTOCOL_VERSION, ProbeStatus, RelayExtensions, RelayResultStatus, SESSION_PREFIX_BYTES,
    ServerFrame, decode_host_binary_frame, encode_host_binary_frame,
};
use pigcode_relay::state::RelayState;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type WsClient = WebSocketStream<MaybeTlsStream<TcpStream>>;

const TEST_TOKEN: &str = "pigcode-relay-test-token-v1";

struct TestRelay {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_handle: Option<JoinHandle<()>>,
}

impl TestRelay {
    async fn start(config: RelayConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("local addr");
        let state = RelayState::new(config).expect("init relay state");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let server_handle = tokio::spawn(async move {
            pigcode_relay::serve_with_listener(listener, state, async move {
                drop(shutdown_rx.await);
            })
            .await
            .expect("serve loopback relay");
        });

        Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/ws/v1/connect", self.addr)
    }

    async fn connect(&self) -> WsClient {
        let (stream, _resp) = connect_async(self.ws_url())
            .await
            .expect("connect websocket");
        stream
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(()).ok();
        }
        if let Some(handle) = self.server_handle.take() {
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .expect("server shutdown timeout")
                .expect("server task join");
        }
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(()).ok();
        }
    }
}

fn host_id(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

async fn send_json(ws: &mut WsClient, value: &Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .expect("send text json");
}

async fn recv_server_frame(ws: &mut WsClient) -> ServerFrame {
    let deadline = Duration::from_secs(5);
    let msg = tokio::time::timeout(deadline, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(text))) => return text,
                Some(Ok(Message::Ping(payload))) => {
                    drop(ws.send(Message::Pong(payload)).await);
                }
                Some(Ok(Message::Pong(_))) => {}
                other => panic!("expected text server frame, got: {other:?}"),
            }
        }
    })
    .await
    .expect("timed out waiting for text server frame");

    serde_json::from_str(msg.as_str()).expect("deserialize ServerFrame")
}

async fn recv_binary(ws: &mut WsClient) -> Vec<u8> {
    let deadline = Duration::from_secs(5);
    tokio::time::timeout(deadline, async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(bytes))) => return bytes.to_vec(),
                Some(Ok(Message::Ping(payload))) => {
                    drop(ws.send(Message::Pong(payload)).await);
                }
                Some(Ok(Message::Pong(_))) => {}
                other => panic!("expected binary frame, got: {other:?}"),
            }
        }
    })
    .await
    .expect("timed out waiting for binary frame")
}

async fn assert_ws_closed(ws: &mut WsClient) {
    let deadline = Duration::from_secs(5);
    tokio::time::timeout(deadline, async {
        loop {
            match ws.next().await {
                None | Some(Ok(Message::Close(_))) | Some(Err(_)) => return,
                Some(Ok(Message::Ping(payload))) => {
                    drop(ws.send(Message::Pong(payload)).await);
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(other)) => panic!("expected websocket close, got: {other:?}"),
            }
        }
    })
    .await
    .expect("timed out waiting for websocket close");
}

async fn register_host(relay: &TestRelay, id: &str, capabilities: Vec<&str>) -> WsClient {
    let mut host = relay.connect().await;
    send_json(
        &mut host,
        &json!({
            "type": "relay.host",
            "version": PROTOCOL_VERSION,
            "token": TEST_TOKEN,
            "hostId": id,
            "capabilities": capabilities,
        }),
    )
    .await;
    let frame = recv_server_frame(&mut host).await;
    assert!(matches!(
        frame,
        ServerFrame::Result {
            version: PROTOCOL_VERSION,
            status: RelayResultStatus::Ok,
            ..
        }
    ));
    host
}

#[test]
fn golden_fixture_roundtrip_and_binary_vectors() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join("relay-v1.json");
    let raw = std::fs::read_to_string(&fixture_path).expect("read testdata/relay-v1.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse golden fixture JSON");

    assert_eq!(doc["version"], PROTOCOL_VERSION);
    let constants = &doc["constants"];
    assert_eq!(constants["wsPath"], "/ws/v1/connect");
    assert_eq!(constants["healthzPath"], "/healthz");
    assert_eq!(
        constants["defaultHeartbeatSeconds"],
        DEFAULT_HEARTBEAT_SECONDS
    );
    assert_eq!(
        constants["controlTimeoutSeconds"],
        DEFAULT_CONTROL_TIMEOUT_SECONDS
    );
    assert_eq!(constants["maxControlBytes"], MAX_CONTROL_BYTES);
    assert_eq!(constants["maxCiphertextBytes"], MAX_CIPHERTEXT_BYTES);
    assert_eq!(constants["sessionPrefixBytes"], SESSION_PREFIX_BYTES);
    assert_eq!(constants["maxHostBinaryBytes"], MAX_HOST_BINARY_BYTES);
    assert_eq!(constants["maxPeersPerHost"], DEFAULT_MAX_PEERS_PER_HOST);
    assert_eq!(
        constants["maxWatchersPerHost"],
        DEFAULT_MAX_WATCHERS_PER_HOST
    );
    assert_eq!(
        constants["outboundQueueCapacity"],
        DEFAULT_OUTBOUND_QUEUE_CAPACITY
    );

    let healthz: HealthzResponse =
        serde_json::from_value(doc["healthz"].clone()).expect("decode healthz");
    assert_eq!(healthz, HealthzResponse::ok_v1());
    assert_eq!(
        serde_json::to_value(&healthz).expect("re-encode healthz"),
        doc["healthz"]
    );

    for item in doc["clientInitFrames"]
        .as_array()
        .expect("clientInitFrames array")
    {
        let name = item["name"].as_str().unwrap_or("<unnamed>");
        let parsed: ClientInitFrame = serde_json::from_value(item["frame"].clone())
            .unwrap_or_else(|e| panic!("failed to decode clientInitFrame {name}: {e}"));
        let reencoded = serde_json::to_value(&parsed).expect("re-encode clientInitFrame");
        assert_eq!(reencoded, item["frame"], "roundtrip mismatch for {name}");
    }

    for item in doc["forwardCompatibleFrames"]
        .as_array()
        .expect("forwardCompatibleFrames array")
    {
        let name = item["name"].as_str().unwrap_or("<unnamed>");
        let _parsed: ClientInitFrame = serde_json::from_value(item["raw"].clone())
            .unwrap_or_else(|e| panic!("forward-compat decode failed for {name}: {e}"));
    }

    for item in doc["hostControlFrames"]
        .as_array()
        .expect("hostControlFrames array")
    {
        let name = item["name"].as_str().unwrap_or("<unnamed>");
        let parsed: HostControlFrame = serde_json::from_value(item["frame"].clone())
            .unwrap_or_else(|e| panic!("failed to decode hostControlFrame {name}: {e}"));
        let reencoded = serde_json::to_value(&parsed).expect("re-encode hostControlFrame");
        assert_eq!(reencoded, item["frame"], "roundtrip mismatch for {name}");
    }

    for item in doc["serverFrames"].as_array().expect("serverFrames array") {
        let name = item["name"].as_str().unwrap_or("<unnamed>");
        let parsed: ServerFrame = serde_json::from_value(item["frame"].clone())
            .unwrap_or_else(|e| panic!("failed to decode serverFrame {name}: {e}"));
        let reencoded = serde_json::to_value(&parsed).expect("re-encode serverFrame");
        assert_eq!(reencoded, item["frame"], "roundtrip mismatch for {name}");
    }

    for item in doc["binaryFrames"].as_array().expect("binaryFrames array") {
        let name = item["name"].as_str().unwrap_or("<unnamed>");
        let session =
            u32::try_from(item["session"].as_u64().expect("u64 session")).expect("u32 session");
        let ciphertext = hex::decode(item["ciphertextHex"].as_str().expect("ciphertextHex"))
            .expect("decode ciphertextHex");
        let expected_host = hex::decode(item["hostFrameHex"].as_str().expect("hostFrameHex"))
            .expect("decode hostFrameHex");

        let encoded = encode_host_binary_frame(session, &ciphertext)
            .unwrap_or_else(|e| panic!("encode binary frame {name}: {e}"));
        assert_eq!(
            encoded.as_ref(),
            expected_host.as_slice(),
            "encoded bytes mismatch for {name}"
        );

        let (decoded_session, decoded_ct) = decode_host_binary_frame(&expected_host)
            .unwrap_or_else(|e| panic!("decode binary frame {name}: {e}"));
        assert_eq!(
            decoded_session, session,
            "decoded session mismatch for {name}"
        );
        assert_eq!(
            decoded_ct,
            ciphertext.as_slice(),
            "decoded ciphertext mismatch for {name}"
        );
    }
}

#[tokio::test]
async fn healthz_returns_ok_v1_without_token() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;

    let mut stream = TcpStream::connect(relay.addr).await.expect("tcp connect");
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http request");

    let mut raw_response = String::new();
    stream
        .read_to_string(&mut raw_response)
        .await
        .expect("read http response");

    assert!(
        raw_response.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected response: {raw_response}"
    );
    let body = raw_response
        .split_once("\r\n\r\n")
        .expect("http body separator")
        .1;
    let parsed: Value = serde_json::from_str(body).expect("parse healthz json");
    assert_eq!(parsed, json!({"status": "ok", "version": 1}));

    relay.shutdown().await;
}

#[tokio::test]
async fn probe_auth_incompatible_and_fail_closed() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;

    // 1. Valid probe
    let mut ws = relay.connect().await;
    send_json(
        &mut ws,
        &json!({"type": "relay.probe", "version": 1, "token": TEST_TOKEN}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut ws).await,
        ServerFrame::probe_result(ProbeStatus::Ok)
    );
    assert_ws_closed(&mut ws).await;

    // 2. Wrong token (same length and different length)
    for bad_token in ["", "short", "pigcode-relay-test-token-v2"] {
        let mut ws = relay.connect().await;
        send_json(
            &mut ws,
            &json!({"type": "relay.probe", "version": 1, "token": bad_token}),
        )
        .await;
        assert_eq!(
            recv_server_frame(&mut ws).await,
            ServerFrame::probe_result(ProbeStatus::TokenRejected)
        );
        assert_ws_closed(&mut ws).await;
    }

    // 3. Incompatible version
    let mut ws = relay.connect().await;
    send_json(
        &mut ws,
        &json!({"type": "relay.probe", "version": 99, "token": TEST_TOKEN}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut ws).await,
        ServerFrame::probe_result(ProbeStatus::Incompatible)
    );
    assert_ws_closed(&mut ws).await;

    relay.shutdown().await;

    // 4. Fail-closed when no token is configured
    let fail_closed_relay = TestRelay::start(RelayConfig::for_testing(None)).await;
    let mut ws = fail_closed_relay.connect().await;
    send_json(
        &mut ws,
        &json!({"type": "relay.probe", "version": 1, "token": TEST_TOKEN}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut ws).await,
        ServerFrame::probe_result(ProbeStatus::TokenRejected)
    );
    assert_ws_closed(&mut ws).await;
    fail_closed_relay.shutdown().await;
}

#[tokio::test]
async fn init_validation_timeout_and_oversized_control_rejected() {
    let mut cfg = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg.control_timeout = Duration::from_millis(150);
    let relay = TestRelay::start(cfg).await;

    // Timeout when no first frame arrives
    let mut silent = relay.connect().await;
    assert_ws_closed(&mut silent).await;

    // Invalid hostId rejected with invalid-request
    let mut bad_host = relay.connect().await;
    send_json(
        &mut bad_host,
        &json!({
            "type": "relay.host",
            "version": 1,
            "token": TEST_TOKEN,
            "hostId": "NOT-A-VALID-64-LOWERCASE-HEX",
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut bad_host).await,
        ServerFrame::result_error(RelayResultStatus::InvalidRequest)
    );
    assert_ws_closed(&mut bad_host).await;

    // Wrong token on relay.host rejected with token-rejected
    let mut unauth_host = relay.connect().await;
    send_json(
        &mut unauth_host,
        &json!({
            "type": "relay.host",
            "version": 1,
            "token": "wrong",
            "hostId": host_id('a'),
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut unauth_host).await,
        ServerFrame::result_error(RelayResultStatus::TokenRejected)
    );
    assert_ws_closed(&mut unauth_host).await;

    // Oversized text control frame (> 8192 B) rejected cleanly without crashing relay
    let mut huge_ctrl = relay.connect().await;
    let huge_pad = "x".repeat(MAX_CONTROL_BYTES + 64);
    huge_ctrl
        .send(Message::Text(
            json!({"type": "relay.probe", "version": 1, "token": huge_pad})
                .to_string()
                .into(),
        ))
        .await
        .expect("send huge control");
    assert_ws_closed(&mut huge_ctrl).await;

    // Malformed JSON and binary first frame closed cleanly; relay remains healthy
    let mut garbage = relay.connect().await;
    garbage
        .send(Message::Text("{not-json".into()))
        .await
        .expect("send malformed");
    assert_ws_closed(&mut garbage).await;

    let mut binary_first = relay.connect().await;
    binary_first
        .send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .expect("send binary first");
    assert_ws_closed(&mut binary_first).await;

    let mut probe = relay.connect().await;
    send_json(
        &mut probe,
        &json!({"type": "relay.probe", "version": 1, "token": TEST_TOKEN}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut probe).await,
        ServerFrame::probe_result(ProbeStatus::Ok)
    );

    relay.shutdown().await;
}

#[tokio::test]
async fn host_registration_heartbeat_and_takeover_closes_old_host_and_peers() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;
    let hid = host_id('1');

    // Host A registers
    let mut host_a = relay.connect().await;
    send_json(
        &mut host_a,
        &json!({
            "type": "relay.host",
            "version": 1,
            "token": TEST_TOKEN,
            "hostId": hid,
            "capabilities": ["status"]
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host_a).await,
        ServerFrame::host_ok(
            DEFAULT_HEARTBEAT_SECONDS,
            vec![CAPABILITY_STATUS.to_owned()],
            RelayExtensions::default(),
        )
    );

    // Application-level relay.ping -> relay.pong
    send_json(&mut host_a, &json!({"type": "relay.ping"})).await;
    assert_eq!(recv_server_frame(&mut host_a).await, ServerFrame::Pong);

    // Attach Peer 1 to Host A
    let mut peer_1 = relay.connect().await;
    send_json(
        &mut peer_1,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host_a).await,
        ServerFrame::Open { session: 1 }
    );
    assert_eq!(recv_server_frame(&mut peer_1).await, ServerFrame::peer_ok());

    // Host B reconnects with same hostId -> atomically supersedes Host A and kicks Peer 1
    let mut host_b = register_host(&relay, &hid, vec!["status"]).await;
    assert_ws_closed(&mut host_a).await;
    assert_ws_closed(&mut peer_1).await;

    // Give old cleanup tasks a moment and verify Host B is unaffected and serves Peer 2
    let mut peer_2 = relay.connect().await;
    send_json(
        &mut peer_2,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host_b).await,
        ServerFrame::Open { session: 1 }
    );
    assert_eq!(recv_server_frame(&mut peer_2).await, ServerFrame::peer_ok());

    peer_2
        .send(Message::Binary(b"cipher-from-peer-2".to_vec().into()))
        .await
        .expect("peer2 binary");
    let host_frame = recv_binary(&mut host_b).await;
    let (session, ct) = decode_host_binary_frame(&host_frame).expect("decode host frame");
    assert_eq!(session, 1);
    assert_eq!(ct, b"cipher-from-peer-2");

    relay.shutdown().await;
}

#[tokio::test]
async fn multi_peer_concurrent_blind_forwarding_session_multiplexing_and_kick() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;
    let hid = host_id('2');
    let mut host = register_host(&relay, &hid, vec!["status"]).await;

    // Connect 3 concurrent peers
    let mut peer_1 = relay.connect().await;
    send_json(
        &mut peer_1,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let s1 = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected relay.open, got {other:?}"),
    };
    assert_eq!(recv_server_frame(&mut peer_1).await, ServerFrame::peer_ok());

    let mut peer_2 = relay.connect().await;
    send_json(
        &mut peer_2,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let s2 = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected relay.open, got {other:?}"),
    };
    assert_eq!(recv_server_frame(&mut peer_2).await, ServerFrame::peer_ok());

    let mut peer_3 = relay.connect().await;
    send_json(
        &mut peer_3,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let s3 = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected relay.open, got {other:?}"),
    };
    assert_eq!(recv_server_frame(&mut peer_3).await, ServerFrame::peer_ok());

    assert_ne!(s1, 0);
    assert_ne!(s2, 0);
    assert_ne!(s3, 0);
    assert_ne!(s1, s2);
    assert_ne!(s2, s3);
    assert_ne!(s1, s3);

    // Concurrent peer -> host forwarding including exact 1 B min and 65535 B max ciphertext
    let payload_1 = vec![0x11];
    let payload_2 = vec![0x22; MAX_CIPHERTEXT_BYTES];
    let payload_3 = b"peer-3-noise-frame".to_vec();

    peer_1
        .send(Message::Binary(payload_1.clone().into()))
        .await
        .expect("p1 send");
    peer_2
        .send(Message::Binary(payload_2.clone().into()))
        .await
        .expect("p2 send");
    peer_3
        .send(Message::Binary(payload_3.clone().into()))
        .await
        .expect("p3 send");

    let mut received = std::collections::HashMap::new();
    for _ in 0..3 {
        let frame = recv_binary(&mut host).await;
        let (session, ct) = decode_host_binary_frame(&frame).expect("decode host frame");
        received.insert(session, ct.to_vec());
    }
    assert_eq!(received.get(&s1), Some(&payload_1));
    assert_eq!(received.get(&s2), Some(&payload_2));
    assert_eq!(received.get(&s3), Some(&payload_3));

    // Host -> peer blind forwarding (4B BigEndian prefix stripped before delivery to peers)
    let reply_1 = vec![0xaa; MAX_CIPHERTEXT_BYTES];
    let reply_2 = vec![0xbb];
    let reply_3 = b"host-to-peer-3".to_vec();

    host.send(Message::Binary(
        encode_host_binary_frame(s1, &reply_1).expect("encode s1"),
    ))
    .await
    .expect("host send s1");
    host.send(Message::Binary(
        encode_host_binary_frame(s2, &reply_2).expect("encode s2"),
    ))
    .await
    .expect("host send s2");
    host.send(Message::Binary(
        encode_host_binary_frame(s3, &reply_3).expect("encode s3"),
    ))
    .await
    .expect("host send s3");

    assert_eq!(recv_binary(&mut peer_1).await, reply_1);
    assert_eq!(recv_binary(&mut peer_2).await, reply_2);
    assert_eq!(recv_binary(&mut peer_3).await, reply_3);

    // Host-initiated kick of Peer 2 via relay.close
    send_json(&mut host, &json!({"type": "relay.close", "session": s2})).await;
    assert_ws_closed(&mut peer_2).await;

    // Peer 3 disconnects voluntarily -> Host receives relay.close { session: s3 }
    drop(peer_3.close(None).await);
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::Close { session: s3 }
    );

    // Host sending a stale binary frame to kicked session s2 must be ignored without disconnecting host
    host.send(Message::Binary(
        encode_host_binary_frame(s2, b"stale-frame-after-kick").expect("encode stale"),
    ))
    .await
    .expect("send stale frame");

    // Peer 1 continues working unaffected
    peer_1
        .send(Message::Binary(b"still-alive".to_vec().into()))
        .await
        .expect("p1 send after kick");
    let alive_frame = recv_binary(&mut host).await;
    let (session, ct) = decode_host_binary_frame(&alive_frame).expect("decode alive");
    assert_eq!(session, s1);
    assert_eq!(ct, b"still-alive");

    // A new Peer 4 connects on the same host and receives a fresh non-zero session
    let mut peer_4 = relay.connect().await;
    send_json(
        &mut peer_4,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let s4 = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected open for peer 4, got {other:?}"),
    };
    assert_ne!(s4, 0);
    assert_ne!(s4, s1);
    assert_eq!(recv_server_frame(&mut peer_4).await, ServerFrame::peer_ok());
    peer_4
        .send(Message::Binary(b"peer-4-payload".to_vec().into()))
        .await
        .expect("p4 send");
    let p4_frame = recv_binary(&mut host).await;
    let (p4_session, p4_ct) = decode_host_binary_frame(&p4_frame).expect("decode p4");
    assert_eq!(p4_session, s4);
    assert_eq!(p4_ct, b"peer-4-payload");

    relay.shutdown().await;
}

#[tokio::test]
async fn peer_offline_and_busy_limits() {
    let mut cfg = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg.max_peers_per_host = 2;
    let relay = TestRelay::start(cfg).await;
    let hid = host_id('3');

    // Peer before host registers -> offline
    let mut offline_peer = relay.connect().await;
    send_json(
        &mut offline_peer,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut offline_peer).await,
        ServerFrame::result_error(RelayResultStatus::Offline)
    );
    assert_ws_closed(&mut offline_peer).await;

    let mut host = register_host(&relay, &hid, vec!["status"]).await;

    // Fill quota (2 peers)
    let mut p1 = relay.connect().await;
    send_json(
        &mut p1,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let _ = recv_server_frame(&mut host).await;
    assert_eq!(recv_server_frame(&mut p1).await, ServerFrame::peer_ok());

    let mut p2 = relay.connect().await;
    send_json(
        &mut p2,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let _ = recv_server_frame(&mut host).await;
    assert_eq!(recv_server_frame(&mut p2).await, ServerFrame::peer_ok());

    // 3rd peer -> busy
    let mut p3 = relay.connect().await;
    send_json(
        &mut p3,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut p3).await,
        ServerFrame::result_error(RelayResultStatus::Busy)
    );
    assert_ws_closed(&mut p3).await;

    // Close p1 -> new peer admitted
    drop(p1.close(None).await);
    assert!(matches!(
        recv_server_frame(&mut host).await,
        ServerFrame::Close { .. }
    ));

    let mut p4 = relay.connect().await;
    send_json(
        &mut p4,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    assert!(matches!(
        recv_server_frame(&mut host).await,
        ServerFrame::Open { .. }
    ));
    assert_eq!(recv_server_frame(&mut p4).await, ServerFrame::peer_ok());

    relay.shutdown().await;
}

#[tokio::test]
async fn binary_ciphertext_hard_boundaries_enforced() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;
    let hid = host_id('4');
    let mut host = register_host(&relay, &hid, vec!["status"]).await;

    // Peer sends empty (0 B) binary frame -> peer rejected, host notified relay.close & stays alive
    let mut p_empty = relay.connect().await;
    send_json(
        &mut p_empty,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let s_empty = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected open, got {other:?}"),
    };
    assert_eq!(
        recv_server_frame(&mut p_empty).await,
        ServerFrame::peer_ok()
    );
    p_empty
        .send(Message::Binary(Vec::new().into()))
        .await
        .expect("send empty binary");
    assert_ws_closed(&mut p_empty).await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::Close { session: s_empty }
    );

    // Peer sends oversized (65536 B) binary frame -> peer rejected, host notified relay.close & stays alive
    let mut p_oversized = relay.connect().await;
    send_json(
        &mut p_oversized,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let s_over = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected open, got {other:?}"),
    };
    assert_eq!(
        recv_server_frame(&mut p_oversized).await,
        ServerFrame::peer_ok()
    );
    p_oversized
        .send(Message::Binary(vec![0xee; MAX_CIPHERTEXT_BYTES + 1].into()))
        .await
        .expect("send oversized peer binary");
    assert_ws_closed(&mut p_oversized).await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::Close { session: s_over }
    );

    // Host sends oversized (65540 B) binary frame -> host disconnected & attached peer disconnected
    let mut p_good = relay.connect().await;
    send_json(
        &mut p_good,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let _ = recv_server_frame(&mut host).await;
    assert_eq!(recv_server_frame(&mut p_good).await, ServerFrame::peer_ok());

    let mut oversized_host_frame = vec![0, 0, 0, 1];
    oversized_host_frame.extend(std::iter::repeat_n(0xaa, MAX_CIPHERTEXT_BYTES + 1));
    assert_eq!(oversized_host_frame.len(), MAX_HOST_BINARY_BYTES + 1);
    host.send(Message::Binary(oversized_host_frame.into()))
        .await
        .expect("send oversized host frame");
    assert_ws_closed(&mut host).await;
    assert_ws_closed(&mut p_good).await;

    // Host sends zero-session binary frame -> host disconnected cleanly
    let mut host_zero = register_host(&relay, &host_id('9'), vec!["status"]).await;
    host_zero
        .send(Message::Binary(vec![0, 0, 0, 0, 0xaa].into()))
        .await
        .expect("send zero-session host frame");
    assert_ws_closed(&mut host_zero).await;

    // Host sends 4-byte binary frame with empty ciphertext -> host disconnected cleanly
    let mut host_short = register_host(&relay, &host_id('e'), vec!["status"]).await;
    host_short
        .send(Message::Binary(vec![0, 0, 0, 1].into()))
        .await
        .expect("send 4B host frame");
    assert_ws_closed(&mut host_short).await;

    relay.shutdown().await;
}

#[tokio::test]
async fn slow_peer_evicted_without_blocking_host_or_healthy_peer() {
    let mut cfg = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg.outbound_queue_capacity = 4;
    let relay = TestRelay::start(cfg).await;
    let hid = host_id('5');
    let mut host = register_host(&relay, &hid, vec!["status"]).await;

    // Attach Slow Peer and read its initial relay.result, then STOP reading completely.
    let mut slow_peer = relay.connect().await;
    send_json(
        &mut slow_peer,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let slow_session = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected open for slow peer, got {other:?}"),
    };
    assert_eq!(
        recv_server_frame(&mut slow_peer).await,
        ServerFrame::peer_ok()
    );

    // Attach Healthy Peer
    let mut fast_peer = relay.connect().await;
    send_json(
        &mut fast_peer,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let fast_session = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected open for fast peer, got {other:?}"),
    };
    assert_eq!(
        recv_server_frame(&mut fast_peer).await,
        ServerFrame::peer_ok()
    );

    // Blast max-sized (65535 B) ciphertext frames to Slow Peer until its TCP buffer + bounded queue saturate.
    let chunk = vec![0x7f; MAX_CIPHERTEXT_BYTES];
    let slow_frame = encode_host_binary_frame(slow_session, &chunk).expect("encode slow frame");
    let mut slow_closed_received = false;

    for _ in 0..256 {
        host.send(Message::Binary(slow_frame.clone()))
            .await
            .expect("host send to slow peer");

        // Poll host socket non-blockingly for the eviction `relay.close` notification.
        if let Ok(Some(Ok(Message::Text(text)))) =
            tokio::time::timeout(Duration::from_millis(2), host.next()).await
            && let Ok(ServerFrame::Close { session }) = serde_json::from_str(text.as_str())
            && session == slow_session
        {
            slow_closed_received = true;
            break;
        }
    }

    if !slow_closed_received {
        assert_eq!(
            recv_server_frame(&mut host).await,
            ServerFrame::Close {
                session: slow_session
            }
        );
    }

    // Verify Healthy Peer was never blocked and receives frames cleanly.
    let healthy_payload = b"healthy-peer-unblocked".to_vec();
    host.send(Message::Binary(
        encode_host_binary_frame(fast_session, &healthy_payload).expect("encode healthy"),
    ))
    .await
    .expect("host send to fast peer");
    assert_eq!(recv_binary(&mut fast_peer).await, healthy_payload);

    drop(slow_peer);
    relay.shutdown().await;
}

#[tokio::test]
async fn watch_status_lifecycle_limit_and_restart_persistence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let status_file = dir.path().join("relay-status.json");

    let mut cfg1 = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg1.status_file = Some(status_file.clone());
    cfg1.max_watchers_per_host = 2;
    let relay1 = TestRelay::start(cfg1).await;

    let hid_sleep = host_id('a');
    let hid_exit = host_id('b');
    let hid_restart = host_id('c');
    let hid_crash_online = host_id('d');

    // Watcher 1 & 2 connect before host registers -> immediate offline(null) snapshot, NO relay.result
    let mut w1 = relay1.connect().await;
    send_json(
        &mut w1,
        &json!({"type": "relay.watch", "version": 1, "token": TEST_TOKEN, "hostId": hid_sleep}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut w1).await,
        ServerFrame::status(hid_sleep.clone(), HostState::Offline, None)
    );

    let mut w2 = relay1.connect().await;
    send_json(
        &mut w2,
        &json!({"type": "relay.watch", "version": 1, "token": TEST_TOKEN, "hostId": hid_sleep}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut w2).await,
        ServerFrame::status(hid_sleep.clone(), HostState::Offline, None)
    );

    // Watcher 3 exceeds quota -> busy
    let mut w3 = relay1.connect().await;
    send_json(
        &mut w3,
        &json!({"type": "relay.watch", "version": 1, "token": TEST_TOKEN, "hostId": hid_sleep}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut w3).await,
        ServerFrame::result_error(RelayResultStatus::Busy)
    );
    assert_ws_closed(&mut w3).await;

    // Host A comes online -> watchers notified with online + timestamp
    let mut host_a = register_host(&relay1, &hid_sleep, vec!["status"]).await;
    let sleep_ts = match recv_server_frame(&mut w1).await {
        ServerFrame::Status {
            host_id,
            state,
            last_online_at,
        } => {
            assert_eq!(host_id, hid_sleep);
            assert_eq!(state, HostState::Online);
            last_online_at.expect("online timestamp present")
        }
        other => panic!("expected online status, got {other:?}"),
    };
    let _ = recv_server_frame(&mut w2).await;

    // Attach peer to Host A
    let mut peer_a = relay1.connect().await;
    send_json(
        &mut peer_a,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid_sleep}),
    )
    .await;
    let _ = recv_server_frame(&mut host_a).await;
    assert_eq!(recv_server_frame(&mut peer_a).await, ServerFrame::peer_ok());

    // Host A declares `sleeping` -> kicks Peer A, broadcasts `sleeping`, rejects new peers with `offline`
    send_json(
        &mut host_a,
        &json!({"type": "relay.hostState", "state": "sleeping"}),
    )
    .await;
    assert_ws_closed(&mut peer_a).await;

    match recv_server_frame(&mut w1).await {
        ServerFrame::Status {
            host_id,
            state,
            last_online_at,
        } => {
            assert_eq!(host_id, hid_sleep);
            assert_eq!(state, HostState::Sleeping);
            assert!(last_online_at.expect("ts") >= sleep_ts);
        }
        other => panic!("expected sleeping status, got {other:?}"),
    }
    let _ = recv_server_frame(&mut w2).await;

    let mut late_peer = relay1.connect().await;
    send_json(
        &mut late_peer,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid_sleep}),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut late_peer).await,
        ServerFrame::result_error(RelayResultStatus::Offline)
    );
    assert_ws_closed(&mut late_peer).await;

    // Host A closes WS -> state MUST remain `sleeping` (must NOT emit `offline`)
    drop(host_a.close(None).await);
    assert!(
        tokio::time::timeout(Duration::from_millis(150), w1.next())
            .await
            .is_err(),
        "disconnect after explicit sleeping state must not overwrite with offline"
    );

    // Host B -> exited, Host C -> restarting, Host D -> stays online on disk (simulates crash)
    let mut host_b = register_host(&relay1, &hid_exit, vec!["status"]).await;
    send_json(
        &mut host_b,
        &json!({"type": "relay.hostState", "state": "exited"}),
    )
    .await;

    let mut host_c = register_host(&relay1, &hid_restart, vec!["status"]).await;
    send_json(
        &mut host_c,
        &json!({"type": "relay.hostState", "state": "restarting"}),
    )
    .await;

    let mut host_d = register_host(&relay1, &hid_crash_online, vec!["status"]).await;
    // Ping host_b, host_c, host_d to ensure their status writes have completed on disk.
    for h in [&mut host_b, &mut host_c, &mut host_d] {
        send_json(h, &json!({"type": "relay.ping"})).await;
        assert_eq!(recv_server_frame(h).await, ServerFrame::Pong);
    }

    // Verify the status file on disk currently records Host D as `online` before restart.
    let disk_snapshot: Value =
        serde_json::from_str(&std::fs::read_to_string(&status_file).expect("read status file"))
            .expect("parse status file");
    assert_eq!(disk_snapshot["hosts"][&hid_crash_online]["state"], "online");
    assert_eq!(disk_snapshot["hosts"][&hid_sleep]["state"], "sleeping");
    assert_eq!(disk_snapshot["hosts"][&hid_exit]["state"], "exited");
    assert_eq!(disk_snapshot["hosts"][&hid_restart]["state"], "restarting");

    // Start Relay 2 reading the SAME status file (simulating crash recovery without clean shutdown of Relay 1).
    let mut cfg2 = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg2.status_file = Some(status_file);
    let relay2 = TestRelay::start(cfg2).await;

    for (hid, expected_state) in [
        (&hid_sleep, HostState::Sleeping),
        (&hid_exit, HostState::Exited),
        (&hid_restart, HostState::Restarting),
        (&hid_crash_online, HostState::Offline),
    ] {
        let mut watcher = relay2.connect().await;
        send_json(
            &mut watcher,
            &json!({"type": "relay.watch", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
        )
        .await;
        match recv_server_frame(&mut watcher).await {
            ServerFrame::Status {
                host_id,
                state,
                last_online_at,
            } => {
                assert_eq!(&host_id, hid);
                assert_eq!(state, expected_state);
                assert!(
                    last_online_at.is_some(),
                    "lastOnlineAt must be preserved across restart for {hid}"
                );
            }
            other => panic!("expected status frame on relay2, got {other:?}"),
        }
    }

    relay2.shutdown().await;
    relay1.shutdown().await;
}

#[tokio::test]
async fn apns_extension_slot_returns_structured_disabled_status() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;
    let hid = host_id('6');

    let mut host = relay.connect().await;
    send_json(
        &mut host,
        &json!({
            "type": "relay.host",
            "version": 1,
            "token": TEST_TOKEN,
            "hostId": hid,
            "capabilities": ["status", "apns"]
        }),
    )
    .await;

    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::host_ok(
            DEFAULT_HEARTBEAT_SECONDS,
            vec![CAPABILITY_STATUS.to_owned()],
            RelayExtensions {
                apns: Some(ApnsExtensionDescriptor {
                    enabled: false,
                    challenge: None,
                    environments: Vec::new(),
                }),
            },
        )
    );

    // Sending relay.push while APNs is disabled returns structured disabled response
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-req-42",
            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "proof": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "target": {"deviceId": host_id('f'), "environment": "sandbox"},
            "notification": {"kind": "wake"}
        }),
    )
    .await;

    match recv_server_frame(&mut host).await {
        ServerFrame::PushResult {
            request_id,
            status,
            message,
        } => {
            assert_eq!(request_id.as_deref(), Some("push-req-42"));
            assert_eq!(status, ApnsPushStatus::Disabled);
            assert!(message.is_some());
        }
        other => panic!("expected relay.pushResult(disabled), got {other:?}"),
    }

    // Unknown forward-compatible extension frames are ignored without disconnecting host
    send_json(
        &mut host,
        &json!({"type": "relay.futureExtension", "version": 1}),
    )
    .await;
    send_json(&mut host, &json!({"type": "relay.ping"})).await;
    assert_eq!(recv_server_frame(&mut host).await, ServerFrame::Pong);

    relay.shutdown().await;
}

#[tokio::test]
async fn heartbeat_timeout_and_graceful_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let status_file = dir.path().join("graceful-status.json");

    let mut cfg = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg.status_file = Some(status_file.clone());
    cfg.heartbeat_interval = Duration::from_millis(150);
    cfg.heartbeat_timeout = cfg.heartbeat_interval * 2;
    let relay = TestRelay::start(cfg).await;

    // Part 1: Heartbeat timeout closes an unresponsive host at ~2x interval (not 3x)
    let hid_stale = host_id('7');
    let mut watcher = relay.connect().await;
    send_json(
        &mut watcher,
        &json!({"type": "relay.watch", "version": 1, "token": TEST_TOKEN, "hostId": hid_stale}),
    )
    .await;
    let _ = recv_server_frame(&mut watcher).await; // initial offline

    // Register host and then DO NOT poll `stale_host`, so it never responds to WS Pings.
    let started = tokio::time::Instant::now();
    let stale_host = register_host(&relay, &hid_stale, vec!["status"]).await;
    assert!(matches!(
        recv_server_frame(&mut watcher).await,
        ServerFrame::Status {
            state: HostState::Online,
            ..
        }
    ));

    // Must time out at ~2x heartbeat (300ms) rather than degrading to 3x (450ms).
    assert!(matches!(
        recv_server_frame(&mut watcher).await,
        ServerFrame::Status {
            state: HostState::Offline,
            last_online_at: Some(_),
            ..
        }
    ));
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(260) && elapsed < Duration::from_millis(430),
        "expected heartbeat timeout near 2x interval (300ms), got {elapsed:?}"
    );
    drop(stale_host);

    // Part 2: Graceful shutdown closes active host + peer and flushes status file cleanly
    let hid_active = host_id('8');
    let mut active_host = register_host(&relay, &hid_active, vec!["status"]).await;
    let mut active_peer = relay.connect().await;
    send_json(
        &mut active_peer,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid_active}),
    )
    .await;
    let _ = recv_server_frame(&mut active_host).await;
    assert_eq!(
        recv_server_frame(&mut active_peer).await,
        ServerFrame::peer_ok()
    );

    relay.shutdown().await;

    assert_ws_closed(&mut active_host).await;
    assert_ws_closed(&mut active_peer).await;

    let persisted: Value = serde_json::from_str(
        &std::fs::read_to_string(&status_file).expect("read persisted status file"),
    )
    .expect("parse persisted json");
    assert_eq!(persisted["hosts"][&hid_active]["state"], "offline");
    assert!(persisted["hosts"][&hid_active]["lastOnlineAt"].is_i64());
}

#[tokio::test]
async fn stalled_peer_protocol_violation_exits_promptly_without_writer_hang() {
    let mut cfg = RelayConfig::for_testing(Some(TEST_TOKEN));
    cfg.outbound_queue_capacity = 64;
    let relay = TestRelay::start(cfg).await;
    let hid = host_id('9');
    let mut host = register_host(&relay, &hid, vec!["status"]).await;

    let mut peer = relay.connect().await;
    send_json(
        &mut peer,
        &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
    )
    .await;
    let session = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected relay.open, got {other:?}"),
    };
    assert_eq!(recv_server_frame(&mut peer).await, ServerFrame::peer_ok());

    // Fill the peer's outbound socket buffer without reading on the peer side.
    let chunk = vec![0x5a; MAX_CIPHERTEXT_BYTES];
    let framed = encode_host_binary_frame(session, &chunk).expect("encode frame");
    for _ in 0..16 {
        host.send(Message::Binary(framed.clone()))
            .await
            .expect("host burst");
    }

    // Peer sends an unexpected post-init text frame while its read side is stalled.
    peer.send(Message::Text("unexpected-post-init-text".into()))
        .await
        .expect("send unexpected text");

    // Relay must cancel the blocked writer task and notify host `relay.close` promptly.
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::Close { session }
    );

    drop(peer);
    relay.shutdown().await;
}

#[tokio::test]
async fn host_final_binary_frame_is_flushed_before_relay_close() {
    let relay = TestRelay::start(RelayConfig::for_testing(Some(TEST_TOKEN))).await;
    let hid = host_id('f');
    let mut host = register_host(&relay, &hid, vec!["status"]).await;

    // Repeat across multiple rapid sessions to catch any `biased; wait_cancel` race where
    // a host sends a terminal encrypted frame (such as `device.revoked` or `device.rejected`)
    // immediately followed by `relay.close`.
    for attempt in 0u8..10 {
        let mut peer = relay.connect().await;
        send_json(
            &mut peer,
            &json!({"type": "relay.peer", "version": 1, "token": TEST_TOKEN, "hostId": hid}),
        )
        .await;
        let session = match recv_server_frame(&mut host).await {
            ServerFrame::Open { session } => session,
            other => panic!("expected relay.open on attempt {attempt}, got {other:?}"),
        };
        assert_eq!(recv_server_frame(&mut peer).await, ServerFrame::peer_ok());

        let final_payload = vec![0xde, 0xad, 0xbe, 0xef, attempt];
        let framed = encode_host_binary_frame(session, &final_payload).expect("encode frame");
        host.send(Message::Binary(framed))
            .await
            .expect("send terminal binary frame");
        send_json(
            &mut host,
            &json!({"type": "relay.close", "session": session}),
        )
        .await;

        let bytes = recv_binary(&mut peer).await;
        assert_eq!(
            bytes.as_slice(),
            final_payload.as_slice(),
            "attempt {attempt}: peer received wrong terminal payload"
        );
        assert_ws_closed(&mut peer).await;
    }

    relay.shutdown().await;
}
