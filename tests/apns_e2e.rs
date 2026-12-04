#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, StreamExt};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use pigcode_relay::apns::{APNS_RATE_LIMIT_MAX_PUSHES, LiveApnsProvider};
use pigcode_relay::config::{ApnsConfig, RelayConfig, TokenVerifier};
use pigcode_relay::protocol::{
    ApnsEnvironment, ApnsExtensionDescriptor, ApnsPushStatus, CAPABILITY_APNS, CAPABILITY_STATUS,
    DEFAULT_CONTROL_TIMEOUT_SECONDS, DEFAULT_HEARTBEAT_SECONDS, DEFAULT_MAX_PEERS_PER_HOST,
    DEFAULT_MAX_WATCHERS_PER_HOST, DEFAULT_OUTBOUND_QUEUE_CAPACITY, PROTOCOL_VERSION,
    RelayExtensions, RelayResultStatus, ServerFrame, encode_host_binary_frame,
};
use pigcode_relay::state::RelayState;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type WsClient = WebSocketStream<MaybeTlsStream<TcpStream>>;

const TEST_TOKEN: &str = "pigcode-relay-apns-test-token-v1";
const TEST_KEY_ID: &str = "KEY1234567";
const TEST_TEAM_ID: &str = "TEAM987654";
const TEST_BUNDLE_ID: &str = "com.pigcode.mobile";

#[derive(Debug, Clone)]
struct RecordedApnsRequest {
    device_token: String,
    headers: HashMap<String, String>,
    body: Value,
}

#[derive(Clone)]
struct MockApnsGate {
    entered_count: Arc<AtomicUsize>,
    entered_notify: Arc<Notify>,
    release_rx: watch::Receiver<bool>,
}

#[derive(Clone)]
struct MockApnsResponse {
    status: StatusCode,
    body: String,
    gate: Option<MockApnsGate>,
}

impl MockApnsResponse {
    fn ok() -> Self {
        Self {
            status: StatusCode::OK,
            body: String::new(),
            gate: None,
        }
    }

    fn ok_gated(gate: MockApnsGate) -> Self {
        Self {
            status: StatusCode::OK,
            body: String::new(),
            gate: Some(gate),
        }
    }

    fn error(status: StatusCode, reason: &str) -> Self {
        Self {
            status,
            body: json!({ "reason": reason }).to_string(),
            gate: None,
        }
    }
}

#[derive(Default)]
struct MockApnsState {
    recorded: Mutex<Vec<RecordedApnsRequest>>,
    responses: Mutex<VecDeque<MockApnsResponse>>,
}

impl MockApnsState {
    fn push_response(&self, resp: MockApnsResponse) {
        self.responses
            .lock()
            .expect("lock mock responses")
            .push_back(resp);
    }

    fn recorded(&self) -> Vec<RecordedApnsRequest> {
        self.recorded.lock().expect("lock recorded").clone()
    }
}

struct MockApnsServer {
    addr: SocketAddr,
    state: Arc<MockApnsState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl MockApnsServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock APNs listener");
        let addr = listener.local_addr().expect("mock APNs addr");
        let state = Arc::new(MockApnsState::default());
        let app = Router::new()
            .route("/3/device/{token}", post(mock_apns_handler))
            .with_state(Arc::clone(&state));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    drop(shutdown_rx.await);
                })
                .await
                .expect("serve mock APNs");
        });

        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(()).ok();
        }
        if let Some(handle) = self.handle.take() {
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .expect("mock APNs shutdown timeout")
                .expect("mock APNs task join");
        }
    }
}

impl Drop for MockApnsServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(()).ok();
        }
    }
}

async fn mock_apns_handler(
    Path(token): Path<String>,
    State(state): State<Arc<MockApnsState>>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> impl IntoResponse {
    let header_map = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_ascii_lowercase(), val.to_owned()))
        })
        .collect::<HashMap<_, _>>();

    state
        .recorded
        .lock()
        .expect("lock recorded")
        .push(RecordedApnsRequest {
            device_token: token,
            headers: header_map,
            body,
        });

    let mut next = state
        .responses
        .lock()
        .expect("lock responses")
        .pop_front()
        .unwrap_or_else(MockApnsResponse::ok);

    if let Some(mut gate) = next.gate.take() {
        gate.entered_count.fetch_add(1, Ordering::SeqCst);
        gate.entered_notify.notify_waiters();
        let _ = gate.release_rx.wait_for(|released| *released).await.ok();
    }

    (next.status, next.body)
}

struct TestRelay {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_handle: Option<JoinHandle<()>>,
}

impl TestRelay {
    async fn start_with_apns(apns: Option<Arc<LiveApnsProvider>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind relay listener");
        let addr = listener.local_addr().expect("relay addr");
        let config = test_relay_config(addr, None);
        let state = match apns {
            Some(provider) => RelayState::with_apns(config, provider).expect("relay state"),
            None => RelayState::new(config).expect("relay state"),
        };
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

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(()).ok();
        }
        if let Some(handle) = self.server_handle.take() {
            tokio::time::timeout(Duration::from_secs(5), handle)
                .await
                .expect("relay shutdown timeout")
                .expect("relay task join");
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

fn test_relay_config(listen_addr: SocketAddr, apns: Option<ApnsConfig>) -> RelayConfig {
    RelayConfig {
        listen_addr,
        token_verifier: TokenVerifier::new(Some(TEST_TOKEN)),
        tls: None,
        apns,
        status_file: None,
        heartbeat_interval: Duration::from_secs(DEFAULT_HEARTBEAT_SECONDS),
        heartbeat_timeout: Duration::from_secs(DEFAULT_HEARTBEAT_SECONDS * 2),
        heartbeat_seconds: DEFAULT_HEARTBEAT_SECONDS,
        control_timeout: Duration::from_secs(DEFAULT_CONTROL_TIMEOUT_SECONDS),
        max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
        max_watchers_per_host: DEFAULT_MAX_WATCHERS_PER_HOST,
        outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAPACITY,
    }
}

fn generate_ephemeral_p8() -> (SigningKey, String, NamedTempFile) {
    let sk = SigningKey::from_slice(&[0x37; 32]).expect("ephemeral P-256 signing key");
    let pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode PKCS#8 PEM")
        .to_string();
    let mut file = NamedTempFile::new().expect("create temp p8 file");
    std::io::Write::write_all(&mut file, pem.as_bytes()).expect("write p8 pem");
    (sk, pem, file)
}

fn host_id(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn device_token(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

async fn send_json(ws: &mut WsClient, value: &Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .expect("send text frame");
}

async fn recv_server_frame(ws: &mut WsClient) -> ServerFrame {
    let text = tokio::time::timeout(Duration::from_secs(5), async {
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
    .expect("timed out waiting for server frame");

    serde_json::from_str(text.as_str()).expect("deserialize ServerFrame")
}

async fn register_host(
    relay_url: &str,
    id: &str,
    capabilities: &[&str],
) -> (WsClient, ServerFrame) {
    let (mut ws, _resp) = connect_async(relay_url)
        .await
        .expect("connect host websocket");
    send_json(
        &mut ws,
        &json!({
            "type": "relay.host",
            "version": PROTOCOL_VERSION,
            "token": TEST_TOKEN,
            "hostId": id,
            "capabilities": capabilities,
        }),
    )
    .await;
    let frame = recv_server_frame(&mut ws).await;
    (ws, frame)
}

fn verify_es256_bearer_jwt(auth_header: &str, signing_key: &SigningKey) -> String {
    let token = auth_header
        .strip_prefix("bearer ")
        .expect("authorization header must use lowercase 'bearer <jwt>'");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated segments");

    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("decode JWT header"))
            .expect("parse JWT header JSON");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], TEST_KEY_ID);

    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("decode JWT claims"))
            .expect("parse JWT claims JSON");
    assert_eq!(claims["iss"], TEST_TEAM_ID);
    assert!(
        claims["iat"]
            .as_u64()
            .is_some_and(|iat| iat > 1_700_000_000),
        "iat must be a valid recent unix timestamp"
    );

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .expect("decode JWT signature");
    assert_eq!(
        sig_bytes.len(),
        64,
        "ES256 JWT signature must be 64-byte IEEE P1363 r||s"
    );
    let sig = Signature::from_slice(&sig_bytes).expect("parse P1363 signature");
    let vk = VerifyingKey::from(signing_key);
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify(signing_input.as_bytes(), &sig)
        .expect("ES256 JWT signature must verify with .p8 public key");

    token.to_owned()
}

#[tokio::test]
async fn host_capability_negotiation_reports_enabled_and_disabled_apns() {
    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox],
            Some(mock_apns.base_url()),
        )
        .expect("build live APNs provider"),
    );

    let live_relay = TestRelay::start_with_apns(Some(provider)).await;

    // Host requesting `apns` gets `["status", "apns"]` and live `extensions.apns`.
    let (_host_a, reg_a) = register_host(
        &live_relay.ws_url(),
        &host_id('a'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;
    assert_eq!(
        reg_a,
        ServerFrame::Result {
            version: PROTOCOL_VERSION,
            status: RelayResultStatus::Ok,
            heartbeat_seconds: Some(DEFAULT_HEARTBEAT_SECONDS),
            capabilities: Some(vec![
                CAPABILITY_STATUS.to_owned(),
                CAPABILITY_APNS.to_owned()
            ]),
            extensions: Some(RelayExtensions {
                apns: Some(ApnsExtensionDescriptor {
                    enabled: true,
                    challenge: None,
                    environments: vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox],
                }),
            }),
        }
    );

    // Host not requesting `apns` still sees relay's advertised capabilities without unsolicited APNs descriptor.
    let (_host_b, reg_b) =
        register_host(&live_relay.ws_url(), &host_id('b'), &[CAPABILITY_STATUS]).await;
    assert_eq!(
        reg_b,
        ServerFrame::Result {
            version: PROTOCOL_VERSION,
            status: RelayResultStatus::Ok,
            heartbeat_seconds: Some(DEFAULT_HEARTBEAT_SECONDS),
            capabilities: Some(vec![
                CAPABILITY_STATUS.to_owned(),
                CAPABILITY_APNS.to_owned()
            ]),
            extensions: Some(RelayExtensions { apns: None }),
        }
    );

    live_relay.shutdown().await;

    // Disabled relay advertises only `["status"]` and returns `enabled: false` when host requests `apns`.
    let disabled_relay = TestRelay::start_with_apns(None).await;
    let (_host_c, reg_c) = register_host(
        &disabled_relay.ws_url(),
        &host_id('c'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;
    assert_eq!(
        reg_c,
        ServerFrame::Result {
            version: PROTOCOL_VERSION,
            status: RelayResultStatus::Ok,
            heartbeat_seconds: Some(DEFAULT_HEARTBEAT_SECONDS),
            capabilities: Some(vec![CAPABILITY_STATUS.to_owned()]),
            extensions: Some(RelayExtensions {
                apns: Some(ApnsExtensionDescriptor {
                    enabled: false,
                    challenge: None,
                    environments: Vec::new(),
                }),
            }),
        }
    );

    disabled_relay.shutdown().await;
    mock_apns.shutdown().await;
}

#[tokio::test]
async fn serve_boots_from_p8_file_and_delivers_verified_es256_pushes() {
    let mock_apns = MockApnsServer::start().await;
    let (sk, _pem, p8_file) = generate_ephemeral_p8();

    // Reserve a free loopback port, then hand it to `pigcode_relay::serve` so we exercise the
    // full `RelayConfig.apns` -> `LiveApnsProvider::from_config` boot path end-to-end.
    let probe = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("reserve loopback port");
    let listen_addr = probe.local_addr().expect("reserved addr");
    drop(probe);

    let config = test_relay_config(
        listen_addr,
        Some(ApnsConfig {
            key_path: p8_file.path().to_path_buf(),
            key_id: TEST_KEY_ID.to_owned(),
            team_id: TEST_TEAM_ID.to_owned(),
            bundle_id: TEST_BUNDLE_ID.to_owned(),
            environments: vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox],
            endpoint_override: Some(mock_apns.base_url()),
        }),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(async move {
        pigcode_relay::serve(config, async move {
            drop(shutdown_rx.await);
        })
        .await
        .expect("serve relay with APNs config");
    });

    // Wait briefly until the listener accepts connections.
    let ws_url = format!("ws://{listen_addr}/ws/v1/connect");
    let mut connected_ws = None;
    for _ in 0..40 {
        if let Ok((ws, _)) = connect_async(&ws_url).await {
            connected_ws = Some(ws);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut host = connected_ws.expect("connect to relay started via serve()");

    let hid = host_id('1');
    send_json(
        &mut host,
        &json!({
            "type": "relay.host",
            "version": PROTOCOL_VERSION,
            "token": TEST_TOKEN,
            "hostId": hid,
            "capabilities": [CAPABILITY_STATUS, CAPABILITY_APNS],
        }),
    )
    .await;
    let reg = recv_server_frame(&mut host).await;
    assert!(matches!(
        reg,
        ServerFrame::Result {
            status: RelayResultStatus::Ok,
            extensions: Some(RelayExtensions {
                apns: Some(ApnsExtensionDescriptor { enabled: true, .. }),
            }),
            ..
        }
    ));

    let token_a = device_token('a');
    // 1. approval_required -> priority 10, default bundle_id, direct collapse-id.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-approval",
            "target": {
                "deviceToken": token_a,
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "需要确认",
                "body": "请求执行 cargo test",
                "hostId": hid,
                "threadId": "thread-42",
                "runId": "run-7",
                "requestId": "apr-9",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("push-approval".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );

    // 2. question_required -> priority 10.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-question",
            "target": {
                "deviceToken": token_a,
                "environment": "sandbox",
            },
            "notification": {
                "event": "question_required",
                "title": "Agent 提问",
                "body": "请选择部署目标",
                "threadId": "thread-42",
                "requestId": "q-11",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("push-question".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );

    // 3. run_completed -> priority 5, custom bundleId, long threadId hashed for apns-collapse-id.
    let long_thread_id = "t".repeat(80);
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-done",
            "target": {
                "deviceToken": token_a,
                "environment": "production",
                "bundleId": "com.pigcode.mobile.dev",
            },
            "notification": {
                "event": "run_completed",
                "title": "运行完成",
                "body": "已修复 3 个测试",
                "threadId": long_thread_id,
                "runId": "run-8",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("push-done".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );

    // 4. run_failed -> priority 5, no threadId -> no apns-collapse-id header.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-failed",
            "target": {
                "deviceToken": token_a,
                "environment": "production",
            },
            "notification": {
                "event": "run_failed",
                "title": "运行失败",
                "body": "命令退出码 1",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("push-failed".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );

    let recorded = mock_apns.state.recorded();
    assert_eq!(recorded.len(), 4);

    // Verify request #1 in full detail.
    let r0 = &recorded[0];
    assert_eq!(r0.device_token, token_a);
    let jwt0 = verify_es256_bearer_jwt(
        r0.headers
            .get("authorization")
            .expect("authorization header"),
        &sk,
    );
    assert_eq!(
        r0.headers.get("apns-topic").map(String::as_str),
        Some(TEST_BUNDLE_ID)
    );
    assert_eq!(
        r0.headers.get("apns-push-type").map(String::as_str),
        Some("alert")
    );
    assert_eq!(
        r0.headers.get("apns-priority").map(String::as_str),
        Some("10")
    );
    assert_eq!(
        r0.headers.get("apns-collapse-id").map(String::as_str),
        Some("thread-42")
    );
    assert_eq!(
        r0.body,
        json!({
            "aps": {
                "alert": {
                    "title": "需要确认",
                    "body": "请求执行 cargo test",
                },
                "sound": "default",
            },
            "pigcode": {
                "event": "approval_required",
                "hostId": hid,
                "threadId": "thread-42",
                "runId": "run-7",
                "requestId": "apr-9",
            },
        })
    );

    // Verify request #2 reused cached JWT and has priority 10.
    let r1 = &recorded[1];
    let jwt1 = verify_es256_bearer_jwt(
        r1.headers
            .get("authorization")
            .expect("authorization header"),
        &sk,
    );
    assert_eq!(jwt0, jwt1, "ES256 JWT should be cached across pushes");
    assert_eq!(
        r1.headers.get("apns-priority").map(String::as_str),
        Some("10")
    );
    assert_eq!(r1.body["pigcode"]["hostId"], hid);

    // Verify request #3 custom topic, priority 5, and hashed collapse-id.
    let r2 = &recorded[2];
    assert_eq!(
        r2.headers.get("apns-topic").map(String::as_str),
        Some("com.pigcode.mobile.dev")
    );
    assert_eq!(
        r2.headers.get("apns-priority").map(String::as_str),
        Some("5")
    );
    let expected_collapse_hash = hex::encode(Sha256::digest(long_thread_id.as_bytes()));
    assert_eq!(
        r2.headers.get("apns-collapse-id").map(String::as_str),
        Some(expected_collapse_hash.as_str())
    );
    assert_eq!(r2.body["pigcode"]["threadId"], long_thread_id);

    // Verify request #4 priority 5 and omitted collapse-id.
    let r3 = &recorded[3];
    assert_eq!(
        r3.headers.get("apns-priority").map(String::as_str),
        Some("5")
    );
    assert!(!r3.headers.contains_key("apns-collapse-id"));
    assert!(r3.body["pigcode"].get("threadId").is_none());

    let _ = shutdown_tx.send(()).ok();
    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("serve() shutdown timeout")
        .expect("serve() task join");
    mock_apns.shutdown().await;
}

#[tokio::test]
async fn apns_permanent_invalid_token_responses_emit_push_result_and_push_invalid() {
    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox],
            Some(mock_apns.base_url()),
        )
        .expect("build provider"),
    );
    let relay = TestRelay::start_with_apns(Some(provider)).await;
    let (mut host, _reg) = register_host(
        &relay.ws_url(),
        &host_id('2'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;

    let cases = [
        (
            "req-410",
            device_token('b'),
            StatusCode::GONE,
            "Unregistered",
        ),
        (
            "req-400-bad",
            device_token('c'),
            StatusCode::BAD_REQUEST,
            "BadDeviceToken",
        ),
        (
            "req-400-topic",
            device_token('d'),
            StatusCode::BAD_REQUEST,
            "DeviceTokenNotForTopic",
        ),
    ];

    for (req_id, tok, status, reason) in cases {
        mock_apns
            .state
            .push_response(MockApnsResponse::error(status, reason));
        send_json(
            &mut host,
            &json!({
                "type": "relay.push",
                "requestId": req_id,
                "target": {
                    "deviceToken": tok,
                    "environment": "production",
                },
                "notification": {
                    "event": "run_completed",
                    "title": "Done",
                    "body": "Run finished",
                },
            }),
        )
        .await;

        let first = recv_server_frame(&mut host).await;
        match first {
            ServerFrame::PushResult {
                request_id,
                status: push_status,
                message,
            } => {
                assert_eq!(request_id.as_deref(), Some(req_id));
                assert_eq!(push_status, ApnsPushStatus::Rejected);
                assert!(
                    message.as_deref().is_some_and(|m| m.contains(reason)),
                    "expected reason '{reason}' in message: {message:?}"
                );
            }
            other => panic!("expected PushResult first, got: {other:?}"),
        }

        let second = recv_server_frame(&mut host).await;
        assert_eq!(
            second,
            ServerFrame::PushInvalid {
                device_token: Some(tok),
                reason: Some(reason.to_owned()),
            }
        );
    }

    relay.shutdown().await;
    mock_apns.shutdown().await;
}

#[tokio::test]
async fn apns_transient_errors_and_invalid_requests_never_emit_push_invalid() {
    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production],
            Some(mock_apns.base_url()),
        )
        .expect("build provider"),
    );
    let relay = TestRelay::start_with_apns(Some(provider)).await;
    let (mut host, _reg) = register_host(
        &relay.ws_url(),
        &host_id('3'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;

    // 1. Transient 503 ServiceUnavailable.
    mock_apns.state.push_response(MockApnsResponse::error(
        StatusCode::SERVICE_UNAVAILABLE,
        "ServiceUnavailable",
    ));
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "req-503",
            "target": {
                "deviceToken": device_token('e'),
                "environment": "production",
            },
            "notification": {
                "event": "run_completed",
                "title": "Done",
                "body": "Body",
            },
        }),
    )
    .await;
    let f1 = recv_server_frame(&mut host).await;
    assert!(matches!(
        f1,
        ServerFrame::PushResult {
            request_id: Some(ref id),
            status: ApnsPushStatus::Rejected,
            message: Some(ref m),
        } if id == "req-503" && m.contains("503") && m.contains("ServiceUnavailable")
    ));
    // Ping immediately to assert no trailing PushInvalid frame was queued.
    send_json(&mut host, &json!({ "type": "relay.ping" })).await;
    assert_eq!(recv_server_frame(&mut host).await, ServerFrame::Pong);

    // 2. Non-token 400 PayloadTooLarge.
    mock_apns.state.push_response(MockApnsResponse::error(
        StatusCode::BAD_REQUEST,
        "PayloadTooLarge",
    ));
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "req-400-other",
            "target": {
                "deviceToken": device_token('e'),
                "environment": "production",
            },
            "notification": {
                "event": "run_completed",
                "title": "Done",
                "body": "Body",
            },
        }),
    )
    .await;
    let f2 = recv_server_frame(&mut host).await;
    assert!(matches!(
        f2,
        ServerFrame::PushResult {
            request_id: Some(ref id),
            status: ApnsPushStatus::Rejected,
            ..
        } if id == "req-400-other"
    ));
    send_json(&mut host, &json!({ "type": "relay.ping" })).await;
    assert_eq!(recv_server_frame(&mut host).await, ServerFrame::Pong);

    assert_eq!(mock_apns.state.recorded().len(), 2);

    // 3. Malformed deviceToken -> rejected locally without calling APNs or emitting PushInvalid.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "req-bad-token",
            "target": {
                "deviceToken": "zzzz-not-hex",
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "Need approval",
                "body": "Approve command",
            },
        }),
    )
    .await;
    let f3 = recv_server_frame(&mut host).await;
    assert!(matches!(
        f3,
        ServerFrame::PushResult {
            request_id: Some(ref id),
            status: ApnsPushStatus::Rejected,
            ..
        } if id == "req-bad-token"
    ));

    // 4. Mismatched notification.hostId -> rejected locally without calling APNs.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "req-spoof-host",
            "target": {
                "deviceToken": device_token('e'),
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "Need approval",
                "body": "Approve command",
                "hostId": host_id('9'),
            },
        }),
    )
    .await;
    let f4 = recv_server_frame(&mut host).await;
    assert!(matches!(
        f4,
        ServerFrame::PushResult {
            request_id: Some(ref id),
            status: ApnsPushStatus::Rejected,
            message: Some(ref m),
        } if id == "req-spoof-host" && m.contains("hostId")
    ));

    send_json(&mut host, &json!({ "type": "relay.ping" })).await;
    assert_eq!(recv_server_frame(&mut host).await, ServerFrame::Pong);
    assert_eq!(
        mock_apns.state.recorded().len(),
        2,
        "validation failures must not hit upstream APNs"
    );

    relay.shutdown().await;
    mock_apns.shutdown().await;
}

#[tokio::test]
async fn apns_per_host_rate_limit_rejects_excess_and_isolates_other_hosts() {
    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox],
            Some(mock_apns.base_url()),
        )
        .expect("build provider"),
    );
    let relay = TestRelay::start_with_apns(Some(provider)).await;

    let (mut host_a, _reg_a) = register_host(
        &relay.ws_url(),
        &host_id('4'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;
    let (mut host_b, _reg_b) = register_host(
        &relay.ws_url(),
        &host_id('5'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;

    // First 30 pushes on Host A succeed.
    for idx in 0..APNS_RATE_LIMIT_MAX_PUSHES {
        let req_id = format!("a-{idx}");
        send_json(
            &mut host_a,
            &json!({
                "type": "relay.push",
                "requestId": req_id,
                "target": {
                    "deviceToken": device_token('f'),
                    "environment": "production",
                },
                "notification": {
                    "event": "run_completed",
                    "title": "Done",
                    "body": "Completed",
                },
            }),
        )
        .await;
        assert_eq!(
            recv_server_frame(&mut host_a).await,
            ServerFrame::PushResult {
                request_id: Some(req_id),
                status: ApnsPushStatus::Accepted,
                message: None,
            }
        );
    }

    // 31st push on Host A is rate-limited locally without hitting APNs or emitting PushInvalid.
    send_json(
        &mut host_a,
        &json!({
            "type": "relay.push",
            "requestId": "a-over-limit",
            "target": {
                "deviceToken": device_token('f'),
                "environment": "production",
            },
            "notification": {
                "event": "run_completed",
                "title": "Done",
                "body": "Completed",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host_a).await,
        ServerFrame::PushResult {
            request_id: Some("a-over-limit".to_owned()),
            status: ApnsPushStatus::Rejected,
            message: Some("rate limited".to_owned()),
        }
    );
    send_json(&mut host_a, &json!({ "type": "relay.ping" })).await;
    assert_eq!(recv_server_frame(&mut host_a).await, ServerFrame::Pong);
    assert_eq!(mock_apns.state.recorded().len(), APNS_RATE_LIMIT_MAX_PUSHES);

    // Host B has an independent rate-limit bucket and still succeeds immediately.
    send_json(
        &mut host_b,
        &json!({
            "type": "relay.push",
            "requestId": "b-0",
            "target": {
                "deviceToken": device_token('f'),
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "Approve",
                "body": "Need confirmation",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host_b).await,
        ServerFrame::PushResult {
            request_id: Some("b-0".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );
    assert_eq!(
        mock_apns.state.recorded().len(),
        APNS_RATE_LIMIT_MAX_PUSHES + 1
    );

    // Sanity check unused import avoidance: SocketAddr::new loopback helper check.
    assert_eq!(
        relay.addr.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "relay must bind loopback"
    );

    relay.shutdown().await;
    mock_apns.shutdown().await;
}

async fn recv_binary(ws: &mut WsClient) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), async {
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

async fn wait_for_gate_count(counter: &AtomicUsize, notify: &Notify, target: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while counter.load(Ordering::SeqCst) < target {
            notify.notified().await;
        }
    })
    .await
    .expect("timed out waiting for mock APNs gate count");
}

#[tokio::test]
async fn slow_apns_push_does_not_block_heartbeat_or_peer_blind_forwarding() {
    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production],
            Some(mock_apns.base_url()),
        )
        .expect("build provider"),
    );
    let relay = TestRelay::start_with_apns(Some(provider)).await;

    let hid = host_id('6');
    let (mut host, _reg) =
        register_host(&relay.ws_url(), &hid, &[CAPABILITY_STATUS, CAPABILITY_APNS]).await;

    // Attach a peer to the same host so we can verify bidirectional binary forwarding.
    let (mut peer, _resp) = connect_async(relay.ws_url())
        .await
        .expect("connect peer websocket");
    send_json(
        &mut peer,
        &json!({
            "type": "relay.peer",
            "version": PROTOCOL_VERSION,
            "token": TEST_TOKEN,
            "hostId": hid,
        }),
    )
    .await;
    assert_eq!(recv_server_frame(&mut peer).await, ServerFrame::peer_ok());
    let session = match recv_server_frame(&mut host).await {
        ServerFrame::Open { session } => session,
        other => panic!("expected relay.open for attached peer, got: {other:?}"),
    };

    // Hold the APNs mock response behind a barrier.
    let entered_count = Arc::new(AtomicUsize::new(0));
    let entered_notify = Arc::new(Notify::new());
    let (release_tx, release_rx) = watch::channel(false);
    mock_apns
        .state
        .push_response(MockApnsResponse::ok_gated(MockApnsGate {
            entered_count: Arc::clone(&entered_count),
            entered_notify: Arc::clone(&entered_notify),
            release_rx,
        }));

    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-slow",
            "target": {
                "deviceToken": device_token('6'),
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "Slow APNs",
                "body": "Waiting on upstream",
            },
        }),
    )
    .await;

    // Confirm the APNs HTTP request is actively in-flight and blocked on the barrier.
    wait_for_gate_count(&entered_count, &entered_notify, 1).await;

    // 1. Heartbeat ping/pong must succeed immediately while APNs is stalled.
    send_json(&mut host, &json!({ "type": "relay.ping" })).await;
    assert_eq!(recv_server_frame(&mut host).await, ServerFrame::Pong);

    // 2. Host -> Peer blind binary forwarding must succeed immediately while APNs is stalled.
    let host_to_peer_ct = b"encrypted-host-to-peer-frame".to_vec();
    let framed =
        encode_host_binary_frame(session, &host_to_peer_ct).expect("encode host binary frame");
    host.send(Message::Binary(framed))
        .await
        .expect("send host binary frame");
    assert_eq!(recv_binary(&mut peer).await, host_to_peer_ct);

    // 3. Peer -> Host blind binary forwarding must succeed immediately while APNs is stalled.
    let peer_to_host_ct = b"encrypted-peer-to-host-frame".to_vec();
    peer.send(Message::Binary(peer_to_host_ct.clone().into()))
        .await
        .expect("send peer binary frame");
    assert_eq!(
        recv_binary(&mut host).await,
        encode_host_binary_frame(session, &peer_to_host_ct).expect("encode expected frame")
    );

    // 4. Release the APNs barrier and confirm PushResult arrives cleanly.
    let _ = release_tx.send_replace(true);
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("push-slow".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );

    relay.shutdown().await;
    mock_apns.shutdown().await;
}

#[tokio::test]
async fn per_host_concurrent_push_cap_rejects_excess_without_stalling() {
    const PER_HOST_CAP: usize = 16;

    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production],
            Some(mock_apns.base_url()),
        )
        .expect("build provider"),
    );
    let relay = TestRelay::start_with_apns(Some(provider)).await;

    let (mut host, _reg) = register_host(
        &relay.ws_url(),
        &host_id('7'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;

    let entered_count = Arc::new(AtomicUsize::new(0));
    let entered_notify = Arc::new(Notify::new());
    let (release_tx, release_rx) = watch::channel(false);

    for _ in 0..PER_HOST_CAP {
        mock_apns
            .state
            .push_response(MockApnsResponse::ok_gated(MockApnsGate {
                entered_count: Arc::clone(&entered_count),
                entered_notify: Arc::clone(&entered_notify),
                release_rx: release_rx.clone(),
            }));
    }

    for idx in 0..PER_HOST_CAP {
        send_json(
            &mut host,
            &json!({
                "type": "relay.push",
                "requestId": format!("inflight-{idx}"),
                "target": {
                    "deviceToken": device_token('7'),
                    "environment": "production",
                },
                "notification": {
                    "event": "run_completed",
                    "title": "Done",
                    "body": "Waiting",
                },
            }),
        )
        .await;
    }

    wait_for_gate_count(&entered_count, &entered_notify, PER_HOST_CAP).await;

    // 17th concurrent push must fail fast without spawning another task or blocking.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "push-overflow",
            "target": {
                "deviceToken": device_token('7'),
                "environment": "production",
            },
            "notification": {
                "event": "run_completed",
                "title": "Done",
                "body": "Overflow",
            },
        }),
    )
    .await;

    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("push-overflow".to_owned()),
            status: ApnsPushStatus::Rejected,
            message: Some("too many concurrent push requests".to_owned()),
        }
    );

    // Release all 16 in-flight pushes and collect their Accepted results.
    let _ = release_tx.send_replace(true);
    let mut accepted = 0usize;
    for _ in 0..PER_HOST_CAP {
        match recv_server_frame(&mut host).await {
            ServerFrame::PushResult {
                status: ApnsPushStatus::Accepted,
                ..
            } => accepted += 1,
            other => panic!("expected Accepted PushResult, got: {other:?}"),
        }
    }
    assert_eq!(accepted, PER_HOST_CAP);
    assert_eq!(mock_apns.state.recorded().len(), PER_HOST_CAP);

    relay.shutdown().await;
    mock_apns.shutdown().await;
}

#[tokio::test]
async fn apns_403_expired_provider_token_returns_rejected_without_push_invalid() {
    let mock_apns = MockApnsServer::start().await;
    let (_sk, pem, _tmp) = generate_ephemeral_p8();
    let provider = Arc::new(
        LiveApnsProvider::from_pem(
            &pem,
            TEST_KEY_ID.to_owned(),
            TEST_TEAM_ID.to_owned(),
            TEST_BUNDLE_ID.to_owned(),
            vec![ApnsEnvironment::Production],
            Some(mock_apns.base_url()),
        )
        .expect("build provider"),
    );
    let relay = TestRelay::start_with_apns(Some(provider)).await;

    let (mut host, _reg) = register_host(
        &relay.ws_url(),
        &host_id('8'),
        &[CAPABILITY_STATUS, CAPABILITY_APNS],
    )
    .await;

    mock_apns.state.push_response(MockApnsResponse::error(
        StatusCode::FORBIDDEN,
        "ExpiredProviderToken",
    ));
    mock_apns.state.push_response(MockApnsResponse::ok());

    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "req-403-expired",
            "target": {
                "deviceToken": device_token('8'),
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "Approve",
                "body": "Waiting",
            },
        }),
    )
    .await;

    let first = recv_server_frame(&mut host).await;
    assert!(matches!(
        first,
        ServerFrame::PushResult {
            request_id: Some(ref id),
            status: ApnsPushStatus::Rejected,
            message: Some(ref m),
        } if id == "req-403-expired" && m.contains("403") && m.contains("ExpiredProviderToken")
    ));

    // Confirm no PushInvalid was emitted.
    send_json(&mut host, &json!({ "type": "relay.ping" })).await;
    assert_eq!(recv_server_frame(&mut host).await, ServerFrame::Pong);

    // Subsequent push mints a fresh token and succeeds cleanly.
    send_json(
        &mut host,
        &json!({
            "type": "relay.push",
            "requestId": "req-after-403",
            "target": {
                "deviceToken": device_token('8'),
                "environment": "production",
            },
            "notification": {
                "event": "approval_required",
                "title": "Approve",
                "body": "Retry",
            },
        }),
    )
    .await;
    assert_eq!(
        recv_server_frame(&mut host).await,
        ServerFrame::PushResult {
            request_id: Some("req-after-403".to_owned()),
            status: ApnsPushStatus::Accepted,
            message: None,
        }
    );

    relay.shutdown().await;
    mock_apns.shutdown().await;
}
