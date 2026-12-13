use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::{Sink, SinkExt, StreamExt};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::protocol::{
    ApnsPushStatus, CAPABILITY_APNS, CAPABILITY_STATUS, ClientInitFrame, ControlFrameError,
    HealthzResponse, HostControlFrame, MAX_CONTROL_BYTES, PROTOCOL_VERSION, ParsedHostTextFrame,
    ProbeStatus, RelayExtensions, RelayResultStatus, SESSION_PREFIX_BYTES, ServerFrame,
    WS_TRANSPORT_MAX_BYTES, decode_host_binary_frame, encode_host_binary_frame, is_valid_host_id,
    parse_client_init_frame, parse_host_control_frame, validate_peer_ciphertext,
};
use crate::state::{
    AttachedPeer, AttachedWatcher, CloseSignal, ForwardToPeerOutcome, HostRegistration,
    OutboundMessage, RelayState, encode_frame,
};

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_GOING_AWAY: u16 = 1001;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_POLICY_VIOLATION: u16 = 1008;
const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;
const MAX_CONCURRENT_PUSHES_PER_HOST: usize = 16;
const PEER_CLOSE_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);

/// Builds the Axum HTTP + WebSocket router for `pigcode-relay`.
pub fn build_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/ws/v1/connect", get(ws_connect_handler))
        .with_state(state)
}

async fn healthz_handler() -> (StatusCode, Json<HealthzResponse>) {
    (StatusCode::OK, Json(HealthzResponse::ok_v1()))
}

async fn ws_connect_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
) -> impl IntoResponse {
    ws.max_frame_size(WS_TRANSPORT_MAX_BYTES)
        .max_message_size(WS_TRANSPORT_MAX_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: Arc<RelayState>) {
    let mut shutdown_rx = state.subscribe_shutdown();
    if *shutdown_rx.borrow() {
        send_close(&mut socket, CLOSE_GOING_AWAY, "relay shutting down").await;
        return;
    }

    let init_frame =
        match read_init_frame(&mut socket, state.config.control_timeout, &mut shutdown_rx).await {
            Ok(frame) => frame,
            Err(InitReadError::Timeout) => {
                send_close(&mut socket, CLOSE_POLICY_VIOLATION, "init timeout").await;
                return;
            }
            Err(InitReadError::TooLarge) => {
                send_close(
                    &mut socket,
                    CLOSE_MESSAGE_TOO_BIG,
                    "control frame too large",
                )
                .await;
                return;
            }
            Err(InitReadError::Invalid) => {
                send_close(&mut socket, CLOSE_PROTOCOL_ERROR, "invalid init frame").await;
                return;
            }
            Err(InitReadError::Shutdown) => {
                send_close(&mut socket, CLOSE_GOING_AWAY, "relay shutting down").await;
                return;
            }
            Err(InitReadError::Closed) => return,
        };

    match init_frame {
        ClientInitFrame::Probe { version, token } => {
            let status = if version != PROTOCOL_VERSION {
                ProbeStatus::Incompatible
            } else if !state.config.token_verifier.verify(&token) {
                ProbeStatus::TokenRejected
            } else {
                ProbeStatus::Ok
            };
            send_frame(&mut socket, &ServerFrame::probe_result(status)).await;
            send_close(&mut socket, CLOSE_NORMAL, "probe complete").await;
        }
        ClientInitFrame::Host {
            version,
            token,
            host_id,
            capabilities,
        } => {
            if let Some(err_status) = validate_common(&state, version, &token, &host_id) {
                send_frame(&mut socket, &ServerFrame::result_error(err_status)).await;
                send_close(&mut socket, CLOSE_POLICY_VIOLATION, "registration rejected").await;
                return;
            }
            handle_host_connection(socket, state, host_id, capabilities).await;
        }
        ClientInitFrame::Peer {
            version,
            token,
            host_id,
        } => {
            if let Some(err_status) = validate_common(&state, version, &token, &host_id) {
                send_frame(&mut socket, &ServerFrame::result_error(err_status)).await;
                send_close(&mut socket, CLOSE_POLICY_VIOLATION, "peer rejected").await;
                return;
            }
            handle_peer_connection(socket, state, host_id).await;
        }
        ClientInitFrame::Watch {
            version,
            token,
            host_id,
        } => {
            if let Some(err_status) = validate_common(&state, version, &token, &host_id) {
                send_frame(&mut socket, &ServerFrame::result_error(err_status)).await;
                send_close(&mut socket, CLOSE_POLICY_VIOLATION, "watch rejected").await;
                return;
            }
            handle_watch_connection(socket, state, host_id).await;
        }
    }
}

fn validate_common(
    state: &RelayState,
    version: u32,
    token: &str,
    host_id: &str,
) -> Option<RelayResultStatus> {
    if version != PROTOCOL_VERSION {
        return Some(RelayResultStatus::Incompatible);
    }
    if !state.config.token_verifier.verify(token) {
        return Some(RelayResultStatus::TokenRejected);
    }
    if !is_valid_host_id(host_id) {
        return Some(RelayResultStatus::InvalidRequest);
    }
    None
}

enum InitReadError {
    Timeout,
    TooLarge,
    Invalid,
    Shutdown,
    Closed,
}

async fn read_init_frame(
    socket: &mut WebSocket,
    timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<ClientInitFrame, InitReadError> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(InitReadError::Timeout);
        }

        let next_msg = tokio::select! {
            biased;
            _ = wait_shutdown(shutdown_rx) => return Err(InitReadError::Shutdown),
            _ = tokio::time::sleep(remaining) => return Err(InitReadError::Timeout),
            msg = socket.recv() => msg,
        };

        match next_msg {
            Some(Ok(Message::Text(text))) => {
                return parse_client_init_frame(text.as_str()).map_err(|err| match err {
                    ControlFrameError::TooLarge => InitReadError::TooLarge,
                    ControlFrameError::InvalidJson(_) | ControlFrameError::MissingTypeField => {
                        InitReadError::Invalid
                    }
                });
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Binary(_))) => return Err(InitReadError::Invalid),
            Some(Ok(Message::Close(_))) | None => return Err(InitReadError::Closed),
            Some(Err(_)) => return Err(InitReadError::Closed),
        }
    }
}

async fn handle_host_connection(
    socket: WebSocket,
    state: Arc<RelayState>,
    host_id: String,
    requested_capabilities: Vec<String>,
) {
    let (host_tx, host_rx) = mpsc::channel::<OutboundMessage>(state.config.outbound_queue_capacity);
    let (cancel_tx, mut cancel_rx) = watch::channel::<CloseSignal>(None);
    let mut shutdown_rx = state.subscribe_shutdown();

    let requested_apns = requested_capabilities
        .iter()
        .any(|cap| cap == CAPABILITY_APNS);
    let mut advertised_capabilities = vec![CAPABILITY_STATUS.to_owned()];
    if state.apns.is_enabled() {
        advertised_capabilities.push(CAPABILITY_APNS.to_owned());
    }
    let extensions = RelayExtensions {
        apns: state.apns.host_descriptor(&host_id, requested_apns),
    };
    let ok_frame = ServerFrame::host_ok(
        state.config.heartbeat_seconds,
        advertised_capabilities,
        extensions,
    );

    // Enqueue `relay.result` into slot #0 BEFORE registering the host in `state` so
    // it strictly precedes any concurrently attached peer's `relay.open`.
    if host_tx
        .try_send(OutboundMessage::Text(encode_frame(&ok_frame)))
        .is_err()
    {
        return;
    }

    let registration: HostRegistration =
        state.register_host(host_id.clone(), host_tx.clone(), cancel_tx.clone());
    state.persist_statuses().await;

    let (ws_sink, mut ws_stream) = socket.split();
    let writer_handle = tokio::spawn(run_writer_task(
        ws_sink,
        host_rx,
        cancel_tx.subscribe(),
        state.subscribe_shutdown(),
    ));

    let heartbeat_interval = state.config.heartbeat_interval;
    let heartbeat_timeout = state.config.heartbeat_timeout;
    let push_concurrency = Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES_PER_HOST));
    let now = Instant::now();
    let mut last_activity = now;
    let mut heartbeat_tick = tokio::time::interval_at(now + heartbeat_interval, heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        let timeout_deadline = last_activity + heartbeat_timeout;
        tokio::select! {
            biased;
            _ = wait_for_disconnect(&mut cancel_rx, &mut shutdown_rx, &host_tx) => break,
            _ = tokio::time::sleep_until(timeout_deadline) => {
                let _ = cancel_tx.send_replace(Some((CLOSE_GOING_AWAY, "heartbeat timeout")));
                break;
            }
            _ = heartbeat_tick.tick() => {
                if host_tx.try_send(OutboundMessage::Ping(Bytes::new())).is_err() {
                    let _ = cancel_tx.send_replace(Some((CLOSE_GOING_AWAY, "host outbound congested")));
                    break;
                }
            }
            incoming = ws_stream.next() => {
                let Some(Ok(message)) = incoming else {
                    break;
                };
                last_activity = Instant::now();

                match message {
                    Message::Binary(data) => {
                        match decode_host_binary_frame(&data) {
                            Ok((session, _)) => {
                                let ciphertext = data.slice(SESSION_PREFIX_BYTES..);
                                match state.forward_host_to_peer(
                                    &registration.host_id,
                                    registration.host_conn_id,
                                    session,
                                    ciphertext,
                                ) {
                                    ForwardToPeerOutcome::Delivered
                                    | ForwardToPeerOutcome::NoSuchSession => {}
                                    ForwardToPeerOutcome::HostSuperseded => break,
                                    ForwardToPeerOutcome::SlowPeerEvicted {
                                        cancel_tx: peer_cancel,
                                        host_tx: notify_tx,
                                    } => {
                                        let _ = peer_cancel.send_replace(Some((
                                            CLOSE_POLICY_VIOLATION,
                                            "slow consumer",
                                        )));
                                        notify_peer_closed(&state, &registration.host_id, notify_tx, session);
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    host_id = %registration.host_id,
                                    error = %err,
                                    "closing host on invalid binary frame"
                                );
                                let _ = cancel_tx.send_replace(Some((
                                    CLOSE_MESSAGE_TOO_BIG,
                                    "invalid binary frame",
                                )));
                                break;
                            }
                        }
                    }
                    Message::Text(text) => {
                        match parse_host_control_frame(text.as_str()) {
                            Ok(ParsedHostTextFrame::Known(HostControlFrame::Ping)) => {
                                state.touch_host_online(
                                    &registration.host_id,
                                    registration.host_conn_id,
                                );
                                let pong_json = encode_frame(&ServerFrame::Pong);
                                if !send_host_control(&host_tx, pong_json, heartbeat_timeout).await {
                                    break;
                                }
                            }
                            Ok(ParsedHostTextFrame::Known(HostControlFrame::Close { session })) => {
                                if session != 0 {
                                    state.kick_peer_by_host(
                                        &registration.host_id,
                                        registration.host_conn_id,
                                        session,
                                    );
                                }
                            }
                            Ok(ParsedHostTextFrame::Known(HostControlFrame::HostState {
                                state: departure,
                            })) => {
                                if state.set_host_departure_state(
                                    &registration.host_id,
                                    registration.host_conn_id,
                                    departure,
                                ) {
                                    state.persist_statuses().await;
                                }
                            }
                            Ok(ParsedHostTextFrame::Known(HostControlFrame::Push(push_req))) => {
                                match Arc::clone(&push_concurrency).try_acquire_owned() {
                                    Ok(permit) => {
                                        let push_state = Arc::clone(&state);
                                        let push_host_id = registration.host_id.clone();
                                        let push_tx = host_tx.clone();
                                        drop(tokio::spawn(async move {
                                            let _permit = permit;
                                            let responses = push_state
                                                .apns
                                                .handle_push(&push_host_id, push_req)
                                                .await;
                                            for response in responses {
                                                let json = encode_frame(&response);
                                                if !send_host_control(
                                                    &push_tx,
                                                    json,
                                                    heartbeat_timeout,
                                                )
                                                .await
                                                {
                                                    break;
                                                }
                                            }
                                        }));
                                    }
                                    Err(_) => {
                                        let rejected = encode_frame(&ServerFrame::PushResult {
                                            request_id: push_req.request_id,
                                            status: ApnsPushStatus::Rejected,
                                            message: Some(
                                                "too many concurrent push requests".to_owned(),
                                            ),
                                        });
                                        if !send_host_control(
                                            &host_tx,
                                            rejected,
                                            heartbeat_timeout,
                                        )
                                        .await
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(ParsedHostTextFrame::UnknownExtension(frame_type)) => {
                                tracing::debug!(
                                    host_id = %registration.host_id,
                                    frame_type = %frame_type,
                                    "ignoring unknown host extension frame"
                                );
                            }
                            Err(ControlFrameError::TooLarge) => {
                                let _ = cancel_tx.send_replace(Some((
                                    CLOSE_MESSAGE_TOO_BIG,
                                    "control frame too large",
                                )));
                                break;
                            }
                            Err(_) => {
                                let _ = cancel_tx.send_replace(Some((
                                    CLOSE_POLICY_VIOLATION,
                                    "invalid host control frame",
                                )));
                                break;
                            }
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {
                        state.touch_host_online(&registration.host_id, registration.host_conn_id);
                    }
                    Message::Close(_) => break,
                }
            }
        }
    }

    // Unregister and ensure cancellation BEFORE awaiting the writer so a stalled or
    // half-closed TCP socket can never hang or leak the writer task.
    let should_persist = state.unregister_host(&registration.host_id, registration.host_conn_id);
    if cancel_rx.borrow().is_none() {
        let _ = cancel_tx.send_replace(Some((CLOSE_NORMAL, "host closed")));
    }
    drop(host_tx);
    join_writer(writer_handle).await;

    if should_persist {
        state.persist_statuses().await;
    }
}

async fn handle_peer_connection(mut socket: WebSocket, state: Arc<RelayState>, host_id: String) {
    let (peer_tx, peer_rx) = mpsc::channel::<OutboundMessage>(state.config.outbound_queue_capacity);
    let (cancel_tx, mut cancel_rx) = watch::channel::<CloseSignal>(None);
    let mut shutdown_rx = state.subscribe_shutdown();

    let attached: AttachedPeer =
        match state.attach_peer(&host_id, peer_tx.clone(), cancel_tx.clone()) {
            Ok(attached) => attached,
            Err(status) => {
                send_frame(&mut socket, &ServerFrame::result_error(status)).await;
                send_close(&mut socket, CLOSE_NORMAL, "peer admission failed").await;
                return;
            }
        };

    let (ws_sink, mut ws_stream) = socket.split();
    let writer_handle = tokio::spawn(run_writer_task(
        ws_sink,
        peer_rx,
        cancel_tx.subscribe(),
        state.subscribe_shutdown(),
    ));

    let heartbeat_interval = state.config.heartbeat_interval;
    let heartbeat_timeout = state.config.heartbeat_timeout;
    let now = Instant::now();
    let mut last_activity = now;
    let mut heartbeat_tick = tokio::time::interval_at(now + heartbeat_interval, heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        let timeout_deadline = last_activity + heartbeat_timeout;
        tokio::select! {
            biased;
            _ = wait_for_disconnect(&mut cancel_rx, &mut shutdown_rx, &peer_tx) => break,
            _ = tokio::time::sleep_until(timeout_deadline) => {
                let _ = cancel_tx.send_replace(Some((CLOSE_GOING_AWAY, "heartbeat timeout")));
                break;
            }
            _ = heartbeat_tick.tick() => {
                if peer_tx.try_send(OutboundMessage::Ping(Bytes::new())).is_err() {
                    let _ = cancel_tx.send_replace(Some((CLOSE_POLICY_VIOLATION, "slow consumer")));
                    break;
                }
            }
            incoming = ws_stream.next() => {
                let Some(Ok(message)) = incoming else {
                    break;
                };
                last_activity = Instant::now();

                match message {
                    Message::Binary(data) => {
                        if validate_peer_ciphertext(&data).is_err() {
                            let _ = cancel_tx.send_replace(Some((
                                CLOSE_MESSAGE_TOO_BIG,
                                "invalid ciphertext length",
                            )));
                            break;
                        }
                        let Ok(framed) = encode_host_binary_frame(attached.session, &data) else {
                            break;
                        };
                        let forwarded = tokio::select! {
                            biased;
                            _ = wait_for_disconnect(&mut cancel_rx, &mut shutdown_rx, &peer_tx) => false,
                            res = tokio::time::timeout(
                                heartbeat_timeout,
                                attached.host_tx.send(OutboundMessage::Binary(framed)),
                            ) => matches!(res, Ok(Ok(()))),
                        };
                        if !forwarded {
                            break;
                        }
                    }
                    Message::Text(text) => {
                        let code = if text.len() > MAX_CONTROL_BYTES {
                            CLOSE_MESSAGE_TOO_BIG
                        } else {
                            CLOSE_POLICY_VIOLATION
                        };
                        let _ = cancel_tx.send_replace(Some((
                            code,
                            "unexpected text frame from peer",
                        )));
                        break;
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Close(_) => break,
                }
            }
        }
    }

    // Unregister and ensure cancellation BEFORE awaiting the writer so a stalled or
    // half-closed TCP socket can never hang or leak the writer task.
    if let Some(host_tx) = state.unregister_peer(
        &attached.host_id,
        attached.host_conn_id,
        attached.session,
        attached.peer_conn_id,
        true,
    ) {
        notify_peer_closed(&state, &attached.host_id, host_tx, attached.session);
    }

    if cancel_rx.borrow().is_none() {
        let _ = cancel_tx.send_replace(Some((CLOSE_NORMAL, "peer closed")));
    }
    drop(peer_tx);
    join_writer(writer_handle).await;
}

async fn handle_watch_connection(mut socket: WebSocket, state: Arc<RelayState>, host_id: String) {
    let (watcher_tx, watcher_rx) =
        mpsc::channel::<OutboundMessage>(state.config.outbound_queue_capacity);
    let (cancel_tx, mut cancel_rx) = watch::channel::<CloseSignal>(None);
    let mut shutdown_rx = state.subscribe_shutdown();

    let attached: AttachedWatcher =
        match state.attach_watcher(host_id, watcher_tx.clone(), cancel_tx.clone()) {
            Ok(attached) => attached,
            Err(status) => {
                send_frame(&mut socket, &ServerFrame::result_error(status)).await;
                send_close(&mut socket, CLOSE_NORMAL, "watch admission failed").await;
                return;
            }
        };

    let (ws_sink, mut ws_stream) = socket.split();
    let writer_handle = tokio::spawn(run_writer_task(
        ws_sink,
        watcher_rx,
        cancel_tx.subscribe(),
        state.subscribe_shutdown(),
    ));

    let heartbeat_interval = state.config.heartbeat_interval;
    let heartbeat_timeout = state.config.heartbeat_timeout;
    let now = Instant::now();
    let mut last_activity = now;
    let mut heartbeat_tick = tokio::time::interval_at(now + heartbeat_interval, heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        let timeout_deadline = last_activity + heartbeat_timeout;
        tokio::select! {
            biased;
            _ = wait_for_disconnect(&mut cancel_rx, &mut shutdown_rx, &watcher_tx) => break,
            _ = tokio::time::sleep_until(timeout_deadline) => {
                let _ = cancel_tx.send_replace(Some((CLOSE_GOING_AWAY, "heartbeat timeout")));
                break;
            }
            _ = heartbeat_tick.tick() => {
                if watcher_tx.try_send(OutboundMessage::Ping(Bytes::new())).is_err() {
                    let _ = cancel_tx.send_replace(Some((CLOSE_POLICY_VIOLATION, "slow watcher")));
                    break;
                }
            }
            incoming = ws_stream.next() => {
                let Some(Ok(message)) = incoming else {
                    break;
                };
                last_activity = Instant::now();

                match message {
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Close(_) => break,
                    Message::Text(_) | Message::Binary(_) => {
                        let _ = cancel_tx.send_replace(Some((
                            CLOSE_POLICY_VIOLATION,
                            "unexpected frame from watcher",
                        )));
                        break;
                    }
                }
            }
        }
    }

    // Unregister and ensure cancellation BEFORE awaiting the writer so a stalled or
    // half-closed TCP socket can never hang or leak the writer task.
    state.unregister_watcher(&attached.host_id, attached.watcher_conn_id);
    if cancel_rx.borrow().is_none() {
        let _ = cancel_tx.send_replace(Some((CLOSE_NORMAL, "watcher closed")));
    }
    drop(watcher_tx);
    join_writer(writer_handle).await;
}

async fn run_writer_task(
    mut ws_sink: impl Sink<Message> + Unpin,
    mut rx: mpsc::Receiver<OutboundMessage>,
    mut cancel_rx: watch::Receiver<CloseSignal>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    const DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

    let (reason, deadline) = loop {
        let next = tokio::select! {
            biased;
            reason = wait_cancel(&mut cancel_rx) => break (reason, Instant::now() + DRAIN_TIMEOUT),
            _ = wait_shutdown(&mut shutdown_rx) => {
                best_effort_sink_close(&mut ws_sink, CLOSE_GOING_AWAY, "relay shutting down").await;
                return;
            }
            item = rx.recv() => item,
        };
        let Some(outbound) = next else {
            // The last sender can drop between polling wait_cancel and recv.
            // Recheck the reason and send Close instead of terminating the TCP
            // stream immediately after an otherwise complete final frame.
            let reason = cancel_rx.borrow().unwrap_or((CLOSE_NORMAL, "closed"));
            break (reason, Instant::now() + DRAIN_TIMEOUT);
        };

        // A normal relay.close can arrive after dequeue, even partway through flushing.
        // Keep polling the same send future: dropping loses a frame, retrying can duplicate it.
        let send = ws_sink.send(outbound.into());
        tokio::pin!(send);
        tokio::select! {
            biased;
            reason = wait_cancel(&mut cancel_rx) => {
                if reason.0 != CLOSE_NORMAL {
                    return;
                }
                let deadline = Instant::now() + DRAIN_TIMEOUT;
                if !matches!(tokio::time::timeout_at(deadline, send).await, Ok(Ok(()))) {
                    return;
                }
                break (reason, deadline);
            }
            _ = wait_shutdown(&mut shutdown_rx) => return,
            res = send.as_mut() => if res.is_err() { return; },
        }
    };

    let (code, text) = reason;
    if code == CLOSE_NORMAL {
        // Share a single deadline with the in-flight frame. Never drain a slow-consumer kick.
        rx.close();
        while let Ok(outbound) = rx.try_recv() {
            if Instant::now() >= deadline
                || !matches!(
                    tokio::time::timeout_at(deadline, ws_sink.send(outbound.into())).await,
                    Ok(Ok(()))
                )
            {
                break;
            }
        }
    }
    best_effort_sink_close(&mut ws_sink, code, text).await;
}

impl From<OutboundMessage> for Message {
    fn from(outbound: OutboundMessage) -> Self {
        match outbound {
            OutboundMessage::Text(text) => Self::Text(text.into()),
            OutboundMessage::Binary(bytes) => Self::Binary(bytes),
            OutboundMessage::Ping(bytes) => Self::Ping(bytes),
        }
    }
}

async fn join_writer(handle: JoinHandle<()>) {
    if let Err(err) = handle.await {
        tracing::warn!(error = %err, "websocket writer task exited abnormally");
    }
}

async fn best_effort_sink_close(
    ws_sink: &mut (impl Sink<Message> + Unpin),
    code: u16,
    reason: &'static str,
) {
    if tokio::time::timeout(
        Duration::from_millis(150),
        ws_sink.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
    .await
    .is_err()
    {
        tracing::debug!(code, reason, "timed out delivering close frame");
    }
}

/// A dropped relay.close strands the peer's session and PTYs at the host.
/// Preserve writer ordering, without stalling the host reader on a slow peer.
fn notify_peer_closed(
    state: &RelayState,
    host_id: &str,
    writer: mpsc::Sender<OutboundMessage>,
    session: u32,
) {
    let close = OutboundMessage::Text(encode_frame(&ServerFrame::Close { session }));
    let Err(TrySendError::Full(close)) = writer.try_send(close) else {
        // A closed writer already wakes the host reader via wait_for_disconnect.
        return;
    };
    let Some(cancel) = state.host_cancel_for_writer(host_id, &writer) else {
        return;
    };
    drop(tokio::spawn(deliver_pending_close(
        writer,
        close,
        cancel,
        PEER_CLOSE_QUEUE_TIMEOUT,
    )));
}

async fn deliver_pending_close(
    writer: mpsc::Sender<OutboundMessage>,
    close: OutboundMessage,
    cancel: watch::Sender<CloseSignal>,
    timeout: Duration,
) {
    if let Err(mpsc::error::SendTimeoutError::Timeout(_)) =
        writer.send_timeout(close, timeout).await
    {
        // A fresh host connection tears down all stale session state. Never
        // override a prior close reason or look up a replacement by host ID.
        cancel.send_if_modified(|reason| {
            if reason.is_some() {
                return false;
            }
            *reason = Some((CLOSE_GOING_AWAY, "host outbound congested"));
            true
        });
    }
}

async fn send_host_control(
    host_tx: &mpsc::Sender<OutboundMessage>,
    json: String,
    timeout: Duration,
) -> bool {
    match host_tx.try_send(OutboundMessage::Text(json)) {
        Ok(()) => true,
        Err(TrySendError::Full(msg)) => {
            matches!(
                tokio::time::timeout(timeout, host_tx.send(msg)).await,
                Ok(Ok(()))
            )
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

async fn send_frame(socket: &mut WebSocket, frame: &ServerFrame) {
    if let Err(err) = socket.send(Message::Text(encode_frame(frame).into())).await {
        tracing::debug!(error = %err, "failed to send server frame during handshake");
    }
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    if let Err(err) = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await
    {
        tracing::debug!(error = %err, code, reason, "failed to send websocket close frame");
    }
}

/// A failed write can end the writer while the read half remains open.
/// Release registrations and blocked forwarding immediately in that case.
async fn wait_for_disconnect(
    cancel: &mut watch::Receiver<CloseSignal>,
    shutdown: &mut watch::Receiver<bool>,
    outbound: &mpsc::Sender<OutboundMessage>,
) {
    tokio::select! {
        biased;
        _ = wait_cancel(cancel) => {}
        _ = wait_shutdown(shutdown) => {}
        _ = outbound.closed() => {}
    }
}

async fn wait_cancel(rx: &mut watch::Receiver<CloseSignal>) -> (u16, &'static str) {
    if let Some(reason) = *rx.borrow() {
        return reason;
    }
    while rx.changed().await.is_ok() {
        if let Some(reason) = *rx.borrow() {
            return reason;
        }
    }
    // The owner can disappear without sending a close reason. Drain identically
    // whether the writer is idle or has just dequeued a frame.
    (CLOSE_NORMAL, "closed")
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn congested_peer_close_is_queued_in_order_without_stalling_the_reader() {
        let state = RelayState::new(crate::config::RelayConfig::for_testing(Some("tok"))).unwrap();
        let (writer, mut rx) = mpsc::channel(1);
        let (cancel, reason) = watch::channel(None);
        state.register_host("host".into(), writer.clone(), cancel);
        writer
            .try_send(OutboundMessage::Ping(Bytes::new()))
            .unwrap();
        notify_peer_closed(&state, "host", writer, 42);
        assert!(matches!(rx.try_recv(), Ok(OutboundMessage::Ping(_))));
        let Some(OutboundMessage::Text(json)) =
            tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
        else {
            panic!("missing relay.close")
        };
        assert_eq!(json, encode_frame(&ServerFrame::Close { session: 42 }));
        assert!(reason.borrow().is_none());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn undeliverable_close_cancels_only_the_original_host_writer() {
        let state = RelayState::new(crate::config::RelayConfig::for_testing(Some("tok"))).unwrap();
        let (writer, _rx) = mpsc::channel(1);
        let (cancel, reason) = watch::channel(None);
        state.register_host("host".into(), writer.clone(), cancel);
        writer
            .try_send(OutboundMessage::Ping(Bytes::new()))
            .unwrap();
        let sender = state.host_cancel_for_writer("host", &writer).unwrap();
        let close = OutboundMessage::Text(encode_frame(&ServerFrame::Close { session: 1 }));
        deliver_pending_close(
            writer.clone(),
            close.clone(),
            sender.clone(),
            Duration::ZERO,
        )
        .await;
        assert_eq!(
            *reason.borrow(),
            Some((CLOSE_GOING_AWAY, "host outbound congested"))
        );

        let (new_writer, _new_rx) = mpsc::channel(1);
        let (new_cancel, new_reason) = watch::channel(None);
        state.register_host("host".into(), new_writer, new_cancel);
        let superseded = *reason.borrow();
        assert!(state.host_cancel_for_writer("host", &writer).is_none());
        deliver_pending_close(writer, close, sender, Duration::ZERO).await;
        assert!(new_reason.borrow().is_none());
        assert_eq!(*reason.borrow(), superseded);
    }

    #[tokio::test]
    async fn writer_failure_wakes_an_idle_reader_without_waiting_for_heartbeat() {
        let (tx, rx) = mpsc::channel(1);
        let (_cancel, mut cancel_rx) = watch::channel(None);
        let (_shutdown, mut shutdown_rx) = watch::channel(false);
        let broken = futures_util::sink::unfold((), |(), _: Message| async {
            Err::<(), _>("connection lost")
        });
        let writer = run_writer_task(Box::pin(broken), rx, cancel_rx.clone(), shutdown_rx.clone());
        let disconnected = wait_for_disconnect(&mut cancel_rx, &mut shutdown_rx, &tx);
        tokio::pin!(disconnected);
        assert!(futures_util::poll!(&mut disconnected).is_pending());
        tx.try_send(OutboundMessage::Ping(Bytes::new())).unwrap();
        writer.await;
        assert!(futures_util::poll!(&mut disconnected).is_ready());
    }

    #[tokio::test]
    async fn normal_close_finishes_the_in_flight_frame_before_draining_the_queue() {
        assert_orderly_close(true).await;
        assert_orderly_close(false).await;
    }

    async fn assert_orderly_close(explicit: bool) {
        let (tx, rx) = mpsc::channel(2);
        let (cancel_tx, cancel_rx) = watch::channel(None);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (output, mut received) = mpsc::unbounded_channel();
        let sink = futures_util::sink::unfold(output, |output, message| async move {
            // The frame has been dequeued, but the socket isn't writable yet.
            tokio::task::yield_now().await;
            output.send(message).unwrap();
            Ok::<_, ()>(output)
        });
        for byte in [1, 2] {
            tx.try_send(OutboundMessage::Binary(Bytes::from(vec![byte])))
                .unwrap();
        }
        let writer = run_writer_task(Box::pin(sink), rx, cancel_rx, shutdown_rx);
        tokio::pin!(writer);
        assert!(futures_util::poll!(&mut writer).is_pending());
        assert_eq!(tx.capacity(), 1);
        if explicit {
            cancel_tx.send_replace(Some((CLOSE_NORMAL, "closed by host")));
        } else {
            drop(cancel_tx);
        }
        tokio::time::timeout(Duration::from_secs(1), writer)
            .await
            .expect("writer hung during normal close");
        for byte in [1, 2] {
            assert_eq!(
                received.try_recv().expect("lost frame during close"),
                Message::Binary(Bytes::from(vec![byte]))
            );
        }
        assert!(matches!(
            received.try_recv(),
            Ok(Message::Close(Some(CloseFrame {
                code: CLOSE_NORMAL,
                ..
            })))
        ));
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn dropping_the_last_outbound_sender_still_finishes_the_close_handshake() {
        let (tx, rx) = mpsc::channel(1);
        let (_cancel, cancel_rx) = watch::channel(None);
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let (output, mut received) = mpsc::unbounded_channel();
        let sink = futures_util::sink::unfold(output, |output, message| async move {
            output.send(message).unwrap();
            Ok::<_, ()>(output)
        });
        let payload = Bytes::from_static(b"last frame");
        tx.try_send(OutboundMessage::Binary(payload.clone()))
            .unwrap();
        drop(tx);
        run_writer_task(Box::pin(sink), rx, cancel_rx, shutdown_rx).await;
        assert_eq!(received.try_recv().unwrap(), Message::Binary(payload));
        assert!(matches!(
            received.try_recv(),
            Ok(Message::Close(Some(CloseFrame {
                code: CLOSE_NORMAL,
                ..
            })))
        ));
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_slow_consumer_kick_does_not_wait_for_an_in_flight_frame() {
        let (tx, rx) = mpsc::channel(1);
        let (cancel, cancel_rx) = watch::channel(None);
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let blocked = futures_util::sink::unfold((), |(), _: Message| {
            std::future::pending::<Result<(), ()>>()
        });
        tx.try_send(OutboundMessage::Ping(Bytes::new())).unwrap();
        let writer = run_writer_task(Box::pin(blocked), rx, cancel_rx, shutdown_rx);
        tokio::pin!(writer);
        assert!(futures_util::poll!(&mut writer).is_pending());
        assert_eq!(tx.capacity(), 1);
        cancel.send_replace(Some((CLOSE_POLICY_VIOLATION, "slow consumer")));
        assert!(futures_util::poll!(&mut writer).is_ready());
    }
}
