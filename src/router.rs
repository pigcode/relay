use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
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
            _ = wait_cancel(&mut cancel_rx) => break,
            _ = wait_shutdown(&mut shutdown_rx) => break,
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
                                        let close_json = encode_frame(&ServerFrame::Close { session });
                                        if !send_host_control(&notify_tx, close_json, heartbeat_timeout).await {
                                            break;
                                        }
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
            _ = wait_cancel(&mut cancel_rx) => break,
            _ = wait_shutdown(&mut shutdown_rx) => break,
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
                            _ = wait_cancel(&mut cancel_rx) => false,
                            _ = wait_shutdown(&mut shutdown_rx) => false,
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
        let close_json = encode_frame(&ServerFrame::Close {
            session: attached.session,
        });
        let _delivered = send_host_control(&host_tx, close_json, Duration::from_secs(2)).await;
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
            _ = wait_cancel(&mut cancel_rx) => break,
            _ = wait_shutdown(&mut shutdown_rx) => break,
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
    mut ws_sink: SplitSink<WebSocket, Message>,
    mut rx: mpsc::Receiver<OutboundMessage>,
    mut cancel_rx: watch::Receiver<CloseSignal>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let next = tokio::select! {
            biased;
            reason = wait_cancel(&mut cancel_rx) => {
                let (code, text) = reason.unwrap_or((CLOSE_NORMAL, "closed"));
                // When closing normally (e.g., host-initiated `relay.close` immediately after
                // forwarding a terminal encrypted frame like `device.revoked` or `device.rejected`),
                // flush already-queued outbound frames within a short bounded timeout before
                // emitting the WebSocket Close frame. Slow-consumer (`1008`) and timeout (`1001`)
                // kicks continue to terminate immediately without draining.
                if code == CLOSE_NORMAL {
                    drain_pending_before_close(&mut ws_sink, &mut rx).await;
                }
                best_effort_sink_close(&mut ws_sink, code, text).await;
                return;
            }
            _ = wait_shutdown(&mut shutdown_rx) => {
                best_effort_sink_close(&mut ws_sink, CLOSE_GOING_AWAY, "relay shutting down").await;
                return;
            }
            item = rx.recv() => item,
        };

        let Some(outbound) = next else {
            return;
        };

        let ws_msg = match outbound {
            OutboundMessage::Text(text) => Message::Text(text.into()),
            OutboundMessage::Binary(bytes) => Message::Binary(bytes),
            OutboundMessage::Ping(bytes) => Message::Ping(bytes),
        };

        // Race `ws_sink.send` against cancellation so a slow consumer with a full
        // OS TCP send buffer is terminated immediately without hanging.
        let send_res = tokio::select! {
            biased;
            _ = wait_cancel(&mut cancel_rx) => return,
            _ = wait_shutdown(&mut shutdown_rx) => return,
            res = ws_sink.send(ws_msg) => res,
        };

        if send_res.is_err() {
            return;
        }
    }
}

async fn join_writer(handle: JoinHandle<()>) {
    if let Err(err) = handle.await {
        tracing::warn!(error = %err, "websocket writer task exited abnormally");
    }
}

async fn drain_pending_before_close(
    ws_sink: &mut SplitSink<WebSocket, Message>,
    rx: &mut mpsc::Receiver<OutboundMessage>,
) {
    let deadline = Instant::now() + Duration::from_millis(500);
    while let Ok(outbound) = rx.try_recv() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let ws_msg = match outbound {
            OutboundMessage::Text(text) => Message::Text(text.into()),
            OutboundMessage::Binary(bytes) => Message::Binary(bytes),
            OutboundMessage::Ping(bytes) => Message::Ping(bytes),
        };
        if tokio::time::timeout(remaining, ws_sink.send(ws_msg))
            .await
            .ok()
            .and_then(Result::ok)
            .is_none()
        {
            break;
        }
    }
}

async fn best_effort_sink_close(
    ws_sink: &mut SplitSink<WebSocket, Message>,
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

async fn wait_cancel(rx: &mut watch::Receiver<CloseSignal>) -> CloseSignal {
    if let Some(reason) = *rx.borrow() {
        return Some(reason);
    }
    while rx.changed().await.is_ok() {
        if let Some(reason) = *rx.borrow() {
            return Some(reason);
        }
    }
    None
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
