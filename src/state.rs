use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};

use crate::apns::{ApnsProvider, DisabledApnsProvider};
use crate::config::RelayConfig;
use crate::protocol::{DepartureHostState, HostState, RelayResultStatus, ServerFrame};
use crate::status_store::{HostStatusRecord, StatusStore, StatusStoreError};

/// Reason delivered over a connection's cancellation watch channel.
pub type CloseSignal = Option<(u16, &'static str)>;

/// Messages queued to a connection's dedicated WebSocket writer task.
#[derive(Debug, Clone)]
pub enum OutboundMessage {
    Text(String),
    Binary(Bytes),
    Ping(Bytes),
}

/// Active host registration token tied to a monotonic connection generation ID.
#[derive(Debug, Clone)]
pub struct HostRegistration {
    pub host_id: String,
    pub host_conn_id: u64,
}

/// Active peer attachment handle returned after `relay.open` is queued to the host.
#[derive(Debug, Clone)]
pub struct AttachedPeer {
    pub host_id: String,
    pub host_conn_id: u64,
    pub peer_conn_id: u64,
    pub session: u32,
    pub host_tx: mpsc::Sender<OutboundMessage>,
}

/// Active watcher attachment handle.
#[derive(Debug, Clone)]
pub struct AttachedWatcher {
    pub host_id: String,
    pub watcher_conn_id: u64,
}

/// Result of routing a host binary frame to a peer's bounded outbound queue.
pub enum ForwardToPeerOutcome {
    Delivered,
    NoSuchSession,
    HostSuperseded,
    SlowPeerEvicted {
        cancel_tx: watch::Sender<CloseSignal>,
        host_tx: mpsc::Sender<OutboundMessage>,
    },
}

struct ActiveHost {
    conn_id: u64,
    tx: mpsc::Sender<OutboundMessage>,
    cancel_tx: watch::Sender<CloseSignal>,
}

struct PeerEntry {
    conn_id: u64,
    tx: mpsc::Sender<OutboundMessage>,
    cancel_tx: watch::Sender<CloseSignal>,
}

struct WatcherEntry {
    tx: mpsc::Sender<OutboundMessage>,
    cancel_tx: watch::Sender<CloseSignal>,
}

struct HostRoom {
    host: Option<ActiveHost>,
    peers: HashMap<u32, PeerEntry>,
    next_session: u32,
    watchers: HashMap<u64, WatcherEntry>,
    status: HostStatusRecord,
}

impl HostRoom {
    fn new(status: HostStatusRecord) -> Self {
        Self {
            host: None,
            peers: HashMap::new(),
            next_session: 1,
            watchers: HashMap::new(),
            status,
        }
    }

    /// Allocates the next available non-zero `u32` session ID for this host room.
    fn allocate_session(&mut self) -> Option<u32> {
        let mut candidate = if self.next_session == 0 {
            1
        } else {
            self.next_session
        };
        let start = candidate;
        loop {
            if !self.peers.contains_key(&candidate) {
                let next = candidate.wrapping_add(1);
                self.next_session = if next == 0 { 1 } else { next };
                return Some(candidate);
            }
            candidate = candidate.wrapping_add(1);
            if candidate == 0 {
                candidate = 1;
            }
            if candidate == start {
                return None;
            }
        }
    }

    fn is_ephemeral_empty(&self) -> bool {
        self.host.is_none()
            && self.peers.is_empty()
            && self.watchers.is_empty()
            && self.status.state == HostState::Offline
            && self.status.last_online_at.is_none()
    }
}

/// Shared concurrent relay state managing all host rooms, peer multiplexing,
/// watcher broadcasts, APNs extension provider, and atomic status persistence.
pub struct RelayState {
    pub config: Arc<RelayConfig>,
    pub apns: Arc<dyn ApnsProvider>,
    status_store: Arc<StatusStore>,
    next_conn_id: AtomicU64,
    rooms: Mutex<HashMap<String, HostRoom>>,
    shutdown_tx: watch::Sender<bool>,
}

impl RelayState {
    /// Creates a new [`RelayState`] using the default M1 [`DisabledApnsProvider`].
    pub fn new(config: RelayConfig) -> Result<Arc<Self>, StatusStoreError> {
        Self::with_apns(config, Arc::new(DisabledApnsProvider))
    }

    /// Creates a new [`RelayState`] with a custom [`ApnsProvider`] implementation.
    pub fn with_apns(
        config: RelayConfig,
        apns: Arc<dyn ApnsProvider>,
    ) -> Result<Arc<Self>, StatusStoreError> {
        let (store, recovered) = StatusStore::load(config.status_file.clone())?;
        let mut rooms = HashMap::with_capacity(recovered.len());
        for (host_id, status) in recovered {
            rooms.insert(host_id, HostRoom::new(status));
        }

        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        Ok(Arc::new(Self {
            config: Arc::new(config),
            apns,
            status_store: Arc::new(store),
            next_conn_id: AtomicU64::new(1),
            rooms: Mutex::new(rooms),
            shutdown_tx,
        }))
    }

    /// Subscribes to global server graceful shutdown notifications.
    #[must_use]
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    fn lock_rooms(&self) -> MutexGuard<'_, HashMap<String, HostRoom>> {
        self.rooms.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn alloc_conn_id(&self) -> u64 {
        self.next_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Atomically registers a host connection for `host_id`.
    ///
    /// If another host connection is already active for `host_id`, it is superseded
    /// and both the old host and all of its attached peers are closed.
    pub fn register_host(
        &self,
        host_id: String,
        tx: mpsc::Sender<OutboundMessage>,
        cancel_tx: watch::Sender<CloseSignal>,
    ) -> HostRegistration {
        let host_conn_id = self.alloc_conn_id();
        let now_ms = now_unix_ms();

        let (old_host, drained_peers, evicted_watchers) = {
            let mut rooms = self.lock_rooms();
            let room = rooms
                .entry(host_id.clone())
                .or_insert_with(|| HostRoom::new(HostStatusRecord::default()));

            let old_host = room.host.replace(ActiveHost {
                conn_id: host_conn_id,
                tx,
                cancel_tx,
            });
            let drained_peers: Vec<PeerEntry> = room.peers.drain().map(|(_, peer)| peer).collect();
            room.next_session = 1;
            room.status = HostStatusRecord {
                state: HostState::Online,
                last_online_at: Some(now_ms),
            };

            let evicted_watchers = broadcast_status_locked(&host_id, room);
            (old_host, drained_peers, evicted_watchers)
        };

        if let Some(old) = old_host {
            let _ = old
                .cancel_tx
                .send_replace(Some((1000, "superseded by new host connection")));
        }
        for peer in drained_peers {
            let _ = peer
                .cancel_tx
                .send_replace(Some((1000, "host reconnected")));
        }
        for cancel in evicted_watchers {
            let _ = cancel.send_replace(Some((1008, "slow watcher")));
        }

        HostRegistration {
            host_id,
            host_conn_id,
        }
    }

    /// Updates `lastOnlineAt` if `host_conn_id` is still the active online host.
    pub fn touch_host_online(&self, host_id: &str, host_conn_id: u64) {
        let mut rooms = self.lock_rooms();
        if let Some(room) = rooms.get_mut(host_id)
            && let Some(ref host) = room.host
            && host.conn_id == host_conn_id
            && room.status.state == HostState::Online
        {
            room.status.last_online_at = Some(now_unix_ms());
        }
    }

    /// Capture the exact writer's cancellation handle before waiting on a full
    /// queue. A reconnect reuses the host ID and can even reuse session numbers.
    pub(crate) fn host_cancel_for_writer(
        &self,
        host_id: &str,
        writer: &mpsc::Sender<OutboundMessage>,
    ) -> Option<watch::Sender<CloseSignal>> {
        let rooms = self.lock_rooms();
        let host = rooms.get(host_id)?.host.as_ref()?;
        host.tx.same_channel(writer).then(|| host.cancel_tx.clone())
    }

    /// Records an explicit host departure state (`sleeping`, `exited`, `restarting`),
    /// disconnects all currently attached peers, and notifies watchers.
    ///
    /// Returns `true` if the state was updated for the active host connection.
    pub fn set_host_departure_state(
        &self,
        host_id: &str,
        host_conn_id: u64,
        departure: DepartureHostState,
    ) -> bool {
        let (updated, drained_peers, evicted_watchers) = {
            let mut rooms = self.lock_rooms();
            let Some(room) = rooms.get_mut(host_id) else {
                return false;
            };
            let is_current = room
                .host
                .as_ref()
                .is_some_and(|host| host.conn_id == host_conn_id);
            if !is_current {
                return false;
            }

            room.status.state = departure.into();
            room.status.last_online_at = Some(now_unix_ms());
            let drained_peers: Vec<PeerEntry> = room.peers.drain().map(|(_, peer)| peer).collect();
            let evicted_watchers = broadcast_status_locked(host_id, room);
            (true, drained_peers, evicted_watchers)
        };

        for peer in drained_peers {
            let _ = peer.cancel_tx.send_replace(Some((1000, "host departed")));
        }
        for cancel in evicted_watchers {
            let _ = cancel.send_replace(Some((1008, "slow watcher")));
        }

        updated
    }

    /// Cleans up a disconnecting host if it is still the active generation for `host_id`.
    ///
    /// Returns `true` if host state transitioned from `online` to `offline` and should be persisted.
    pub fn unregister_host(&self, host_id: &str, host_conn_id: u64) -> bool {
        let (should_persist, drained_peers, evicted_watchers) = {
            let mut rooms = self.lock_rooms();
            let Some(room) = rooms.get_mut(host_id) else {
                return false;
            };
            let is_current = room
                .host
                .as_ref()
                .is_some_and(|host| host.conn_id == host_conn_id);
            if !is_current {
                return false;
            }

            room.host = None;
            let drained_peers: Vec<PeerEntry> = room.peers.drain().map(|(_, peer)| peer).collect();

            let (should_persist, evicted_watchers) = if room.status.state == HostState::Online {
                room.status.state = HostState::Offline;
                let evicted = broadcast_status_locked(host_id, room);
                (true, evicted)
            } else {
                // Preserve explicit departure states (`sleeping` / `exited` / `restarting`).
                (false, Vec::new())
            };

            if room.is_ephemeral_empty() {
                rooms.remove(host_id);
            }
            (should_persist, drained_peers, evicted_watchers)
        };

        for peer in drained_peers {
            let _ = peer
                .cancel_tx
                .send_replace(Some((1000, "host disconnected")));
        }
        for cancel in evicted_watchers {
            let _ = cancel.send_replace(Some((1008, "slow watcher")));
        }

        should_persist
    }

    /// Attaches a peer to an online host.
    ///
    /// Strictly guarantees ordering:
    /// 1. `relay.result { status: "ok" }` is placed into `peer_tx` slot #0 before any host
    ///    binary frame can be routed to `peer_tx`.
    /// 2. `relay.open { session }` is placed into `host_tx` before returning `Ok`, ensuring
    ///    it precedes any binary frame subsequently sent by the peer.
    pub fn attach_peer(
        &self,
        host_id: &str,
        peer_tx: mpsc::Sender<OutboundMessage>,
        peer_cancel_tx: watch::Sender<CloseSignal>,
    ) -> Result<AttachedPeer, RelayResultStatus> {
        let peer_conn_id = self.alloc_conn_id();
        let peer_ok_json = encode_frame(&ServerFrame::peer_ok());

        let mut rooms = self.lock_rooms();
        let Some(room) = rooms.get_mut(host_id) else {
            return Err(RelayResultStatus::Offline);
        };
        if room.status.state != HostState::Online {
            return Err(RelayResultStatus::Offline);
        }
        let Some(ref host) = room.host else {
            return Err(RelayResultStatus::Offline);
        };
        if room.peers.len() >= self.config.max_peers_per_host {
            return Err(RelayResultStatus::Busy);
        }

        let host_conn_id = host.conn_id;
        let host_tx = host.tx.clone();
        let Some(session) = room.allocate_session() else {
            return Err(RelayResultStatus::Busy);
        };

        // Enqueue `relay.result` onto the peer's writer queue before registering the peer.
        if peer_tx
            .try_send(OutboundMessage::Text(peer_ok_json))
            .is_err()
        {
            return Err(RelayResultStatus::Busy);
        }

        // Send `relay.open` to the host BEFORE letting the peer send or receive binary frames.
        let open_json = encode_frame(&ServerFrame::Open { session });
        match host_tx.try_send(OutboundMessage::Text(open_json)) {
            Ok(()) => {}
            Err(TrySendError::Closed(_)) => return Err(RelayResultStatus::Offline),
            Err(TrySendError::Full(_)) => return Err(RelayResultStatus::Busy),
        }

        room.peers.insert(
            session,
            PeerEntry {
                conn_id: peer_conn_id,
                tx: peer_tx,
                cancel_tx: peer_cancel_tx,
            },
        );

        Ok(AttachedPeer {
            host_id: host_id.to_owned(),
            host_conn_id,
            peer_conn_id,
            session,
            host_tx,
        })
    }

    /// Removes a peer on disconnect and optionally returns the host's outbound channel
    /// so the caller can deliver `relay.close { session }`.
    pub fn unregister_peer(
        &self,
        host_id: &str,
        host_conn_id: u64,
        session: u32,
        peer_conn_id: u64,
        notify_host: bool,
    ) -> Option<mpsc::Sender<OutboundMessage>> {
        let mut rooms = self.lock_rooms();
        let room = rooms.get_mut(host_id)?;
        let host = room.host.as_ref()?;
        if host.conn_id != host_conn_id {
            return None;
        }
        let matches_peer = room
            .peers
            .get(&session)
            .is_some_and(|peer| peer.conn_id == peer_conn_id);
        if !matches_peer {
            return None;
        }
        room.peers.remove(&session);
        if notify_host {
            Some(host.tx.clone())
        } else {
            None
        }
    }

    /// Disconnects a specific peer session requested by the host via `relay.close`.
    pub fn kick_peer_by_host(&self, host_id: &str, host_conn_id: u64, session: u32) -> bool {
        let removed = {
            let mut rooms = self.lock_rooms();
            let Some(room) = rooms.get_mut(host_id) else {
                return false;
            };
            let is_current = room
                .host
                .as_ref()
                .is_some_and(|host| host.conn_id == host_conn_id);
            if !is_current {
                return false;
            }
            room.peers.remove(&session)
        };

        if let Some(peer) = removed {
            let _ = peer.cancel_tx.send_replace(Some((1000, "closed by host")));
            true
        } else {
            false
        }
    }

    /// Routes a decrypted-free ciphertext frame from a host to a peer using non-blocking
    /// `try_send`. If the peer's bounded queue is full or closed, the peer is immediately
    /// evicted so slow peers can never block the host or other peers.
    pub fn forward_host_to_peer(
        &self,
        host_id: &str,
        host_conn_id: u64,
        session: u32,
        ciphertext: Bytes,
    ) -> ForwardToPeerOutcome {
        let mut rooms = self.lock_rooms();
        let Some(room) = rooms.get_mut(host_id) else {
            return ForwardToPeerOutcome::HostSuperseded;
        };
        let Some(ref host) = room.host else {
            return ForwardToPeerOutcome::HostSuperseded;
        };
        if host.conn_id != host_conn_id {
            return ForwardToPeerOutcome::HostSuperseded;
        }
        let Some(peer) = room.peers.get(&session) else {
            return ForwardToPeerOutcome::NoSuchSession;
        };

        match peer.tx.try_send(OutboundMessage::Binary(ciphertext)) {
            Ok(()) => ForwardToPeerOutcome::Delivered,
            Err(TrySendError::Full(_) | TrySendError::Closed(_)) => {
                let host_tx = host.tx.clone();
                if let Some(evicted) = room.peers.remove(&session) {
                    ForwardToPeerOutcome::SlowPeerEvicted {
                        cancel_tx: evicted.cancel_tx,
                        host_tx,
                    }
                } else {
                    ForwardToPeerOutcome::NoSuchSession
                }
            }
        }
    }

    /// Attaches a status watcher for `host_id` and immediately enqueues the initial
    /// `relay.status` snapshot onto `watcher_tx`.
    pub fn attach_watcher(
        &self,
        host_id: String,
        watcher_tx: mpsc::Sender<OutboundMessage>,
        watcher_cancel_tx: watch::Sender<CloseSignal>,
    ) -> Result<AttachedWatcher, RelayResultStatus> {
        let watcher_conn_id = self.alloc_conn_id();
        let mut rooms = self.lock_rooms();
        let room = rooms
            .entry(host_id.clone())
            .or_insert_with(|| HostRoom::new(HostStatusRecord::default()));

        if room.watchers.len() >= self.config.max_watchers_per_host {
            if room.is_ephemeral_empty() {
                rooms.remove(&host_id);
            }
            return Err(RelayResultStatus::Busy);
        }

        let initial_frame = ServerFrame::status(
            host_id.clone(),
            room.status.state,
            room.status.last_online_at,
        );
        if watcher_tx
            .try_send(OutboundMessage::Text(encode_frame(&initial_frame)))
            .is_err()
        {
            if room.is_ephemeral_empty() {
                rooms.remove(&host_id);
            }
            return Err(RelayResultStatus::Busy);
        }

        room.watchers.insert(
            watcher_conn_id,
            WatcherEntry {
                tx: watcher_tx,
                cancel_tx: watcher_cancel_tx,
            },
        );

        Ok(AttachedWatcher {
            host_id,
            watcher_conn_id,
        })
    }

    /// Removes a watcher on disconnect and garbage-collects empty ephemeral rooms.
    pub fn unregister_watcher(&self, host_id: &str, watcher_conn_id: u64) {
        let mut rooms = self.lock_rooms();
        let should_remove_room = if let Some(room) = rooms.get_mut(host_id) {
            room.watchers.remove(&watcher_conn_id);
            room.is_ephemeral_empty()
        } else {
            false
        };
        if should_remove_room {
            rooms.remove(host_id);
        }
    }

    /// Produces a deterministic snapshot of persisted host statuses.
    #[must_use]
    pub fn snapshot_statuses(&self) -> BTreeMap<String, HostStatusRecord> {
        let rooms = self.lock_rooms();
        rooms
            .iter()
            .filter(|(_, room)| {
                room.status.state != HostState::Offline || room.status.last_online_at.is_some()
            })
            .map(|(host_id, room)| (host_id.clone(), room.status))
            .collect()
    }

    /// Atomically persists the current host statuses to `--status-file` (if configured).
    pub async fn persist_statuses(&self) {
        if let Err(err) = self
            .status_store
            .persist_latest_with(|| self.snapshot_statuses())
            .await
        {
            tracing::error!(error = %err, "failed to persist relay status file");
        }
    }

    /// Gracefully shuts down all active connections, marks online hosts offline
    /// (preserving explicit departure states), and flushes `--status-file`.
    pub async fn shutdown_all(&self) {
        let _ = self.shutdown_tx.send_replace(true);

        let cancels: Vec<watch::Sender<CloseSignal>> = {
            let mut rooms = self.lock_rooms();
            let mut all_cancels = Vec::new();

            for room in rooms.values_mut() {
                if let Some(host) = room.host.take() {
                    all_cancels.push(host.cancel_tx);
                }
                for (_, peer) in room.peers.drain() {
                    all_cancels.push(peer.cancel_tx);
                }
                for (_, watcher) in room.watchers.drain() {
                    all_cancels.push(watcher.cancel_tx);
                }
                if room.status.state == HostState::Online {
                    room.status.state = HostState::Offline;
                }
            }
            all_cancels
        };

        for cancel in cancels {
            let _ = cancel.send_replace(Some((1001, "relay shutting down")));
        }

        self.persist_statuses().await;
    }
}

fn broadcast_status_locked(host_id: &str, room: &mut HostRoom) -> Vec<watch::Sender<CloseSignal>> {
    if room.watchers.is_empty() {
        return Vec::new();
    }

    let encoded = encode_frame(&ServerFrame::status(
        host_id.to_owned(),
        room.status.state,
        room.status.last_online_at,
    ));

    let mut slow_ids = Vec::new();
    for (&watcher_id, watcher) in &room.watchers {
        if watcher
            .tx
            .try_send(OutboundMessage::Text(encoded.clone()))
            .is_err()
        {
            slow_ids.push(watcher_id);
        }
    }

    let mut evicted = Vec::with_capacity(slow_ids.len());
    for watcher_id in slow_ids {
        if let Some(watcher) = room.watchers.remove(&watcher_id) {
            evicted.push(watcher.cancel_tx);
        }
    }
    evicted
}

/// Serializes a [`ServerFrame`] to compact JSON.
#[must_use]
pub fn encode_frame(frame: &ServerFrame) -> String {
    serde_json::to_string(frame).unwrap_or_else(|err| {
        tracing::error!(error = %err, "failed to serialize server frame");
        String::from("{\"type\":\"relay.result\",\"version\":1,\"status\":\"invalid-request\"}")
    })
}

fn now_unix_ms() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_allocator_skips_zero_and_active_sessions_on_wraparound() {
        let mut room = HostRoom::new(HostStatusRecord::default());
        room.next_session = u32::MAX;
        assert_eq!(room.allocate_session(), Some(u32::MAX));
        let (tx1, _rx1) = mpsc::channel(1);
        let (cancel1, _crx1) = watch::channel(None);
        room.peers.insert(
            1,
            PeerEntry {
                conn_id: 10,
                tx: tx1,
                cancel_tx: cancel1,
            },
        );
        // After u32::MAX, wraps past 0, skips active session 1, yields 2.
        assert_eq!(room.allocate_session(), Some(2));
    }

    #[test]
    fn ephemeral_room_is_cleaned_up_when_watchers_leave() {
        let state = RelayState::new(RelayConfig::for_testing(Some("tok"))).expect("state");
        let host_id = "a".repeat(64);
        let (tx, _rx) = mpsc::channel(4);
        let (cancel, _crx) = watch::channel(None);
        let attached = state
            .attach_watcher(host_id.clone(), tx, cancel)
            .expect("attach");
        assert_eq!(state.lock_rooms().len(), 1);
        state.unregister_watcher(&attached.host_id, attached.watcher_conn_id);
        assert!(state.lock_rooms().is_empty());
    }
}
