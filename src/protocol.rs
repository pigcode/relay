use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Current relay wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default WebSocket Ping / host heartbeat interval in seconds.
pub const DEFAULT_HEARTBEAT_SECONDS: u64 = 25;

/// Default first-frame handshake read timeout in seconds.
pub const DEFAULT_CONTROL_TIMEOUT_SECONDS: u64 = 5;

/// Maximum UTF-8 byte length of any JSON text control frame.
pub const MAX_CONTROL_BYTES: usize = 8_192;

/// Maximum Noise ciphertext frame size in bytes (Noise rev 34 hard limit).
pub const MAX_CIPHERTEXT_BYTES: usize = 65_535;

/// Fixed 4-byte BigEndian session prefix on host-side binary frames.
pub const SESSION_PREFIX_BYTES: usize = 4;

/// Maximum binary frame size on host-side WebSocket connections (`4 + 65_535`).
pub const MAX_HOST_BINARY_BYTES: usize = SESSION_PREFIX_BYTES + MAX_CIPHERTEXT_BYTES;

/// Default maximum concurrent peers per host.
pub const DEFAULT_MAX_PEERS_PER_HOST: usize = 32;

/// Default maximum concurrent status watchers per host.
pub const DEFAULT_MAX_WATCHERS_PER_HOST: usize = 32;

/// Default bounded per-connection outbound queue capacity.
pub const DEFAULT_OUTBOUND_QUEUE_CAPACITY: usize = 64;

/// Capability string for host online status notifications and application heartbeats.
pub const CAPABILITY_STATUS: &str = "status";

/// Capability string reserved for the pluggable APNs push notification extension.
pub const CAPABILITY_APNS: &str = "apns";

/// Maximum WebSocket transport message/frame ceiling so oversized protocol frames
/// slightly above protocol limits are rejected cleanly by our application validator,
/// while giant DoS frames are still dropped at the WS framing layer.
pub const WS_TRANSPORT_MAX_BYTES: usize = 128 * 1024;

/// Response payload for `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthzResponse {
    pub status: String,
    pub version: u32,
}

impl HealthzResponse {
    #[must_use]
    pub fn ok_v1() -> Self {
        Self {
            status: "ok".to_owned(),
            version: PROTOCOL_VERSION,
        }
    }
}

/// First JSON text frame sent by any client on `GET /ws/v1/connect`.
/// Unknown fields are ignored for forward compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ClientInitFrame {
    #[serde(rename = "relay.probe")]
    Probe { version: u32, token: String },
    #[serde(rename = "relay.host")]
    Host {
        version: u32,
        token: String,
        #[serde(rename = "hostId")]
        host_id: String,
        #[serde(default)]
        capabilities: Vec<String>,
    },
    #[serde(rename = "relay.peer")]
    Peer {
        version: u32,
        token: String,
        #[serde(rename = "hostId")]
        host_id: String,
    },
    #[serde(rename = "relay.watch")]
    Watch {
        version: u32,
        token: String,
        #[serde(rename = "hostId")]
        host_id: String,
    },
}

/// Result status returned in `relay.probeResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeStatus {
    Ok,
    TokenRejected,
    Incompatible,
}

/// Result status returned in `relay.result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelayResultStatus {
    Ok,
    TokenRejected,
    Incompatible,
    InvalidRequest,
    Offline,
    Busy,
}

/// APNs environment identifier reserved for future push extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApnsEnvironment {
    Sandbox,
    Production,
}

/// Optional APNs extension block inside `relay.result.extensions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApnsExtensionDescriptor {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<ApnsEnvironment>,
}

/// Optional extensions object returned on host registration `relay.result`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayExtensions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apns: Option<ApnsExtensionDescriptor>,
}

/// Host online lifecycle state exposed by `relay.status` and persisted to `--status-file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostState {
    Online,
    Offline,
    Sleeping,
    Exited,
    Restarting,
}

impl HostState {
    /// Returns true if this state is an explicit departure state declared by the host.
    #[must_use]
    pub const fn is_explicit_departure(self) -> bool {
        matches!(self, Self::Sleeping | Self::Exited | Self::Restarting)
    }

    /// Applies relay restart recovery semantics: explicit departure states are preserved,
    /// while `online` and `offline` reset to `offline`.
    #[must_use]
    pub const fn recover_after_restart(self) -> Self {
        if self.is_explicit_departure() {
            self
        } else {
            Self::Offline
        }
    }
}

/// Explicit host departure states accepted in `relay.hostState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DepartureHostState {
    Sleeping,
    Exited,
    Restarting,
}

impl From<DepartureHostState> for HostState {
    fn from(value: DepartureHostState) -> Self {
        match value {
            DepartureHostState::Sleeping => Self::Sleeping,
            DepartureHostState::Exited => Self::Exited,
            DepartureHostState::Restarting => Self::Restarting,
        }
    }
}

/// Payload for host-to-relay `relay.push` extension frame.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApnsPushRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<serde_json::Value>,
}

/// Status returned in `relay.pushResult`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApnsPushStatus {
    Disabled,
    Accepted,
    Rejected,
}

/// Known post-registration control frames sent from a registered host to the relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum HostControlFrame {
    #[serde(rename = "relay.ping")]
    Ping,
    #[serde(rename = "relay.close")]
    Close { session: u32 },
    #[serde(rename = "relay.hostState")]
    HostState { state: DepartureHostState },
    #[serde(rename = "relay.push")]
    Push(ApnsPushRequest),
}

/// Parsed outcome for an incoming post-registration text frame from a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedHostTextFrame {
    Known(HostControlFrame),
    /// Unknown forward-compatible extension frame type (ignored without disconnecting).
    UnknownExtension(String),
}

/// All JSON text frames sent from the relay to hosts, peers, probes, or watchers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerFrame {
    #[serde(rename = "relay.probeResult")]
    ProbeResult { version: u32, status: ProbeStatus },
    #[serde(rename = "relay.result")]
    Result {
        version: u32,
        status: RelayResultStatus,
        #[serde(
            rename = "heartbeatSeconds",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        heartbeat_seconds: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capabilities: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extensions: Option<RelayExtensions>,
    },
    #[serde(rename = "relay.open")]
    Open { session: u32 },
    #[serde(rename = "relay.close")]
    Close { session: u32 },
    #[serde(rename = "relay.pong")]
    Pong,
    #[serde(rename = "relay.status")]
    Status {
        #[serde(rename = "hostId")]
        host_id: String,
        state: HostState,
        #[serde(rename = "lastOnlineAt")]
        last_online_at: Option<i64>,
    },
    #[serde(rename = "relay.pushResult")]
    PushResult {
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        status: ApnsPushStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    #[serde(rename = "relay.pushInvalid")]
    PushInvalid {
        #[serde(
            rename = "deviceToken",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        device_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl ServerFrame {
    #[must_use]
    pub const fn probe_result(status: ProbeStatus) -> Self {
        Self::ProbeResult {
            version: PROTOCOL_VERSION,
            status,
        }
    }

    #[must_use]
    pub const fn result_error(status: RelayResultStatus) -> Self {
        Self::Result {
            version: PROTOCOL_VERSION,
            status,
            heartbeat_seconds: None,
            capabilities: None,
            extensions: None,
        }
    }

    #[must_use]
    pub const fn peer_ok() -> Self {
        Self::Result {
            version: PROTOCOL_VERSION,
            status: RelayResultStatus::Ok,
            heartbeat_seconds: None,
            capabilities: None,
            extensions: None,
        }
    }

    #[must_use]
    pub fn host_ok(
        heartbeat_seconds: u64,
        capabilities: Vec<String>,
        extensions: RelayExtensions,
    ) -> Self {
        Self::Result {
            version: PROTOCOL_VERSION,
            status: RelayResultStatus::Ok,
            heartbeat_seconds: Some(heartbeat_seconds),
            capabilities: Some(capabilities),
            extensions: Some(extensions),
        }
    }

    #[must_use]
    pub fn status(host_id: String, state: HostState, last_online_at: Option<i64>) -> Self {
        Self::Status {
            host_id,
            state,
            last_online_at,
        }
    }
}

/// Errors encountered when parsing text control frames.
#[derive(Debug, Error)]
pub enum ControlFrameError {
    #[error("control frame exceeds maximum size of {MAX_CONTROL_BYTES} bytes")]
    TooLarge,
    #[error("invalid JSON control frame: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("control frame must be a JSON object with a string 'type' field")]
    MissingTypeField,
}

/// Parses an initial client JSON text frame with size validation.
pub fn parse_client_init_frame(text: &str) -> Result<ClientInitFrame, ControlFrameError> {
    if text.len() > MAX_CONTROL_BYTES {
        return Err(ControlFrameError::TooLarge);
    }
    Ok(serde_json::from_str(text)?)
}

/// Parses a post-registration host JSON text frame.
/// Known frame types are strictly validated; unknown `type` strings are returned as
/// `ParsedHostTextFrame::UnknownExtension` for forward compatibility.
pub fn parse_host_control_frame(text: &str) -> Result<ParsedHostTextFrame, ControlFrameError> {
    if text.len() > MAX_CONTROL_BYTES {
        return Err(ControlFrameError::TooLarge);
    }
    let value: serde_json::Value = serde_json::from_str(text)?;
    let frame_type = value
        .as_object()
        .and_then(|obj| obj.get("type"))
        .and_then(serde_json::Value::as_str)
        .ok_or(ControlFrameError::MissingTypeField)?;

    match frame_type {
        "relay.ping" | "relay.close" | "relay.hostState" | "relay.push" => {
            let parsed: HostControlFrame = serde_json::from_value(value)?;
            Ok(ParsedHostTextFrame::Known(parsed))
        }
        other => Ok(ParsedHostTextFrame::UnknownExtension(other.to_owned())),
    }
}

/// Validates that `host_id` is a 64-character lowercase hexadecimal string
/// (SHA-256 fingerprint of the host's 32-byte static public key).
#[must_use]
pub fn is_valid_host_id(host_id: &str) -> bool {
    host_id.len() == 64
        && host_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Errors encountered when validating or framing binary blind-forward payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum BinaryFrameError {
    #[error("session id must be non-zero")]
    ZeroSession,
    #[error("ciphertext must be between 1 and {MAX_CIPHERTEXT_BYTES} bytes, got {0}")]
    InvalidCiphertextLength(usize),
    #[error("host binary frame must be between 5 and {MAX_HOST_BINARY_BYTES} bytes, got {0}")]
    InvalidHostFrameLength(usize),
}

/// Validates a raw ciphertext binary frame received from a peer (`1..=65535` bytes).
pub fn validate_peer_ciphertext(ciphertext: &[u8]) -> Result<(), BinaryFrameError> {
    if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(BinaryFrameError::InvalidCiphertextLength(ciphertext.len()));
    }
    Ok(())
}

/// Encodes a host-bound binary frame: `u32_be(session) || ciphertext`.
pub fn encode_host_binary_frame(
    session: u32,
    ciphertext: &[u8],
) -> Result<Bytes, BinaryFrameError> {
    if session == 0 {
        return Err(BinaryFrameError::ZeroSession);
    }
    validate_peer_ciphertext(ciphertext)?;
    let mut buf = BytesMut::with_capacity(SESSION_PREFIX_BYTES + ciphertext.len());
    buf.put_u32(session);
    buf.put_slice(ciphertext);
    Ok(buf.freeze())
}

/// Decodes a host-originated binary frame (`5..=65539` bytes) into `(session, ciphertext)`.
pub fn decode_host_binary_frame(frame: &[u8]) -> Result<(u32, &[u8]), BinaryFrameError> {
    if frame.len() < SESSION_PREFIX_BYTES + 1 || frame.len() > MAX_HOST_BINARY_BYTES {
        return Err(BinaryFrameError::InvalidHostFrameLength(frame.len()));
    }
    let prefix: [u8; SESSION_PREFIX_BYTES] = [frame[0], frame[1], frame[2], frame[3]];
    let session = u32::from_be_bytes(prefix);
    if session == 0 {
        return Err(BinaryFrameError::ZeroSession);
    }
    Ok((session, &frame[SESSION_PREFIX_BYTES..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_id_validation_enforces_64_lowercase_hex() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(is_valid_host_id(&valid));
        assert!(!is_valid_host_id(&valid.to_uppercase()));
        assert!(!is_valid_host_id(&valid[..63]));
        assert!(!is_valid_host_id(&format!("{valid}0")));
        assert!(!is_valid_host_id(&"g".repeat(64)));
    }

    #[test]
    fn binary_frame_boundaries_match_spec() {
        assert_eq!(
            validate_peer_ciphertext(&[]),
            Err(BinaryFrameError::InvalidCiphertextLength(0))
        );
        assert!(validate_peer_ciphertext(&[0xaa]).is_ok());
        assert!(validate_peer_ciphertext(&vec![0xbb; MAX_CIPHERTEXT_BYTES]).is_ok());
        assert_eq!(
            validate_peer_ciphertext(&vec![0xbb; MAX_CIPHERTEXT_BYTES + 1]),
            Err(BinaryFrameError::InvalidCiphertextLength(
                MAX_CIPHERTEXT_BYTES + 1
            ))
        );

        assert_eq!(
            encode_host_binary_frame(0, &[1, 2, 3]),
            Err(BinaryFrameError::ZeroSession)
        );
        let encoded = encode_host_binary_frame(0x0102_0304, &[0xde, 0xad]).expect("encode");
        assert_eq!(&encoded[..4], &[0x01, 0x02, 0x03, 0x04]);
        let (session, ct) = decode_host_binary_frame(&encoded).expect("decode");
        assert_eq!(session, 0x0102_0304);
        assert_eq!(ct, &[0xde, 0xad]);

        let max_encoded =
            encode_host_binary_frame(1, &vec![0x42; MAX_CIPHERTEXT_BYTES]).expect("max encode");
        assert_eq!(max_encoded.len(), MAX_HOST_BINARY_BYTES);
        let (session, ct) = decode_host_binary_frame(&max_encoded).expect("max decode");
        assert_eq!(session, 1);
        assert_eq!(ct.len(), MAX_CIPHERTEXT_BYTES);

        assert_eq!(
            decode_host_binary_frame(&[0, 0, 0, 1]),
            Err(BinaryFrameError::InvalidHostFrameLength(4))
        );
        assert_eq!(
            decode_host_binary_frame(&[0, 0, 0, 0, 0xff]),
            Err(BinaryFrameError::ZeroSession)
        );
        assert_eq!(
            decode_host_binary_frame(&vec![1; MAX_HOST_BINARY_BYTES + 1]),
            Err(BinaryFrameError::InvalidHostFrameLength(
                MAX_HOST_BINARY_BYTES + 1
            ))
        );
    }

    #[test]
    fn relay_status_always_serializes_last_online_at_null() {
        let frame = ServerFrame::status("a".repeat(64), HostState::Offline, None);
        let value = serde_json::to_value(&frame).expect("serialize");
        assert_eq!(value["type"], "relay.status");
        assert_eq!(value["state"], "offline");
        assert!(value.get("lastOnlineAt").is_some());
        assert!(value["lastOnlineAt"].is_null());
    }

    #[test]
    fn host_ok_result_serializes_expected_fields() {
        let frame = ServerFrame::host_ok(
            DEFAULT_HEARTBEAT_SECONDS,
            vec![CAPABILITY_STATUS.to_owned()],
            RelayExtensions::default(),
        );
        let value = serde_json::to_value(&frame).expect("serialize");
        assert_eq!(
            value,
            serde_json::json!({
                "type": "relay.result",
                "version": 1,
                "status": "ok",
                "heartbeatSeconds": 25,
                "capabilities": ["status"],
                "extensions": {}
            })
        );
    }

    #[test]
    fn peer_ok_and_error_results_omit_optional_fields() {
        let peer_ok = serde_json::to_value(ServerFrame::peer_ok()).expect("serialize");
        assert_eq!(
            peer_ok,
            serde_json::json!({
                "type": "relay.result",
                "version": 1,
                "status": "ok"
            })
        );

        let err = serde_json::to_value(ServerFrame::result_error(RelayResultStatus::Busy))
            .expect("serialize");
        assert_eq!(
            err,
            serde_json::json!({
                "type": "relay.result",
                "version": 1,
                "status": "busy"
            })
        );
    }

    #[test]
    fn forward_compatibility_ignores_unknown_fields_and_extension_frames() {
        let raw = r#"{"type":"relay.probe","version":1,"token":"t","extraFutureField":true}"#;
        let frame = parse_client_init_frame(raw).expect("ignore unknown field");
        assert_eq!(
            frame,
            ClientInitFrame::Probe {
                version: 1,
                token: "t".to_owned()
            }
        );

        let ext = parse_host_control_frame(r#"{"type":"relay.futureExt","payload":123}"#)
            .expect("parse unknown extension");
        assert_eq!(
            ext,
            ParsedHostTextFrame::UnknownExtension("relay.futureExt".to_owned())
        );
    }
}
