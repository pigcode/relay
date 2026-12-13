use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Debug};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;

use crate::config::{ApnsConfig, is_valid_bundle_id};
use crate::protocol::{
    ApnsEnvironment, ApnsExtensionDescriptor, ApnsPushRequest, ApnsPushStatus, ServerFrame,
    is_valid_host_id,
};

/// Apple production APNs HTTP/2 base URL.
pub const APPLE_APNS_PRODUCTION_BASE: &str = "https://api.push.apple.com";

/// Apple sandbox APNs HTTP/2 base URL.
pub const APPLE_APNS_SANDBOX_BASE: &str = "https://api.sandbox.push.apple.com";

/// APNs ES256 provider JWT cache lifetime (Apple allows up to 60 minutes; refresh at 45m).
pub const APNS_JWT_TTL: Duration = Duration::from_secs(45 * 60);

/// HTTP request timeout for each APNs delivery attempt.
pub const APNS_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-host sliding-window push rate limit (maximum requests per window).
pub const APNS_RATE_LIMIT_MAX_PUSHES: usize = 30;

/// Per-host sliding-window push rate limit duration.
pub const APNS_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Global cap on concurrent in-flight APNs HTTP requests.
const MAX_INFLIGHT_APNS_REQUESTS: usize = 64;

/// Maximum time a push waits for a global in-flight APNs slot before failing fast.
const APNS_INFLIGHT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum title length (Unicode scalar values) accepted in `relay.push`.
const MAX_NOTIFICATION_TITLE_CHARS: usize = 128;

/// Maximum body length (Unicode scalar values) accepted in `relay.push`.
const MAX_NOTIFICATION_BODY_CHARS: usize = 256;

/// Maximum metadata identifier length (`threadId`, `runId`, `requestId`).
const MAX_METADATA_ID_CHARS: usize = 128;

/// Minimum/maximum ASCII hex length for an APNs device token.
const MIN_DEVICE_TOKEN_HEX_LEN: usize = 64;
const MAX_DEVICE_TOKEN_HEX_LEN: usize = 200;

/// Errors returned when constructing [`LiveApnsProvider`].
#[derive(Debug, Error)]
pub enum ApnsError {
    #[error("failed to read APNs private key from '{path}': {source}")]
    ReadKeyFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid APNs PKCS#8 ES256 private key: {0}")]
    InvalidPrivateKey(String),
    #[error("failed to initialize APNs HTTP/2 client: {0}")]
    HttpClient(String),
}

/// Pluggable boundary for the APNs push notification extension.
pub trait ApnsProvider: Send + Sync + Debug {
    /// Returns whether APNs push delivery is enabled on this relay instance.
    fn is_enabled(&self) -> bool;

    /// Returns the optional `extensions.apns` descriptor to include in `relay.result`
    /// when a host registers.
    fn host_descriptor(
        &self,
        host_id: &str,
        requested_apns: bool,
    ) -> Option<ApnsExtensionDescriptor>;

    /// Handles a `relay.push` extension frame from an authenticated host and returns
    /// one or more server frames to forward back to that host in order (for example,
    /// `[PushResult(Rejected), PushInvalid]` when APNs reports a permanently invalid token).
    fn handle_push<'a>(
        &'a self,
        host_id: &'a str,
        request: ApnsPushRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<ServerFrame>> + Send + 'a>>;
}

/// Default APNs extension implementation that cleanly reports APNs as disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledApnsProvider;

impl ApnsProvider for DisabledApnsProvider {
    fn is_enabled(&self) -> bool {
        false
    }

    fn host_descriptor(
        &self,
        _host_id: &str,
        requested_apns: bool,
    ) -> Option<ApnsExtensionDescriptor> {
        if requested_apns {
            Some(ApnsExtensionDescriptor {
                enabled: false,
                challenge: None,
                environments: Vec::new(),
            })
        } else {
            None
        }
    }

    fn handle_push<'a>(
        &'a self,
        _host_id: &'a str,
        request: ApnsPushRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<ServerFrame>> + Send + 'a>> {
        Box::pin(async move {
            vec![ServerFrame::PushResult {
                request_id: request.request_id,
                status: ApnsPushStatus::Disabled,
                message: Some("APNs push extension is disabled on this relay".to_owned()),
            }]
        })
    }
}

#[derive(Clone)]
struct CachedJwt {
    token: String,
    issued_at: Instant,
    issued_at_secs: u64,
}

/// Accepted requests are ordered by time across hosts. Expiry only visits
/// entries leaving the window; a busy relay never scans every active host
/// while holding the shared limiter lock.
#[derive(Default)]
struct PushWindow {
    counts: HashMap<Arc<str>, usize>,
    accepted: VecDeque<(Instant, Arc<str>)>,
}

impl PushWindow {
    fn admit(&mut self, host_id: &str, now: Instant) -> bool {
        while let Some((then, host)) = self.accepted.front() {
            if now.saturating_duration_since(*then) < APNS_RATE_LIMIT_WINDOW {
                break;
            }
            if let Some(count) = self.counts.get_mut(host) {
                *count -= 1;
                if *count == 0 {
                    self.counts.remove(host);
                }
            }
            self.accepted.pop_front();
        }
        let host = match self.counts.get_key_value(host_id) {
            Some((_, &count)) if count >= APNS_RATE_LIMIT_MAX_PUSHES => return false,
            Some((key, _)) => Arc::clone(key),
            None => Arc::from(host_id),
        };
        *self.counts.entry(Arc::clone(&host)).or_default() += 1;
        self.accepted.push_back((now, host));
        true
    }
}

/// Production pure-Rust APNs HTTP/2 provider with ES256 JWT signing and per-host rate limiting.
pub struct LiveApnsProvider {
    signing_key: SigningKey,
    key_id: String,
    team_id: String,
    default_bundle_id: String,
    environments: Vec<ApnsEnvironment>,
    endpoint_override: Option<String>,
    http: reqwest::Client,
    jwt_cache: Mutex<Option<CachedJwt>>,
    rate_limits: Mutex<PushWindow>,
    inflight: Arc<Semaphore>,
}

impl fmt::Debug for LiveApnsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveApnsProvider")
            .field("key_id", &self.key_id)
            .field("team_id", &self.team_id)
            .field("default_bundle_id", &self.default_bundle_id)
            .field("environments", &self.environments)
            .field("custom_endpoint", &self.endpoint_override.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPushTarget {
    device_token: String,
    environment: ApnsEnvironment,
    #[serde(default)]
    bundle_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPushNotification {
    event: String,
    title: String,
    body: String,
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    run_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

struct ValidatedPush {
    request_id: Option<String>,
    device_token: String,
    environment: ApnsEnvironment,
    bundle_id: String,
    event: String,
    priority: &'static str,
    title: String,
    body: String,
    host_id: String,
    thread_id: Option<String>,
    collapse_id: Option<String>,
    run_id: Option<String>,
    pending_request_id: Option<String>,
}

#[derive(Serialize)]
struct ApnsWirePayload<'a> {
    aps: ApsEnvelope<'a>,
    pigcode: PigcodePushData<'a>,
}

#[derive(Serialize)]
struct ApsEnvelope<'a> {
    alert: ApsAlert<'a>,
    sound: &'static str,
}

#[derive(Serialize)]
struct ApsAlert<'a> {
    title: &'a str,
    body: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PigcodePushData<'a> {
    event: &'a str,
    host_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    thread_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct ApnsErrorResponse {
    #[serde(default)]
    reason: Option<String>,
}

impl LiveApnsProvider {
    /// Loads the Apple `.p8` key file from disk and builds a [`LiveApnsProvider`].
    pub fn from_config(config: &ApnsConfig) -> Result<Self, ApnsError> {
        let pem =
            std::fs::read_to_string(&config.key_path).map_err(|source| ApnsError::ReadKeyFile {
                path: config.key_path.clone(),
                source,
            })?;
        Self::from_pem(
            &pem,
            config.key_id.clone(),
            config.team_id.clone(),
            config.bundle_id.clone(),
            config.environments.clone(),
            config.endpoint_override.clone(),
        )
    }

    /// Builds a [`LiveApnsProvider`] directly from a PKCS#8 ES256 `.p8` PEM string.
    pub fn from_pem(
        pem: &str,
        key_id: String,
        team_id: String,
        default_bundle_id: String,
        environments: Vec<ApnsEnvironment>,
        endpoint_override: Option<String>,
    ) -> Result<Self, ApnsError> {
        crate::install_crypto_provider();
        let signing_key = SigningKey::from_pkcs8_pem(pem.trim())
            .map_err(|err| ApnsError::InvalidPrivateKey(err.to_string()))?;

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(APNS_HTTP_TIMEOUT)
            .build()
            .map_err(|err| ApnsError::HttpClient(err.to_string()))?;

        Ok(Self {
            signing_key,
            key_id,
            team_id,
            default_bundle_id,
            environments,
            endpoint_override: endpoint_override
                .map(|u| u.trim().trim_end_matches('/').to_owned())
                .filter(|u| !u.is_empty()),
            http,
            jwt_cache: Mutex::new(None),
            rate_limits: Mutex::new(PushWindow::default()),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_APNS_REQUESTS)),
        })
    }

    /// Returns a cached (45-minute TTL) or freshly signed ES256 APNs provider JWT.
    ///
    /// Guards against both monotonic elapsed time and wall-clock skew (e.g., OS/VM suspend
    /// where `Instant` pauses while wall-clock `iat` ages past Apple's 60-minute limit,
    /// or backward NTP adjustments).
    #[must_use]
    pub fn current_jwt(&self) -> String {
        let now_instant = Instant::now();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut cache = self
            .jwt_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = cache.as_ref()
            && now_instant.saturating_duration_since(cached.issued_at) < APNS_JWT_TTL
            && now_secs >= cached.issued_at_secs
            && (now_secs - cached.issued_at_secs) < APNS_JWT_TTL.as_secs()
        {
            return cached.token.clone();
        }
        let token = sign_apns_jwt(&self.signing_key, &self.key_id, &self.team_id, now_secs);
        *cache = Some(CachedJwt {
            token: token.clone(),
            issued_at: now_instant,
            issued_at_secs: now_secs,
        });
        token
    }

    fn invalidate_jwt_if_matches(&self, stale_token: &str) {
        let mut cache = self
            .jwt_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache
            .as_ref()
            .is_some_and(|cached| cached.token == stale_token)
        {
            *cache = None;
        }
    }

    fn endpoint_for(&self, env: ApnsEnvironment, device_token: &str) -> String {
        let base = self.endpoint_override.as_deref().unwrap_or(match env {
            ApnsEnvironment::Production => APPLE_APNS_PRODUCTION_BASE,
            ApnsEnvironment::Sandbox => APPLE_APNS_SANDBOX_BASE,
        });
        format!("{base}/3/device/{device_token}")
    }

    fn validate_request(
        &self,
        host_id: &str,
        request: ApnsPushRequest,
    ) -> Result<ValidatedPush, String> {
        let target_val = request
            .target
            .ok_or_else(|| "missing push target".to_owned())?;
        let target: RawPushTarget = serde_json::from_value(target_val)
            .map_err(|err| format!("invalid push target: {err}"))?;

        let device_token = target.device_token.trim().to_owned();
        if !is_valid_device_token(&device_token) {
            return Err(format!(
                "invalid deviceToken: expected {MIN_DEVICE_TOKEN_HEX_LEN}..={MAX_DEVICE_TOKEN_HEX_LEN} ASCII hex chars"
            ));
        }
        if !self.environments.contains(&target.environment) {
            return Err("requested APNs environment is not enabled on this relay".to_owned());
        }
        let bundle_id = match target.bundle_id {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if !is_valid_bundle_id(&trimmed) {
                    return Err("invalid target bundleId".to_owned());
                }
                trimmed
            }
            None => self.default_bundle_id.clone(),
        };

        let notif_val = request
            .notification
            .ok_or_else(|| "missing push notification".to_owned())?;
        let notif: RawPushNotification = serde_json::from_value(notif_val)
            .map_err(|err| format!("invalid push notification: {err}"))?;

        let priority = match notif.event.as_str() {
            "approval_required" | "question_required" => "10",
            "run_completed" | "run_failed" => "5",
            other => {
                return Err(format!("unsupported notification event '{other}'"));
            }
        };

        let title = notif.title.trim().to_owned();
        if title.is_empty()
            || title.chars().count() > MAX_NOTIFICATION_TITLE_CHARS
            || title.chars().any(char::is_control)
        {
            return Err(format!(
                "invalid notification title: must be non-empty, <= {MAX_NOTIFICATION_TITLE_CHARS} chars, without control chars"
            ));
        }

        let body = notif.body.trim().to_owned();
        if body.is_empty()
            || body.chars().count() > MAX_NOTIFICATION_BODY_CHARS
            || body.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(format!(
                "invalid notification body: must be non-empty, <= {MAX_NOTIFICATION_BODY_CHARS} chars, without control chars"
            ));
        }

        if let Some(ref claimed_host) = notif.host_id
            && (!is_valid_host_id(claimed_host) || claimed_host != host_id)
        {
            return Err("notification hostId does not match authenticated host".to_owned());
        }

        let thread_id = validate_optional_id(notif.thread_id, "threadId")?;
        let collapse_id = thread_id.as_deref().map(make_apns_collapse_id);
        let run_id = validate_optional_id(notif.run_id, "runId")?;
        let pending_request_id = validate_optional_id(notif.request_id, "requestId")?;

        Ok(ValidatedPush {
            request_id: request.request_id,
            device_token,
            environment: target.environment,
            bundle_id,
            event: notif.event,
            priority,
            title,
            body,
            host_id: host_id.to_owned(),
            thread_id,
            collapse_id,
            run_id,
            pending_request_id,
        })
    }

    fn check_rate_limit(&self, host_id: &str) -> bool {
        let mut window = self
            .rate_limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Sample under the lock so records stay ordered across worker threads.
        window.admit(host_id, Instant::now())
    }

    async fn deliver(&self, push: ValidatedPush) -> Vec<ServerFrame> {
        let _permit = match tokio::time::timeout(
            APNS_INFLIGHT_ACQUIRE_TIMEOUT,
            self.inflight.acquire(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) | Err(_) => {
                return vec![ServerFrame::PushResult {
                    request_id: push.request_id,
                    status: ApnsPushStatus::Rejected,
                    message: Some("APNs dispatcher busy".to_owned()),
                }];
            }
        };

        let url = self.endpoint_for(push.environment, &push.device_token);
        let jwt = self.current_jwt();
        let payload = ApnsWirePayload {
            aps: ApsEnvelope {
                alert: ApsAlert {
                    title: &push.title,
                    body: &push.body,
                },
                sound: "default",
            },
            pigcode: PigcodePushData {
                event: &push.event,
                host_id: &push.host_id,
                thread_id: push.thread_id.as_deref(),
                run_id: push.run_id.as_deref(),
                request_id: push.pending_request_id.as_deref(),
            },
        };

        let mut req = self
            .http
            .post(&url)
            .header("authorization", format!("bearer {jwt}"))
            .header("apns-topic", &push.bundle_id)
            .header("apns-push-type", "alert")
            .header("apns-priority", push.priority)
            .json(&payload);
        if let Some(collapse_id) = &push.collapse_id {
            req = req.header("apns-collapse-id", collapse_id);
        }

        let response = match req.send().await {
            Ok(resp) => resp,
            Err(err) => {
                // The request URL ends in the device token. Strip it before
                // formatting either the operational log or relay.pushResult.
                let err = err.without_url();
                tracing::warn!(
                    host_id = %push.host_id,
                    request_id = ?push.request_id,
                    environment = ?push.environment,
                    error = %err,
                    "APNs delivery transport error"
                );
                return vec![ServerFrame::PushResult {
                    request_id: push.request_id,
                    status: ApnsPushStatus::Rejected,
                    message: Some(format!("APNs transport error: {err}")),
                }];
            }
        };

        let status = response.status();
        if status.is_success() {
            tracing::debug!(
                host_id = %push.host_id,
                request_id = ?push.request_id,
                environment = ?push.environment,
                event = %push.event,
                "APNs push accepted"
            );
            return vec![ServerFrame::PushResult {
                request_id: push.request_id,
                status: ApnsPushStatus::Accepted,
                message: None,
            }];
        }

        let status_code = status.as_u16();
        let reason = response
            .text()
            .await
            .ok()
            .and_then(|body| serde_json::from_str::<ApnsErrorResponse>(&body).ok())
            .and_then(|parsed| parsed.reason)
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());

        if status_code == 403 && reason.as_deref() == Some("ExpiredProviderToken") {
            self.invalidate_jwt_if_matches(&jwt);
            tracing::warn!(
                host_id = %push.host_id,
                request_id = ?push.request_id,
                environment = ?push.environment,
                "APNs reported ExpiredProviderToken; cleared cached ES256 JWT"
            );
        }

        let is_invalid_token = status_code == 410
            || (status_code == 400
                && matches!(
                    reason.as_deref(),
                    Some("BadDeviceToken" | "Unregistered" | "DeviceTokenNotForTopic")
                ));

        if is_invalid_token {
            let invalid_reason = reason.unwrap_or_else(|| {
                if status_code == 410 {
                    "Unregistered".to_owned()
                } else {
                    "BadDeviceToken".to_owned()
                }
            });
            tracing::info!(
                host_id = %push.host_id,
                request_id = ?push.request_id,
                environment = ?push.environment,
                status = status_code,
                reason = %invalid_reason,
                "APNs reported permanently invalid device token"
            );
            return vec![
                ServerFrame::PushResult {
                    request_id: push.request_id,
                    status: ApnsPushStatus::Rejected,
                    message: Some(format!("APNs rejected ({status_code}): {invalid_reason}")),
                },
                ServerFrame::PushInvalid {
                    device_token: Some(push.device_token),
                    reason: Some(invalid_reason),
                },
            ];
        }

        let detail = reason.unwrap_or_else(|| status.canonical_reason().unwrap_or("error").into());
        tracing::warn!(
            host_id = %push.host_id,
            request_id = ?push.request_id,
            environment = ?push.environment,
            status = status_code,
            reason = %detail,
            "APNs push rejected"
        );
        vec![ServerFrame::PushResult {
            request_id: push.request_id,
            status: ApnsPushStatus::Rejected,
            message: Some(format!("APNs rejected ({status_code}): {detail}")),
        }]
    }
}

impl ApnsProvider for LiveApnsProvider {
    fn is_enabled(&self) -> bool {
        true
    }

    fn host_descriptor(
        &self,
        _host_id: &str,
        requested_apns: bool,
    ) -> Option<ApnsExtensionDescriptor> {
        if requested_apns {
            Some(ApnsExtensionDescriptor {
                enabled: true,
                challenge: None,
                environments: self.environments.clone(),
            })
        } else {
            None
        }
    }

    fn handle_push<'a>(
        &'a self,
        host_id: &'a str,
        request: ApnsPushRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<ServerFrame>> + Send + 'a>> {
        let req_id_for_err = request.request_id.clone();
        match self.validate_request(host_id, request) {
            Err(err) => Box::pin(async move {
                vec![ServerFrame::PushResult {
                    request_id: req_id_for_err,
                    status: ApnsPushStatus::Rejected,
                    message: Some(err),
                }]
            }),
            Ok(validated) => {
                if !self.check_rate_limit(host_id) {
                    return Box::pin(async move {
                        vec![ServerFrame::PushResult {
                            request_id: validated.request_id,
                            status: ApnsPushStatus::Rejected,
                            message: Some("rate limited".to_owned()),
                        }]
                    });
                }
                Box::pin(async move { self.deliver(validated).await })
            }
        }
    }
}

/// Signs an Apple APNs provider token JWT using ES256 (ECDSA P-256 SHA-256, IEEE P1363 `r||s`).
#[must_use]
pub fn sign_apns_jwt(
    signing_key: &SigningKey,
    key_id: &str,
    team_id: &str,
    issued_at_unix_secs: u64,
) -> String {
    let header_json = serde_json::json!({
        "alg": "ES256",
        "kid": key_id,
    });
    let claims_json = serde_json::json!({
        "iss": team_id,
        "iat": issued_at_unix_secs,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(header_json.to_string().as_bytes());
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signing_input}.{sig_b64}")
}

/// Validates an APNs device token string (`64..=200` ASCII hex characters).
#[must_use]
pub fn is_valid_device_token(token: &str) -> bool {
    (MIN_DEVICE_TOKEN_HEX_LEN..=MAX_DEVICE_TOKEN_HEX_LEN).contains(&token.len())
        && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_optional_id(value: Option<String>, field_name: &str) -> Result<Option<String>, String> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_METADATA_ID_CHARS || trimmed.chars().any(char::is_control) {
        return Err(format!("invalid notification {field_name}"));
    }
    Ok(Some(trimmed))
}

fn make_apns_collapse_id(thread_id: &str) -> String {
    if thread_id.len() <= 64 && thread_id.is_ascii() {
        thread_id.to_owned()
    } else {
        hex::encode(Sha256::digest(thread_id.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};

    fn test_p8_pem() -> (SigningKey, String) {
        let sk = SigningKey::from_slice(&[0x42; 32]).expect("deterministic P-256 test key");
        let pem = sk
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encode pkcs8 pem")
            .to_string();
        (sk, pem)
    }

    #[test]
    fn push_window_expires_only_accepted_entries_and_releases_idle_hosts() {
        let mut window = PushWindow::default();
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        assert!(window.admit("busy", start));
        for n in 0..2048 {
            assert!(window.admit(&format!("idle-{n}"), start));
        }
        for _ in 1..APNS_RATE_LIMIT_MAX_PUSHES {
            assert!(window.admit("busy", later));
        }
        let expiry = start + APNS_RATE_LIMIT_WINDOW;
        assert!(!window.admit("busy", expiry - Duration::from_nanos(1)));
        assert!(window.admit("busy", expiry));
        assert!(!window.admit("busy", expiry));
        assert_eq!(window.counts.len(), 1);
        assert_eq!(window.accepted.len(), APNS_RATE_LIMIT_MAX_PUSHES);
        assert!(window.admit("other", later + APNS_RATE_LIMIT_WINDOW));
        assert_eq!(window.counts["busy"], 1);
        assert_eq!(window.counts["other"], 1);
    }

    async fn send_test_push(endpoint: String, device: &str) -> Vec<ServerFrame> {
        let (_, pem) = test_p8_pem();
        let provider = LiveApnsProvider::from_pem(
            &pem,
            "KEY1234567".into(),
            "TEAM987654".into(),
            "com.pigcode.mobile".into(),
            vec![ApnsEnvironment::Sandbox],
            Some(endpoint),
        )
        .unwrap();
        provider
            .handle_push(
                &"a".repeat(64),
                ApnsPushRequest {
                    request_id: Some("local-1".into()),
                    target: Some(serde_json::json!({"deviceToken":device,"environment":"sandbox"})),
                    notification: Some(
                        serde_json::json!({"event":"run_completed","title":"test","body":"test"}),
                    ),
                    ..Default::default()
                },
            )
            .await
    }

    #[tokio::test]
    async fn redirect_is_rejected_instead_of_forwarding_the_notification() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .route(
                "/3/device/{token}",
                axum::routing::post(|| async {
                    axum::response::Redirect::temporary("/unexpected")
                }),
            )
            .route(
                "/unexpected",
                axum::routing::post(|| async { axum::http::StatusCode::OK }),
            );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    drop(rx.await);
                })
                .await
                .unwrap();
        });
        let result = send_test_push(endpoint, &"cd".repeat(32)).await;
        tx.send(()).unwrap();
        server.await.unwrap();
        assert!(matches!(result.as_slice(),[ServerFrame::PushResult{
            status:ApnsPushStatus::Rejected, message:Some(m),..
        }] if m.contains("307")));
    }

    #[tokio::test]
    async fn transport_failure_never_echoes_the_device_url_in_the_receipt() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            // Close the loopback connection before sending any HTTP response.
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let device = "ab".repeat(32);
        let result = send_test_push(endpoint, &device).await;
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("test request did not reach the loopback listener")
            .unwrap();
        let [
            ServerFrame::PushResult {
                status: ApnsPushStatus::Rejected,
                message: Some(message),
                ..
            },
        ] = result.as_slice()
        else {
            panic!("expected a single retryable delivery failure");
        };
        assert!(message.contains("transport"));
        assert!(!message.contains(&device) && !message.contains("/3/device/"));
    }

    #[tokio::test]
    async fn disabled_provider_returns_structured_disabled_status() {
        let provider = DisabledApnsProvider;
        assert!(!provider.is_enabled());
        assert_eq!(provider.host_descriptor("a", false), None);
        assert_eq!(
            provider.host_descriptor("a", true),
            Some(ApnsExtensionDescriptor {
                enabled: false,
                challenge: None,
                environments: Vec::new(),
            })
        );

        let responses = provider
            .handle_push(
                "host",
                ApnsPushRequest {
                    request_id: Some("req-1".to_owned()),
                    ..Default::default()
                },
            )
            .await;

        assert_eq!(
            responses,
            vec![ServerFrame::PushResult {
                request_id: Some("req-1".to_owned()),
                status: ApnsPushStatus::Disabled,
                message: Some("APNs push extension is disabled on this relay".to_owned()),
            }]
        );
    }

    #[test]
    fn es256_jwt_header_claims_and_p256_signature_verify() {
        let (sk, pem) = test_p8_pem();
        let provider = LiveApnsProvider::from_pem(
            &pem,
            "KEY1234567".to_owned(),
            "TEAM987654".to_owned(),
            "com.pigcode.mobile".to_owned(),
            vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox],
            None,
        )
        .expect("build live provider");

        let jwt1 = provider.current_jwt();
        let jwt2 = provider.current_jwt();
        assert_eq!(jwt1, jwt2, "JWT must be cached within 45-minute TTL");

        let parts: Vec<&str> = jwt1.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header b64"))
                .expect("header json");
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("claims b64"))
                .expect("claims json");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "KEY1234567");
        assert_eq!(claims["iss"], "TEAM987654");
        assert!(claims["iat"].as_u64().is_some_and(|v| v > 1_700_000_000));

        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig b64");
        assert_eq!(
            sig_bytes.len(),
            64,
            "IEEE P1363 ES256 signature must be 64 bytes"
        );
        let sig = Signature::from_slice(&sig_bytes).expect("parse P1363 signature");
        let vk = VerifyingKey::from(&sk);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig)
            .expect("P-256 signature verification must succeed");

        let debug_str = format!("{provider:?}");
        assert!(!debug_str.contains("PRIVATE KEY"));
        assert!(!debug_str.contains(&jwt1));
    }

    #[tokio::test]
    async fn validation_rejects_malformed_tokens_environments_and_events() {
        let (_sk, pem) = test_p8_pem();
        let provider = LiveApnsProvider::from_pem(
            &pem,
            "KEY1234567".to_owned(),
            "TEAM987654".to_owned(),
            "com.pigcode.mobile".to_owned(),
            vec![ApnsEnvironment::Production],
            Some("http://127.0.0.1:1".to_owned()),
        )
        .expect("build provider");
        let host = "a".repeat(64);

        // Short/non-hex token rejected without PushInvalid.
        let res = provider
            .handle_push(
                &host,
                ApnsPushRequest {
                    request_id: Some("r1".to_owned()),
                    target: Some(serde_json::json!({
                        "deviceToken": "not-hex-token",
                        "environment": "production"
                    })),
                    notification: Some(serde_json::json!({
                        "event": "approval_required",
                        "title": "需要确认",
                        "body": "线程等待审批"
                    })),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(res.len(), 1);
        assert!(matches!(
            &res[0],
            ServerFrame::PushResult {
                status: ApnsPushStatus::Rejected,
                message: Some(m),
                ..
            } if m.contains("deviceToken")
        ));

        // Disallowed environment rejected.
        let res = provider
            .handle_push(
                &host,
                ApnsPushRequest {
                    request_id: Some("r2".to_owned()),
                    target: Some(serde_json::json!({
                        "deviceToken": "0123456789abcdef".repeat(4),
                        "environment": "sandbox"
                    })),
                    notification: Some(serde_json::json!({
                        "event": "run_completed",
                        "title": "任务完成",
                        "body": "已完成"
                    })),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(res.len(), 1);
        assert!(matches!(
            &res[0],
            ServerFrame::PushResult {
                status: ApnsPushStatus::Rejected,
                message: Some(m),
                ..
            } if m.contains("environment")
        ));
    }

    #[test]
    fn jwt_cache_invalidates_on_wall_clock_skew_and_stale_match() {
        let (_sk, pem) = test_p8_pem();
        let provider = LiveApnsProvider::from_pem(
            &pem,
            "KEY1234567".to_owned(),
            "TEAM987654".to_owned(),
            "com.pigcode.mobile".to_owned(),
            vec![ApnsEnvironment::Production],
            None,
        )
        .expect("build live provider");

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Simulate OS/VM suspend: Instant looks brand new, but wall-clock iat is >= 45m old.
        *provider
            .jwt_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(CachedJwt {
            token: "stale-suspend-jwt".to_owned(),
            issued_at: Instant::now(),
            issued_at_secs: now_secs.saturating_sub(APNS_JWT_TTL.as_secs()),
        });
        let refreshed_forward = provider.current_jwt();
        assert_ne!(refreshed_forward, "stale-suspend-jwt");

        // Simulate backward wall-clock jump (NTP step): issued_at_secs > now_secs.
        *provider
            .jwt_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(CachedJwt {
            token: "stale-backward-jwt".to_owned(),
            issued_at: Instant::now(),
            issued_at_secs: now_secs + 120,
        });
        let refreshed_backward = provider.current_jwt();
        assert_ne!(refreshed_backward, "stale-backward-jwt");

        // Non-matching stale token must NOT wipe a newer cached token.
        provider.invalidate_jwt_if_matches("unrelated-older-token");
        assert!(
            provider
                .jwt_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
        );

        // Matching stale token clears the cache immediately.
        provider.invalidate_jwt_if_matches(&refreshed_backward);
        assert!(
            provider
                .jwt_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
        );
    }

    #[tokio::test]
    async fn expired_provider_token_403_clears_cached_jwt() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock listener");
        let addr = listener.local_addr().expect("mock addr");
        let app = axum::Router::new().route(
            "/3/device/{token}",
            axum::routing::post(|| async {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    r#"{"reason":"ExpiredProviderToken"}"#,
                )
            }),
        );
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    drop(shutdown_rx.await);
                })
                .await
                .expect("serve mock apns");
        });

        let (_sk, pem) = test_p8_pem();
        let provider = LiveApnsProvider::from_pem(
            &pem,
            "KEY1234567".to_owned(),
            "TEAM987654".to_owned(),
            "com.pigcode.mobile".to_owned(),
            vec![ApnsEnvironment::Production],
            Some(format!("http://{addr}")),
        )
        .expect("build provider");

        // Seed an older (within 45m) JWT so deliver() uses it and 403 must clear it.
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let older_jwt = sign_apns_jwt(
            &provider.signing_key,
            &provider.key_id,
            &provider.team_id,
            now_secs.saturating_sub(600),
        );
        *provider
            .jwt_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(CachedJwt {
            token: older_jwt.clone(),
            issued_at: Instant::now(),
            issued_at_secs: now_secs.saturating_sub(600),
        });

        let res = provider
            .handle_push(
                &"a".repeat(64),
                ApnsPushRequest {
                    request_id: Some("r-403".to_owned()),
                    target: Some(serde_json::json!({
                        "deviceToken": "0123456789abcdef".repeat(4),
                        "environment": "production"
                    })),
                    notification: Some(serde_json::json!({
                        "event": "approval_required",
                        "title": "Approve",
                        "body": "Waiting"
                    })),
                    ..Default::default()
                },
            )
            .await;

        assert_eq!(res.len(), 1, "403 must not emit PushInvalid");
        assert!(matches!(
            &res[0],
            ServerFrame::PushResult {
                request_id: Some(id),
                status: ApnsPushStatus::Rejected,
                message: Some(m),
            } if id == "r-403" && m.contains("403") && m.contains("ExpiredProviderToken")
        ));
        assert!(
            provider
                .jwt_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none(),
            "403 ExpiredProviderToken must clear cached JWT"
        );

        let fresh_jwt = provider.current_jwt();
        assert_ne!(
            fresh_jwt, older_jwt,
            "subsequent push must mint a brand-new JWT with fresh iat"
        );

        let _ = shutdown_tx.send(()).ok();
        server.await.expect("join mock server");
    }
}
