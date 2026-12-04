use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::protocol::{
    ApnsEnvironment, DEFAULT_CONTROL_TIMEOUT_SECONDS, DEFAULT_HEARTBEAT_SECONDS,
    DEFAULT_MAX_PEERS_PER_HOST, DEFAULT_MAX_WATCHERS_PER_HOST, DEFAULT_OUTBOUND_QUEUE_CAPACITY,
};

/// Command-line arguments and environment configuration for `pigcode-relay`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "pigcode-relay",
    version,
    about = "Standalone MIT blind-forwarding WebSocket relay server for Pigcode"
)]
pub struct CliArgs {
    /// Socket address to listen on.
    #[arg(long, env = "PIGCODE_RELAY_LISTEN", default_value = "127.0.0.1:18765")]
    pub listen: SocketAddr,

    /// Shared authentication token (constant-time SHA-256 verified).
    /// When unset or empty, all WebSocket connections are rejected (fail-closed).
    #[arg(long, env = "PIGCODE_RELAY_TOKEN")]
    pub token: Option<String>,

    /// Path to PEM TLS certificate chain for direct WSS mode.
    #[arg(long, env = "PIGCODE_RELAY_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,

    /// Path to PEM TLS private key for direct WSS mode.
    #[arg(long, env = "PIGCODE_RELAY_TLS_KEY")]
    pub tls_key: Option<PathBuf>,

    /// Optional JSON file path for persisting host online/departure status across restarts.
    #[arg(long, env = "PIGCODE_RELAY_STATUS_FILE")]
    pub status_file: Option<PathBuf>,

    /// Heartbeat Ping interval in seconds (connection times out after 2x this interval).
    #[arg(
        long,
        env = "PIGCODE_RELAY_HEARTBEAT_SECONDS",
        default_value_t = DEFAULT_HEARTBEAT_SECONDS
    )]
    pub heartbeat_seconds: u64,

    /// Timeout in seconds for receiving the initial control frame after WebSocket upgrade.
    #[arg(
        long,
        env = "PIGCODE_RELAY_CONTROL_TIMEOUT_SECONDS",
        default_value_t = DEFAULT_CONTROL_TIMEOUT_SECONDS
    )]
    pub control_timeout_seconds: u64,

    /// Maximum concurrent peers allowed per host.
    #[arg(
        long,
        env = "PIGCODE_RELAY_MAX_PEERS_PER_HOST",
        default_value_t = DEFAULT_MAX_PEERS_PER_HOST
    )]
    pub max_peers_per_host: usize,

    /// Maximum concurrent status watchers allowed per host.
    #[arg(
        long,
        env = "PIGCODE_RELAY_MAX_WATCHERS_PER_HOST",
        default_value_t = DEFAULT_MAX_WATCHERS_PER_HOST
    )]
    pub max_watchers_per_host: usize,

    /// Bounded outbound channel capacity per connection (used for slow-consumer isolation).
    #[arg(
        long,
        env = "PIGCODE_RELAY_OUTBOUND_QUEUE_CAPACITY",
        default_value_t = DEFAULT_OUTBOUND_QUEUE_CAPACITY
    )]
    pub outbound_queue_capacity: usize,

    /// Path to Apple APNs `.p8` PKCS#8 ES256 private key PEM file.
    #[arg(long, env = "PIGCODE_RELAY_APNS_KEY_PATH")]
    pub apns_key_path: Option<PathBuf>,

    /// 10-character Apple Developer APNs Key ID.
    #[arg(long, env = "PIGCODE_RELAY_APNS_KEY_ID")]
    pub apns_key_id: Option<String>,

    /// 10-character Apple Developer Team ID.
    #[arg(long, env = "PIGCODE_RELAY_APNS_TEAM_ID")]
    pub apns_team_id: Option<String>,

    /// Default APNs topic / iOS bundle ID (e.g. `com.pigcode.mobile`).
    #[arg(long, env = "PIGCODE_RELAY_APNS_BUNDLE_ID")]
    pub apns_bundle_id: Option<String>,

    /// Comma-separated allowed APNs environments (`production,sandbox`).
    #[arg(long, env = "PIGCODE_RELAY_APNS_ENVIRONMENTS")]
    pub apns_environments: Option<String>,

    /// Optional HTTP/HTTPS base URL overriding Apple's APNs servers (for local/CI mock testing).
    #[arg(long, env = "PIGCODE_RELAY_APNS_ENDPOINT_OVERRIDE")]
    pub apns_endpoint_override: Option<String>,
}

/// Optional TLS certificate/key pair for direct WSS serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfigPaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Validated APNs offline push delivery configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsConfig {
    pub key_path: PathBuf,
    pub key_id: String,
    pub team_id: String,
    pub bundle_id: String,
    pub environments: Vec<ApnsEnvironment>,
    pub endpoint_override: Option<String>,
}

/// Constant-time SHA-256 token verifier.
///
/// Never stores or logs the raw token string. When no non-empty token is configured,
/// verification fails closed (`false` for all inputs).
#[derive(Clone)]
pub struct TokenVerifier {
    expected_sha256: Option<[u8; 32]>,
}

impl TokenVerifier {
    #[must_use]
    pub fn new(token: Option<&str>) -> Self {
        let expected_sha256 = token
            .filter(|value| !value.is_empty())
            .map(|value| Sha256::digest(value.as_bytes()).into());
        Self { expected_sha256 }
    }

    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.expected_sha256.is_some()
    }

    #[must_use]
    pub fn verify(&self, candidate: &str) -> bool {
        let Some(expected) = self.expected_sha256 else {
            return false;
        };
        if candidate.is_empty() {
            return false;
        }
        let actual: [u8; 32] = Sha256::digest(candidate.as_bytes()).into();
        bool::from(expected.ct_eq(&actual))
    }
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("configured", &self.expected_sha256.is_some())
            .finish()
    }
}

/// Configuration validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("--tls-cert and --tls-key must either both be provided or both be omitted")]
    IncompleteTlsPair,
    #[error("{0} must be greater than 0")]
    MustBeNonZero(&'static str),
    #[error(
        "incomplete APNs configuration: --apns-key-path, --apns-key-id, --apns-team-id, and --apns-bundle-id must all be provided when enabling APNs"
    )]
    IncompleteApnsConfig,
    #[error("invalid APNs configuration: {0}")]
    InvalidApnsConfig(String),
}

/// Validated runtime configuration for the relay server.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub listen_addr: SocketAddr,
    pub token_verifier: TokenVerifier,
    pub tls: Option<TlsConfigPaths>,
    pub apns: Option<ApnsConfig>,
    pub status_file: Option<PathBuf>,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub heartbeat_seconds: u64,
    pub control_timeout: Duration,
    pub max_peers_per_host: usize,
    pub max_watchers_per_host: usize,
    pub outbound_queue_capacity: usize,
}

/// Validates an Apple APNs bundle ID / topic string (ASCII alphanumeric, `.`, `-`, `_`).
#[must_use]
pub fn is_valid_bundle_id(bundle_id: &str) -> bool {
    !bundle_id.is_empty()
        && bundle_id.len() <= 128
        && !bundle_id.starts_with('.')
        && !bundle_id.ends_with('.')
        && !bundle_id.contains("..")
        && bundle_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn parse_apns_environments(raw: Option<String>) -> Result<Vec<ApnsEnvironment>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(vec![ApnsEnvironment::Production, ApnsEnvironment::Sandbox]);
    };
    let mut envs = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let env = match trimmed.to_ascii_lowercase().as_str() {
            "production" => ApnsEnvironment::Production,
            "sandbox" => ApnsEnvironment::Sandbox,
            other => {
                return Err(ConfigError::InvalidApnsConfig(format!(
                    "unsupported APNs environment '{other}'; expected 'production' or 'sandbox'"
                )));
            }
        };
        if !envs.contains(&env) {
            envs.push(env);
        }
    }
    if envs.is_empty() {
        return Err(ConfigError::InvalidApnsConfig(
            "--apns-environments must specify at least one environment ('production' or 'sandbox')"
                .to_owned(),
        ));
    }
    Ok(envs)
}

fn parse_apns_config(
    key_path: Option<PathBuf>,
    key_id: Option<String>,
    team_id: Option<String>,
    bundle_id: Option<String>,
    environments: Option<String>,
    endpoint_override: Option<String>,
) -> Result<Option<ApnsConfig>, ConfigError> {
    let any_provided = key_path.is_some()
        || key_id.is_some()
        || team_id.is_some()
        || bundle_id.is_some()
        || environments.is_some()
        || endpoint_override.is_some();
    if !any_provided {
        return Ok(None);
    }

    let (Some(key_path), Some(key_id), Some(team_id), Some(bundle_id)) =
        (key_path, key_id, team_id, bundle_id)
    else {
        return Err(ConfigError::IncompleteApnsConfig);
    };

    if key_path.as_os_str().is_empty() {
        return Err(ConfigError::InvalidApnsConfig(
            "--apns-key-path must not be empty".to_owned(),
        ));
    }
    let key_id = key_id.trim().to_owned();
    if key_id.len() != 10 || !key_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ConfigError::InvalidApnsConfig(
            "--apns-key-id must be a 10-character ASCII alphanumeric Apple Key ID".to_owned(),
        ));
    }
    let team_id = team_id.trim().to_owned();
    if team_id.len() != 10 || !team_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ConfigError::InvalidApnsConfig(
            "--apns-team-id must be a 10-character ASCII alphanumeric Apple Team ID".to_owned(),
        ));
    }
    let bundle_id = bundle_id.trim().to_owned();
    if !is_valid_bundle_id(&bundle_id) {
        return Err(ConfigError::InvalidApnsConfig(format!(
            "invalid --apns-bundle-id '{bundle_id}'"
        )));
    }
    let environments = parse_apns_environments(environments)?;
    let endpoint_override = match endpoint_override {
        Some(raw) => {
            let trimmed = raw.trim().trim_end_matches('/').to_owned();
            if trimmed.is_empty() {
                None
            } else if !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
                || trimmed
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(ConfigError::InvalidApnsConfig(
                    "--apns-endpoint-override must be a valid http:// or https:// base URL"
                        .to_owned(),
                ));
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };

    Ok(Some(ApnsConfig {
        key_path,
        key_id,
        team_id,
        bundle_id,
        environments,
        endpoint_override,
    }))
}

impl RelayConfig {
    /// Builds and validates a [`RelayConfig`] from parsed CLI arguments.
    pub fn from_cli(args: CliArgs) -> Result<Self, ConfigError> {
        let tls = match (args.tls_cert, args.tls_key) {
            (Some(cert_path), Some(key_path)) => Some(TlsConfigPaths {
                cert_path,
                key_path,
            }),
            (None, None) => None,
            _ => return Err(ConfigError::IncompleteTlsPair),
        };

        let apns = parse_apns_config(
            args.apns_key_path,
            args.apns_key_id,
            args.apns_team_id,
            args.apns_bundle_id,
            args.apns_environments,
            args.apns_endpoint_override,
        )?;

        if args.heartbeat_seconds == 0 {
            return Err(ConfigError::MustBeNonZero("heartbeat_seconds"));
        }
        if args.control_timeout_seconds == 0 {
            return Err(ConfigError::MustBeNonZero("control_timeout_seconds"));
        }
        if args.max_peers_per_host == 0 {
            return Err(ConfigError::MustBeNonZero("max_peers_per_host"));
        }
        if args.max_watchers_per_host == 0 {
            return Err(ConfigError::MustBeNonZero("max_watchers_per_host"));
        }
        if args.outbound_queue_capacity == 0 {
            return Err(ConfigError::MustBeNonZero("outbound_queue_capacity"));
        }

        let heartbeat_interval = Duration::from_secs(args.heartbeat_seconds);
        let heartbeat_timeout = heartbeat_interval
            .checked_mul(2)
            .unwrap_or(Duration::from_secs(u64::MAX));

        Ok(Self {
            listen_addr: args.listen,
            token_verifier: TokenVerifier::new(args.token.as_deref()),
            tls,
            apns,
            status_file: args.status_file,
            heartbeat_interval,
            heartbeat_timeout,
            heartbeat_seconds: args.heartbeat_seconds,
            control_timeout: Duration::from_secs(args.control_timeout_seconds),
            max_peers_per_host: args.max_peers_per_host,
            max_watchers_per_host: args.max_watchers_per_host,
            outbound_queue_capacity: args.outbound_queue_capacity,
        })
    }

    /// Creates a loopback test configuration with a given token and default protocol limits.
    #[must_use]
    pub fn for_testing(token: Option<&str>) -> Self {
        let heartbeat_interval = Duration::from_secs(DEFAULT_HEARTBEAT_SECONDS);
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            token_verifier: TokenVerifier::new(token),
            tls: None,
            apns: None,
            status_file: None,
            heartbeat_interval,
            heartbeat_timeout: heartbeat_interval * 2,
            heartbeat_seconds: DEFAULT_HEARTBEAT_SECONDS,
            control_timeout: Duration::from_secs(DEFAULT_CONTROL_TIMEOUT_SECONDS),
            max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
            max_watchers_per_host: DEFAULT_MAX_WATCHERS_PER_HOST,
            outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAPACITY,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_verifier_fails_closed_when_unconfigured_or_empty() {
        let unconfigured = TokenVerifier::new(None);
        assert!(!unconfigured.is_configured());
        assert!(!unconfigured.verify(""));
        assert!(!unconfigured.verify("anything"));

        let empty = TokenVerifier::new(Some(""));
        assert!(!empty.is_configured());
        assert!(!empty.verify(""));
    }

    #[test]
    fn token_verifier_matches_exact_token_and_redacts_debug() {
        let verifier = TokenVerifier::new(Some("super-secret-token"));
        assert!(verifier.is_configured());
        assert!(verifier.verify("super-secret-token"));
        assert!(!verifier.verify("super-secret-toke"));
        assert!(!verifier.verify("super-secret-token2"));
        assert!(!verifier.verify(""));

        let debug = format!("{verifier:?}");
        assert!(!debug.contains("super-secret-token"));
    }

    #[test]
    fn config_rejects_half_tls_pair() {
        let args = CliArgs {
            listen: SocketAddr::from(([127, 0, 0, 1], 18765)),
            token: Some("tok".to_owned()),
            tls_cert: Some(PathBuf::from("/tmp/cert.pem")),
            tls_key: None,
            status_file: None,
            heartbeat_seconds: DEFAULT_HEARTBEAT_SECONDS,
            control_timeout_seconds: DEFAULT_CONTROL_TIMEOUT_SECONDS,
            max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
            max_watchers_per_host: DEFAULT_MAX_WATCHERS_PER_HOST,
            outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAPACITY,
            apns_key_path: None,
            apns_key_id: None,
            apns_team_id: None,
            apns_bundle_id: None,
            apns_environments: None,
            apns_endpoint_override: None,
        };
        assert!(matches!(
            RelayConfig::from_cli(args),
            Err(ConfigError::IncompleteTlsPair)
        ));
    }

    #[test]
    fn config_validates_partial_and_complete_apns_options() {
        let base = CliArgs {
            listen: SocketAddr::from(([127, 0, 0, 1], 18765)),
            token: Some("tok".to_owned()),
            tls_cert: None,
            tls_key: None,
            status_file: None,
            heartbeat_seconds: DEFAULT_HEARTBEAT_SECONDS,
            control_timeout_seconds: DEFAULT_CONTROL_TIMEOUT_SECONDS,
            max_peers_per_host: DEFAULT_MAX_PEERS_PER_HOST,
            max_watchers_per_host: DEFAULT_MAX_WATCHERS_PER_HOST,
            outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAPACITY,
            apns_key_path: None,
            apns_key_id: None,
            apns_team_id: None,
            apns_bundle_id: None,
            apns_environments: None,
            apns_endpoint_override: None,
        };

        // Omitting all APNs flags keeps APNs disabled.
        let disabled = RelayConfig::from_cli(base.clone()).expect("valid disabled config");
        assert!(disabled.apns.is_none());

        // Partial APNs flags fail fast with IncompleteApnsConfig.
        let mut partial = base.clone();
        partial.apns_key_id = Some("ABC1234567".to_owned());
        assert!(matches!(
            RelayConfig::from_cli(partial),
            Err(ConfigError::IncompleteApnsConfig)
        ));

        // Invalid Key ID / environment / endpoint override fail with descriptive InvalidApnsConfig.
        let mut complete = base;
        complete.apns_key_path = Some(PathBuf::from("/tmp/AuthKey.p8"));
        complete.apns_key_id = Some("ABC1234567".to_owned());
        complete.apns_team_id = Some("TEAM123456".to_owned());
        complete.apns_bundle_id = Some("com.pigcode.mobile".to_owned());
        complete.apns_environments = Some("sandbox,production,sandbox".to_owned());
        complete.apns_endpoint_override = Some("http://127.0.0.1:9999/".to_owned());

        let parsed = RelayConfig::from_cli(complete.clone()).expect("valid complete APNs config");
        let apns = parsed.apns.expect("apns config present");
        assert_eq!(apns.key_id, "ABC1234567");
        assert_eq!(apns.team_id, "TEAM123456");
        assert_eq!(apns.bundle_id, "com.pigcode.mobile");
        assert_eq!(
            apns.environments,
            vec![ApnsEnvironment::Sandbox, ApnsEnvironment::Production]
        );
        assert_eq!(
            apns.endpoint_override.as_deref(),
            Some("http://127.0.0.1:9999")
        );

        let mut bad_key_id = complete.clone();
        bad_key_id.apns_key_id = Some("short".to_owned());
        assert!(matches!(
            RelayConfig::from_cli(bad_key_id),
            Err(ConfigError::InvalidApnsConfig(_))
        ));

        let mut bad_env = complete.clone();
        bad_env.apns_environments = Some("staging".to_owned());
        assert!(matches!(
            RelayConfig::from_cli(bad_env),
            Err(ConfigError::InvalidApnsConfig(_))
        ));

        let mut bad_url = complete;
        bad_url.apns_endpoint_override = Some("ftp://invalid".to_owned());
        assert!(matches!(
            RelayConfig::from_cli(bad_url),
            Err(ConfigError::InvalidApnsConfig(_))
        ));
    }
}
