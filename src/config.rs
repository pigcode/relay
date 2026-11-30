use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::protocol::{
    DEFAULT_CONTROL_TIMEOUT_SECONDS, DEFAULT_HEARTBEAT_SECONDS, DEFAULT_MAX_PEERS_PER_HOST,
    DEFAULT_MAX_WATCHERS_PER_HOST, DEFAULT_OUTBOUND_QUEUE_CAPACITY,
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
}

/// Optional TLS certificate/key pair for direct WSS serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfigPaths {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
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
}

/// Validated runtime configuration for the relay server.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub listen_addr: SocketAddr,
    pub token_verifier: TokenVerifier,
    pub tls: Option<TlsConfigPaths>,
    pub status_file: Option<PathBuf>,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
    pub heartbeat_seconds: u64,
    pub control_timeout: Duration,
    pub max_peers_per_host: usize,
    pub max_watchers_per_host: usize,
    pub outbound_queue_capacity: usize,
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
        };
        assert!(matches!(
            RelayConfig::from_cli(args),
            Err(ConfigError::IncompleteTlsPair)
        ));
    }
}
