use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use crate::protocol::{HostState, PROTOCOL_VERSION, is_valid_host_id};

/// In-memory and persisted status record for a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatusRecord {
    pub state: HostState,
    pub last_online_at: Option<i64>,
}

impl Default for HostStatusRecord {
    fn default() -> Self {
        Self {
            state: HostState::Offline,
            last_online_at: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatusFileSnapshot {
    version: u32,
    #[serde(default)]
    hosts: BTreeMap<String, HostStatusRecord>,
}

/// Errors returned while loading or persisting `--status-file`.
#[derive(Debug, Error)]
pub enum StatusStoreError {
    #[error("status file I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse status file {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported status file version {version} at {path} (expected {PROTOCOL_VERSION})")]
    UnsupportedVersion { path: PathBuf, version: u32 },
}

/// Atomic JSON status persistence store backed by temp-file + `sync_all` + `rename`.
#[derive(Debug)]
pub struct StatusStore {
    path: Option<PathBuf>,
    write_lock: Mutex<()>,
    temp_seq: AtomicU64,
}

impl StatusStore {
    /// Loads persisted host statuses from `path` (if configured and existing) and applies
    /// relay restart recovery semantics:
    /// - Explicit departure states (`sleeping`, `exited`, `restarting`) are preserved.
    /// - `online` and `offline` states reset to `offline` while keeping `lastOnlineAt`.
    pub fn load(
        path: Option<PathBuf>,
    ) -> Result<(Self, HashMap<String, HostStatusRecord>), StatusStoreError> {
        let mut recovered = HashMap::new();

        if let Some(ref file_path) = path {
            match std::fs::read(file_path) {
                Ok(bytes) => {
                    let snapshot: StatusFileSnapshot =
                        serde_json::from_slice(&bytes).map_err(|source| {
                            StatusStoreError::Parse {
                                path: file_path.clone(),
                                source,
                            }
                        })?;
                    if snapshot.version != PROTOCOL_VERSION {
                        return Err(StatusStoreError::UnsupportedVersion {
                            path: file_path.clone(),
                            version: snapshot.version,
                        });
                    }
                    for (host_id, record) in snapshot.hosts {
                        if !is_valid_host_id(&host_id) {
                            tracing::warn!(
                                host_id = %host_id,
                                "ignoring invalid hostId entry in status file"
                            );
                            continue;
                        }
                        recovered.insert(
                            host_id,
                            HostStatusRecord {
                                state: record.state.recover_after_restart(),
                                last_online_at: record.last_online_at,
                            },
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(StatusStoreError::Io {
                        path: file_path.clone(),
                        source,
                    });
                }
            }
        }

        let store = Self {
            path,
            write_lock: Mutex::new(()),
            temp_seq: AtomicU64::new(1),
        };
        Ok((store, recovered))
    }

    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Serializes and atomically persists the latest snapshot produced by `snapshot_fn`.
    ///
    /// Evaluating `snapshot_fn` while holding `write_lock` guarantees that concurrent
    /// state transitions cannot overwrite a newer snapshot with a stale one.
    pub async fn persist_with<F>(&self, snapshot_fn: F) -> Result<(), StatusStoreError>
    where
        F: FnOnce() -> BTreeMap<String, HostStatusRecord>,
    {
        let Some(ref target_path) = self.path else {
            return Ok(());
        };

        let _guard = self.write_lock.lock().await;
        let hosts = snapshot_fn();
        let snapshot = StatusFileSnapshot {
            version: PROTOCOL_VERSION,
            hosts,
        };
        let payload =
            serde_json::to_vec_pretty(&snapshot).map_err(|source| StatusStoreError::Parse {
                path: target_path.clone(),
                source,
            })?;

        let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|source| StatusStoreError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
        }

        let file_name = target_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("relay-status.json");
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(".{file_name}.{}.{seq}.tmp", std::process::id());
        let temp_path = parent.join(temp_name);

        let write_result = async {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .await?;
            file.write_all(&payload).await?;
            file.sync_all().await?;
            drop(file);
            tokio::fs::rename(&temp_path, target_path).await?;
            Ok::<(), std::io::Error>(())
        }
        .await;

        if let Err(source) = write_result {
            if let Err(cleanup_err) = tokio::fs::remove_file(&temp_path).await {
                tracing::debug!(
                    error = %cleanup_err,
                    path = %temp_path.display(),
                    "failed to remove temporary status file after write error"
                );
            }
            return Err(StatusStoreError::Io {
                path: target_path.clone(),
                source,
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn atomic_persist_and_restart_recovery_semantics() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("status.json");

        let (store, initial) = StatusStore::load(Some(path.clone())).expect("load missing");
        assert!(initial.is_empty());

        let host_online = "1".repeat(64);
        let host_sleeping = "2".repeat(64);
        let host_exited = "3".repeat(64);
        let host_restarting = "4".repeat(64);

        store
            .persist_with(|| {
                BTreeMap::from([
                    (
                        host_online.clone(),
                        HostStatusRecord {
                            state: HostState::Online,
                            last_online_at: Some(1_700_000_000_001),
                        },
                    ),
                    (
                        host_sleeping.clone(),
                        HostStatusRecord {
                            state: HostState::Sleeping,
                            last_online_at: Some(1_700_000_000_002),
                        },
                    ),
                    (
                        host_exited.clone(),
                        HostStatusRecord {
                            state: HostState::Exited,
                            last_online_at: Some(1_700_000_000_003),
                        },
                    ),
                    (
                        host_restarting.clone(),
                        HostStatusRecord {
                            state: HostState::Restarting,
                            last_online_at: Some(1_700_000_000_004),
                        },
                    ),
                ])
            })
            .await
            .expect("persist");

        let (_reloaded_store, recovered) = StatusStore::load(Some(path)).expect("reload");
        assert_eq!(
            recovered.get(&host_online),
            Some(&HostStatusRecord {
                state: HostState::Offline,
                last_online_at: Some(1_700_000_000_001),
            })
        );
        assert_eq!(
            recovered.get(&host_sleeping),
            Some(&HostStatusRecord {
                state: HostState::Sleeping,
                last_online_at: Some(1_700_000_000_002),
            })
        );
        assert_eq!(
            recovered.get(&host_exited),
            Some(&HostStatusRecord {
                state: HostState::Exited,
                last_online_at: Some(1_700_000_000_003),
            })
        );
        assert_eq!(
            recovered.get(&host_restarting),
            Some(&HostStatusRecord {
                state: HostState::Restarting,
                last_online_at: Some(1_700_000_000_004),
            })
        );
    }
}
