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
    /// Last request included in a successfully saved snapshot.
    write_lock: Mutex<u64>,
    requested: AtomicU64,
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
            write_lock: Mutex::new(0),
            requested: AtomicU64::new(0),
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
        let Some(target_path) = &self.path else {
            return Ok(());
        };
        let _guard = self.write_lock.lock().await;
        self.write_snapshot(target_path, snapshot_fn()).await
    }

    /// All callers read the same live room map. The first waiter can persist changes
    /// for everyone queued before its snapshot. A later arrival needs a fresh snapshot.
    pub(crate) async fn persist_latest_with<F>(
        &self,
        snapshot_fn: F,
    ) -> Result<(), StatusStoreError>
    where
        F: FnOnce() -> BTreeMap<String, HostStatusRecord>,
    {
        let Some(target_path) = &self.path else {
            return Ok(());
        };
        let request = self.requested.fetch_add(1, Ordering::Relaxed) + 1;
        let mut saved = self.write_lock.lock().await;
        if request <= *saved {
            return Ok(());
        }
        let through = self.requested.load(Ordering::Relaxed);
        self.write_snapshot(target_path, snapshot_fn()).await?;
        *saved = through;
        Ok(())
    }

    async fn write_snapshot(
        &self,
        target_path: &Path,
        hosts: BTreeMap<String, HostStatusRecord>,
    ) -> Result<(), StatusStoreError> {
        let snapshot = StatusFileSnapshot {
            version: PROTOCOL_VERSION,
            hosts,
        };
        let payload =
            serde_json::to_vec_pretty(&snapshot).map_err(|source| StatusStoreError::Parse {
                path: target_path.to_path_buf(),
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
        // A previous process can leave the same PID/sequence behind. Only clean
        // up a file this call actually created, and bound retries on a busy path.
        let mut collisions = 0;
        let (mut file, temp_path) = loop {
            let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
            let temp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
            match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .await
            {
                Ok(file) => break (file, temp_path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && collisions < 8 => {
                    collisions += 1;
                }
                Err(source) => {
                    return Err(StatusStoreError::Io {
                        path: temp_path,
                        source,
                    });
                }
            }
        };

        let write_result = async {
            write_and_sync(&mut file, &payload).await?;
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
                path: target_path.to_path_buf(),
                source,
            });
        }

        Ok(())
    }
}

async fn write_and_sync(file: &mut tokio::fs::File, payload: &[u8]) -> std::io::Result<()> {
    file.write_all(payload).await?;
    // Tokio may still have a buffered write in flight. Check its result before
    // syncing and renaming the file, even when sync_all itself would succeed.
    file.flush().await?;
    file.sync_all().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asynchronous_write_failure_prevents_replacing_the_snapshot() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut read_only = tokio::fs::File::open(file.path()).await.unwrap();
        assert!(write_and_sync(&mut read_only, b"state").await.is_err());
    }

    #[tokio::test]
    async fn queued_room_changes_share_a_snapshot_but_later_changes_are_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let (store, _) = StatusStore::load(Some(path.clone())).unwrap();
        let writes = std::cell::Cell::new(0);
        let current = std::cell::Cell::new(1);
        let snapshot = || {
            writes.set(writes.get() + 1);
            BTreeMap::from([(
                "a".repeat(64),
                HostStatusRecord {
                    state: HostState::Sleeping,
                    last_online_at: Some(current.get()),
                },
            )])
        };
        let guard = store.write_lock.lock().await;
        let first = store.persist_latest_with(snapshot);
        let second = store.persist_latest_with(snapshot);
        tokio::pin!(first, second);
        assert!(futures_util::poll!(&mut first).is_pending());
        current.set(2);
        assert!(futures_util::poll!(&mut second).is_pending());
        drop(guard);
        // Poll past snapshot capture without assuming how quickly the filesystem responds.
        let first_poll = futures_util::poll!(&mut first);
        assert_eq!(writes.get(), 1);
        current.set(3);
        let third = store.persist_latest_with(snapshot);
        let finish_first = async {
            match first_poll {
                std::task::Poll::Ready(result) => result,
                std::task::Poll::Pending => first.await,
            }
        };
        tokio::try_join!(finish_first, second, third).unwrap();
        assert_eq!(writes.get(), 2);
        let (_, recovered) = StatusStore::load(Some(path)).unwrap();
        assert_eq!(recovered[&"a".repeat(64)].last_online_at, Some(3));
    }

    #[tokio::test]
    async fn failed_write_does_not_acknowledge_another_queued_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let (store, _) = StatusStore::load(Some(path.clone())).unwrap();
        std::fs::create_dir(&path).unwrap();
        let guard = store.write_lock.lock().await;
        let first = store.persist_latest_with(BTreeMap::new);
        let second = store.persist_latest_with(BTreeMap::new);
        tokio::pin!(first, second);
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(futures_util::poll!(&mut second).is_pending());
        drop(guard);
        assert!(first.await.is_err());
        std::fs::remove_dir(&path).unwrap();
        second.await.unwrap();
        assert!(path.is_file());
    }

    #[tokio::test]
    async fn temp_file_collision_preserves_the_existing_file_and_still_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.json");
        let (store, _) = StatusStore::load(Some(path.clone())).unwrap();
        let stale = dir
            .path()
            .join(format!(".status.json.{}.1.tmp", std::process::id()));
        std::fs::write(&stale, b"previous writer").unwrap();
        let result = store.persist_with(BTreeMap::new).await;
        assert_eq!(std::fs::read(&stale).unwrap(), b"previous writer");
        result.unwrap();
        assert!(path.is_file());
        assert!(StatusStore::load(Some(path)).unwrap().1.is_empty());
    }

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
