//! Durable, privacy-preserving audit forwarding queue.
//!
//! Forwarding is **telemetry, not enforcement**. Enqueue failures never block a
//! protected action; the local append-only audit log remains the authoritative
//! record and a failure to write *that* still fails closed. See `LIMITATIONS.md`.
//!
//! Only the existing audit metadata schema is queued. No prompt, command, path, or
//! source content ever enters the queue.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// One queued record. `event_id` is stable across retries so the server can
/// deduplicate an event that was delivered but whose acknowledgement was lost.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QueuedEvent {
    pub event_id: String,
    pub timestamp: u64,
    pub client: String,
    pub repository_id: String,
    pub tool: String,
    pub rule: Option<String>,
    pub action: String,
    pub content_hash: String,
}

/// Bounds that keep the queue from growing without limit on a long-offline machine.
#[derive(Debug, Clone, Copy)]
pub struct QueueLimits {
    pub max_events: usize,
    pub max_age_secs: u64,
}

impl Default for QueueLimits {
    fn default() -> Self {
        Self {
            max_events: 10_000,
            max_age_secs: 14 * 24 * 60 * 60,
        }
    }
}

/// Result of an enqueue attempt, so the caller can surface queue health without
/// ever letting telemetry failure influence the security decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued,
    /// The queue was at capacity; the oldest records were discarded to make room.
    QueuedAfterDroppingOldest(usize),
    /// The queue could not be written at all. Observable, never blocking.
    Failed,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Derive a stable identifier for a newly observed event.
///
/// The nanosecond clock and process id disambiguate two otherwise identical
/// decisions in the same second, so distinct events are not collapsed by dedup.
fn derive_event_id(
    timestamp: u64,
    client: &str,
    repository_id: &str,
    tool: &str,
    action: &str,
    content_hash: &str,
) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let material = format!(
        "{timestamp}|{client}|{repository_id}|{tool}|{action}|{content_hash}|{nanos}|{}",
        std::process::id()
    );
    format!("{:x}", Sha256::digest(material.as_bytes()))
}

/// Retry pacing for a control plane that is down or rejecting deliveries.
///
/// Deterministic by design: the delay is a pure function of the consecutive-failure
/// count and a per-queue jitter offset, so it is testable and reproducible. The jitter
/// is derived from the queue path, which keeps a fleet of agents from retrying in
/// lockstep while keeping any single agent's schedule stable across runs.
#[derive(Debug, Clone, Copy)]
pub struct BackoffPolicy {
    pub base_secs: u64,
    pub cap_secs: u64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_secs: 60,
            cap_secs: 3600,
        }
    }
}

impl BackoffPolicy {
    /// Delay after `failures` consecutive failures, before jitter.
    fn delay_secs(&self, failures: u32) -> u64 {
        if failures == 0 {
            return 0;
        }
        let shift = (failures - 1).min(16);
        self.base_secs
            .saturating_mul(1u64 << shift)
            .min(self.cap_secs)
    }
}

/// Persisted retry state. Kept beside the queue so backoff survives process exit —
/// the hook is a short-lived process, so in-memory state would be useless here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackoffState {
    pub consecutive_failures: u32,
    pub next_attempt_at: u64,
    pub last_error: Option<String>,
}

pub struct Queue {
    path: PathBuf,
    limits: QueueLimits,
    backoff: BackoffPolicy,
}

impl Queue {
    pub fn new(path: PathBuf, limits: QueueLimits) -> Self {
        Self {
            path,
            limits,
            backoff: BackoffPolicy::default(),
        }
    }

    pub fn with_backoff(mut self, backoff: BackoffPolicy) -> Self {
        self.backoff = backoff;
        self
    }

    /// Sidecar holding retry state. Never contains event data.
    pub fn state_path(&self) -> PathBuf {
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("queue");
        self.path.with_file_name(format!("{name}.backoff.json"))
    }

    /// Read retry state, treating a missing or corrupt sidecar as "no backoff".
    /// Failing open here is correct: retry pacing must never be able to wedge
    /// telemetry permanently because a file got mangled.
    pub fn backoff_state(&self) -> BackoffState {
        fs::read(self.state_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Seconds remaining before the next delivery attempt is due, if any.
    pub fn backoff_remaining(&self, now: u64) -> u64 {
        self.backoff_state().next_attempt_at.saturating_sub(now)
    }

    /// Record a failed delivery and schedule the next attempt.
    /// The stored reason is a fixed local string, never a server response body.
    pub fn record_failure(&self, now: u64, reason: &str) -> BackoffState {
        let previous = self.backoff_state();
        let failures = previous.consecutive_failures.saturating_add(1);
        let delay = self
            .backoff
            .delay_secs(failures)
            .saturating_add(self.jitter_secs());
        let state = BackoffState {
            consecutive_failures: failures,
            next_attempt_at: now.saturating_add(delay),
            last_error: Some(reason.to_owned()),
        };
        self.write_state(&state);
        state
    }

    /// Clear retry state after a successful delivery.
    pub fn record_success(&self) {
        let _ = fs::remove_file(self.state_path());
    }

    /// Stable per-queue spread so a fleet does not retry in lockstep.
    /// Bounded to under a minute so it never dominates the backoff schedule.
    fn jitter_secs(&self) -> u64 {
        let digest = Sha256::digest(self.path.to_string_lossy().as_bytes());
        u64::from(digest[0]) % 30
    }

    fn write_state(&self, state: &BackoffState) {
        let Ok(body) = serde_json::to_vec(state) else {
            return;
        };
        let path = self.state_path();
        if let Ok(mut file) = create_private(&path) {
            let _ = file.write_all(&body);
            let _ = file.sync_all();
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read every well-formed record, discarding malformed lines and records older
    /// than the retention bound. A corrupted line never aborts the read: the queue is
    /// treated as hostile input like everything else on disk.
    pub fn read(&self) -> Vec<QueuedEvent> {
        let Ok(contents) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let cutoff = now_secs().saturating_sub(self.limits.max_age_secs);
        contents
            .lines()
            .filter_map(|line| serde_json::from_str::<QueuedEvent>(line).ok())
            .filter(|event| event.timestamp >= cutoff)
            .collect()
    }

    pub fn depth(&self) -> usize {
        self.read().len()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        timestamp: u64,
        client: &str,
        repository_id: &str,
        tool: &str,
        rule: Option<&str>,
        action: &str,
        content_hash: &str,
    ) -> EnqueueOutcome {
        let event = QueuedEvent {
            event_id: derive_event_id(timestamp, client, repository_id, tool, action, content_hash),
            timestamp,
            client: client.to_owned(),
            repository_id: repository_id.to_owned(),
            tool: tool.to_owned(),
            rule: rule.map(str::to_owned),
            action: action.to_owned(),
            content_hash: content_hash.to_owned(),
        };

        // Compact only when the queue is actually at capacity. The cheap line count
        // avoids parsing every record on the common path, which runs inside the hook.
        if self.approximate_len() < self.limits.max_events {
            return match self.append(&event) {
                Ok(()) => EnqueueOutcome::Queued,
                Err(()) => EnqueueOutcome::Failed,
            };
        }

        // Dropping the oldest records keeps recent security-relevant events, and the
        // number dropped is reported so the operator can see telemetry loss.
        let existing = self.read();
        if existing.len() >= self.limits.max_events {
            let keep_from = existing.len() + 1 - self.limits.max_events;
            let retained: Vec<_> = existing[keep_from..].to_vec();
            if self.rewrite(&retained).is_err() {
                return EnqueueOutcome::Failed;
            }
            return match self.append(&event) {
                Ok(()) => EnqueueOutcome::QueuedAfterDroppingOldest(keep_from),
                Err(()) => EnqueueOutcome::Failed,
            };
        }
        match self.append(&event) {
            Ok(()) => EnqueueOutcome::Queued,
            Err(()) => EnqueueOutcome::Failed,
        }
    }

    /// Cheap upper bound on queue length: counts newlines without parsing JSON.
    fn approximate_len(&self) -> usize {
        fs::read(&self.path)
            .map(|bytes| bytes.iter().filter(|&&b| b == b'\n').count())
            .unwrap_or(0)
    }

    fn append(&self, event: &QueuedEvent) -> Result<(), ()> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|_| ())?;
        }
        let line = serde_json::to_string(event).map_err(|_| ())?;
        let mut file = open_private_append(&self.path)?;
        file.write_all(line.as_bytes()).map_err(|_| ())?;
        file.write_all(b"\n").map_err(|_| ())?;
        Ok(())
    }

    /// Replace the queue contents atomically, so a crash mid-flush cannot truncate it.
    pub fn rewrite(&self, events: &[QueuedEvent]) -> Result<(), String> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("audit queue path has no parent directory")?;
        fs::create_dir_all(parent).map_err(|_| "cannot create audit queue directory")?;
        let temporary = parent.join(format!(
            "{}.{}.tmp",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("queue"),
            std::process::id()
        ));
        let mut body = String::new();
        for event in events {
            body.push_str(
                &serde_json::to_string(event).map_err(|_| "cannot serialize audit queue")?,
            );
            body.push('\n');
        }
        {
            let mut file =
                create_private(&temporary).map_err(|()| "cannot create audit queue file")?;
            file.write_all(body.as_bytes())
                .map_err(|_| "cannot write audit queue")?;
            file.sync_all().map_err(|_| "cannot flush audit queue")?;
        }
        fs::rename(&temporary, &self.path).map_err(|_| {
            let _ = fs::remove_file(&temporary);
            "cannot atomically replace audit queue".to_owned()
        })
    }

    /// Remove the delivered ids from the queue, retaining everything else.
    pub fn acknowledge(&self, delivered: &[String]) -> Result<(), String> {
        let remaining: Vec<_> = self
            .read()
            .into_iter()
            .filter(|event| !delivered.contains(&event.event_id))
            .collect();
        self.rewrite(&remaining)
    }
}

#[cfg(unix)]
fn open_private_append(path: &Path) -> Result<fs::File, ()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| ())
}

#[cfg(not(unix))]
fn open_private_append(path: &Path) -> Result<fs::File, ()> {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| ())
}

#[cfg(unix)]
fn create_private(path: &Path) -> Result<fs::File, ()> {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = fs::remove_file(path);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| ())
}

#[cfg(not(unix))]
fn create_private(path: &Path) -> Result<fs::File, ()> {
    let _ = fs::remove_file(path);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| ())
}
