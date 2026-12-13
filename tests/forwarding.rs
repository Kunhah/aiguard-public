//! Durable audit queue: bounds, idempotency, offline behavior, and privacy.

use aiguard::forward::{EnqueueOutcome, Queue, QueueLimits, QueuedEvent};
use std::fs;
use tempfile::TempDir;

fn queue(temp: &TempDir, limits: QueueLimits) -> Queue {
    Queue::new(temp.path().join("audit-queue.jsonl"), limits)
}

fn enqueue(q: &Queue, timestamp: u64, action: &str) -> EnqueueOutcome {
    q.enqueue(
        timestamp,
        "hospital-a",
        "hospital-a-app",
        "Read",
        Some("protected_path"),
        action,
        &"a".repeat(64),
    )
}

#[test]
fn queues_and_reads_back_events() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    let now = aiguard::managed::now_secs().unwrap();
    assert_eq!(enqueue(&q, now, "block"), EnqueueOutcome::Queued);
    assert_eq!(enqueue(&q, now, "allow"), EnqueueOutcome::Queued);
    assert_eq!(q.depth(), 2);
}

#[test]
fn an_absent_queue_reads_as_empty_rather_than_failing() {
    let t = TempDir::new().unwrap();
    assert_eq!(queue(&t, QueueLimits::default()).depth(), 0);
}

/// Two identical decisions must not collapse into one record, or the audit trail
/// would silently under-count repeated blocked attempts.
#[test]
fn identical_events_receive_distinct_ids() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    let now = aiguard::managed::now_secs().unwrap();
    enqueue(&q, now, "block");
    enqueue(&q, now, "block");
    let events = q.read();
    assert_eq!(events.len(), 2);
    assert_ne!(events[0].event_id, events[1].event_id);
}

/// Retries reuse the stored id, so the control plane can deduplicate a delivery whose
/// acknowledgement was lost.
#[test]
fn ids_are_stable_across_reads_so_redelivery_deduplicates() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    enqueue(&q, aiguard::managed::now_secs().unwrap(), "block");
    assert_eq!(q.read()[0].event_id, q.read()[0].event_id);
    assert_eq!(q.read()[0].event_id.len(), 64);
}

#[test]
fn the_queue_is_bounded_and_drops_the_oldest_records() {
    let t = TempDir::new().unwrap();
    let limits = QueueLimits {
        max_events: 5,
        max_age_secs: 86_400,
    };
    let q = queue(&t, limits);
    let now = aiguard::managed::now_secs().unwrap();
    for i in 0..5 {
        assert_eq!(enqueue(&q, now + i, "allow"), EnqueueOutcome::Queued);
    }
    // The sixth enqueue must report the loss rather than silently discarding it.
    assert_eq!(
        enqueue(&q, now + 5, "block"),
        EnqueueOutcome::QueuedAfterDroppingOldest(1)
    );
    let events = q.read();
    assert_eq!(events.len(), 5);
    assert_eq!(events.last().unwrap().action, "block");
    assert_eq!(events.first().unwrap().timestamp, now + 1);
}

#[test]
fn records_past_the_retention_window_are_not_returned() {
    let t = TempDir::new().unwrap();
    let q = queue(
        &t,
        QueueLimits {
            max_events: 100,
            max_age_secs: 3600,
        },
    );
    let now = aiguard::managed::now_secs().unwrap();
    enqueue(&q, now - 100_000, "allow");
    enqueue(&q, now, "block");
    let events = q.read();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "block");
}

#[test]
fn acknowledging_removes_only_delivered_records() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    let now = aiguard::managed::now_secs().unwrap();
    enqueue(&q, now, "allow");
    enqueue(&q, now, "block");
    let delivered = vec![q.read()[0].event_id.clone()];
    q.acknowledge(&delivered).unwrap();
    let remaining = q.read();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].action, "block");
}

/// Offline behavior: nothing is acknowledged, so nothing is lost.
#[test]
fn an_empty_acknowledgement_retains_everything() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    let now = aiguard::managed::now_secs().unwrap();
    enqueue(&q, now, "allow");
    enqueue(&q, now, "block");
    q.acknowledge(&[]).unwrap();
    assert_eq!(q.depth(), 2);
}

/// The queue file is untrusted input like anything else on disk.
#[test]
fn corrupted_lines_are_skipped_without_losing_valid_records() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    enqueue(&q, aiguard::managed::now_secs().unwrap(), "block");
    let path = q.path().to_path_buf();
    let mut contents = fs::read_to_string(&path).unwrap();
    contents.push_str("{ not json\n\n{\"event_id\":\"short\"}\n");
    fs::write(&path, contents).unwrap();
    let events = q.read();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "block");
}

#[cfg(unix)]
#[test]
fn the_queue_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    enqueue(&q, aiguard::managed::now_secs().unwrap(), "block");
    let mode = fs::metadata(q.path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "queue must not be readable by other users");
}

/// The queue must never carry prompt, command, path, or source content: only the
/// metadata schema the local audit log already records.
#[test]
fn the_queue_carries_only_the_metadata_schema() {
    let t = TempDir::new().unwrap();
    let q = queue(&t, QueueLimits::default());
    enqueue(&q, aiguard::managed::now_secs().unwrap(), "block");
    let line = fs::read_to_string(q.path()).unwrap();
    let value: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "action",
            "client",
            "content_hash",
            "event_id",
            "repository_id",
            "rule",
            "timestamp",
            "tool",
        ]
    );
    // Round-trips through the strict schema the control plane accepts.
    serde_json::from_str::<QueuedEvent>(line.trim()).unwrap();
}

// ------------------------------------------------------------ retry backoff

use aiguard::forward::BackoffPolicy;

fn backoff_queue(temp: &TempDir, base: u64, cap: u64) -> Queue {
    Queue::new(
        temp.path().join("audit-queue.jsonl"),
        QueueLimits::default(),
    )
    .with_backoff(BackoffPolicy {
        base_secs: base,
        cap_secs: cap,
    })
}

#[test]
fn a_fresh_queue_has_no_backoff_window() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    assert_eq!(q.backoff_remaining(1_000_000), 0);
    assert_eq!(q.backoff_state().consecutive_failures, 0);
}

#[test]
fn failures_extend_the_retry_delay_exponentially() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    let now = 1_000_000;

    let first = q.record_failure(now, "offline");
    assert_eq!(first.consecutive_failures, 1);
    let one = first.next_attempt_at - now;

    let second = q.record_failure(now, "offline");
    assert_eq!(second.consecutive_failures, 2);
    let two = second.next_attempt_at - now;

    let third = q.record_failure(now, "offline");
    let three = third.next_attempt_at - now;

    // Jitter is bounded well below the base delay, so the doubling stays visible.
    assert!((60..90).contains(&one), "{one}");
    assert!((120..150).contains(&two), "{two}");
    assert!((240..270).contains(&three), "{three}");
}

#[test]
fn the_retry_delay_is_capped() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 300);
    let now = 1_000_000;
    for _ in 0..12 {
        q.record_failure(now, "offline");
    }
    let delay = q.backoff_state().next_attempt_at - now;
    assert!(
        (300..330).contains(&delay),
        "delay {delay} must be capped near 300"
    );
}

#[test]
fn backoff_is_deterministic_for_the_same_queue() {
    let t = TempDir::new().unwrap();
    let now = 1_000_000;
    let first = backoff_queue(&t, 60, 3600).record_failure(now, "offline");
    fs::remove_file(backoff_queue(&t, 60, 3600).state_path()).unwrap();
    let second = backoff_queue(&t, 60, 3600).record_failure(now, "offline");
    assert_eq!(first.next_attempt_at, second.next_attempt_at);
}

#[test]
fn success_clears_the_backoff_window() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    q.record_failure(1_000_000, "offline");
    assert!(q.backoff_remaining(1_000_000) > 0);
    q.record_success();
    assert_eq!(q.backoff_remaining(1_000_000), 0);
    assert_eq!(q.backoff_state().consecutive_failures, 0);
}

#[test]
fn the_window_elapses_on_its_own() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    let state = q.record_failure(1_000_000, "offline");
    assert_eq!(q.backoff_remaining(state.next_attempt_at), 0);
    assert_eq!(q.backoff_remaining(state.next_attempt_at + 10), 0);
}

/// Retry pacing must never wedge telemetry permanently because a file was mangled.
#[test]
fn a_corrupt_backoff_sidecar_fails_open() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    q.record_failure(1_000_000, "offline");
    fs::write(q.state_path(), "{ not json").unwrap();
    assert_eq!(q.backoff_remaining(1_000_000), 0);
}

/// The sidecar records local status only, never server responses or event data.
#[test]
fn the_backoff_sidecar_holds_no_event_data() {
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    enqueue(&q, aiguard::managed::now_secs().unwrap(), "block");
    q.record_failure(1_000_000, "audit forwarding request failed");
    let body = fs::read_to_string(q.state_path()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["consecutive_failures", "last_error", "next_attempt_at"]
    );
    assert!(!body.contains("hospital-a-app"));
}

#[cfg(unix)]
#[test]
fn the_backoff_sidecar_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new().unwrap();
    let q = backoff_queue(&t, 60, 3600);
    q.record_failure(1_000_000, "offline");
    let mode = fs::metadata(q.state_path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}
