use aiguard::{
    Engine, audit,
    engine::hook_output,
    forward::{BackoffPolicy, EnqueueOutcome, Queue, QueueLimits, QueuedEvent},
    managed::{self, PinnedKeys, SignedPolicy, VerificationContext},
    policy::LoadedPolicy,
};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

/// Upper bound on a control-plane response body. A hostile or broken control plane
/// must not be able to exhaust agent memory.
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Default maximum age of a signed policy before the agent refuses to use it.
const DEFAULT_MAX_POLICY_AGE_SECS: u64 = 24 * 60 * 60;

#[derive(Parser)]
#[command(
    name = "aiguard",
    about = "Local security firewall for Claude Code hooks"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Where the hook gets its policy. Exactly one source must be supplied.
///
/// `--managed-policy` is the enforcing path: the cache is signature-verified against
/// locally pinned keys on every single invocation, so a tampered or stale cache
/// blocks rather than silently downgrading to an unverified policy.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct PolicySource {
    /// Unsigned local policy file. Development and single-machine use only.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Signed policy cache produced by `fetch-policy`. Requires `--signing-key`.
    #[arg(long)]
    managed_policy: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Evaluate one Claude Code hook event supplied as JSON on stdin.
    Hook {
        #[command(flatten)]
        source: PolicySource,
        /// File of pinned base64 Ed25519 public keys. Required with `--managed-policy`.
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Reject a signed policy issued more than this many seconds ago.
        #[arg(long, default_value_t = DEFAULT_MAX_POLICY_AGE_SECS)]
        max_policy_age: u64,
        /// Refuse any signed policy older than this version, pinning against rollback.
        #[arg(long)]
        min_policy_version: Option<u64>,
        /// Require the signed policy to be bound to this repository identifier.
        /// Without it, the cache is self-describing and a cache swapped for another
        /// validly signed repository's policy would be accepted.
        #[arg(long)]
        repository: Option<String>,
        #[arg(long, default_value = ".aiguard/audit.jsonl")]
        audit: PathBuf,
        /// Queue the decision's metadata for later forwarding to the control plane.
        #[arg(long)]
        queue: Option<PathBuf>,
        #[arg(long)]
        enforce_exit_code: bool,
    },
    /// Validate an unsigned local policy file.
    Validate {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Fetch, verify against pinned keys, and atomically cache a signed policy.
    FetchPolicy {
        #[arg(long)]
        url: String,
        #[arg(long)]
        repository: String,
        #[arg(long, env = "AIGUARD_AGENT_TOKEN")]
        token: String,
        /// File of pinned base64 Ed25519 public keys.
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = DEFAULT_MAX_POLICY_AGE_SECS)]
        max_policy_age: u64,
        /// Permit a plaintext control-plane URL. Bearer tokens are sent in the clear,
        /// so this is refused by default outside loopback addresses.
        #[arg(long)]
        allow_plaintext: bool,
    },
    /// Deliver queued audit metadata to the control plane and drop delivered records.
    Forward {
        #[arg(long)]
        url: String,
        #[arg(long, env = "AIGUARD_AGENT_TOKEN")]
        token: String,
        #[arg(long)]
        queue: PathBuf,
        /// Maximum records per request.
        #[arg(long, default_value_t = 500)]
        batch: usize,
        /// First retry delay after a failure; doubles per consecutive failure.
        #[arg(long, default_value_t = 60)]
        retry_base: u64,
        /// Upper bound on the retry delay.
        #[arg(long, default_value_t = 3600)]
        retry_cap: u64,
        /// Attempt delivery even while a backoff window is open.
        #[arg(long)]
        ignore_backoff: bool,
        #[arg(long)]
        allow_plaintext: bool,
    },
    /// Report local queue depth and oldest pending record, for monitoring.
    QueueStatus {
        #[arg(long)]
        queue: PathBuf,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("aiguard: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    match Cli::parse().command {
        Command::Validate { policy } => {
            let p = LoadedPolicy::load(&policy)?;
            println!(
                "valid policy: {} ({})",
                p.policy.client, p.policy.repository.id
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::FetchPolicy {
            url,
            repository,
            token,
            signing_key,
            output,
            max_policy_age,
            allow_plaintext,
        } => {
            let version = fetch_policy(
                &url,
                &repository,
                &token,
                &signing_key,
                &output,
                max_policy_age,
                allow_plaintext,
            )?;
            println!(
                "verified policy version {version} cached at {}",
                output.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Forward {
            url,
            token,
            queue,
            batch,
            retry_base,
            retry_cap,
            ignore_backoff,
            allow_plaintext,
        } => {
            let queue = Queue::new(queue, QueueLimits::default()).with_backoff(BackoffPolicy {
                base_secs: retry_base,
                cap_secs: retry_cap.max(retry_base),
            });
            forward_command(&url, &token, &queue, batch, ignore_backoff, allow_plaintext)
        }
        Command::QueueStatus { queue } => {
            let queue = Queue::new(queue, QueueLimits::default());
            let events = queue.read();
            let oldest = events.iter().map(|e| e.timestamp).min();
            let now = managed::now_secs().unwrap_or_default();
            let state = queue.backoff_state();
            println!(
                "{}",
                serde_json::json!({
                    "queue": queue.path().display().to_string(),
                    "depth": events.len(),
                    "oldest_timestamp": oldest,
                    "consecutive_failures": state.consecutive_failures,
                    "backoff_remaining_secs": queue.backoff_remaining(now),
                    "last_error": state.last_error,
                })
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Hook {
            source,
            signing_key,
            max_policy_age,
            min_policy_version,
            repository,
            audit: audit_path,
            queue,
            enforce_exit_code,
        } => hook(
            source,
            signing_key,
            max_policy_age,
            min_policy_version,
            repository,
            &audit_path,
            queue,
            enforce_exit_code,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn hook(
    source: PolicySource,
    signing_key: Option<PathBuf>,
    max_policy_age: u64,
    min_policy_version: Option<u64>,
    repository: Option<String>,
    audit_path: &Path,
    queue: Option<PathBuf>,
    enforce_exit_code: bool,
) -> Result<ExitCode, String> {
    // Resolve the policy before reading stdin. Any policy problem is fatal and must
    // not be influenced by the contents of the event being judged.
    let loaded = match (&source.policy, &source.managed_policy) {
        (Some(path), None) => {
            if signing_key.is_some() {
                return Err("--signing-key applies to --managed-policy, not --policy".into());
            }
            if repository.is_some() {
                return Err("--repository applies to --managed-policy, not --policy".into());
            }
            LoadedPolicy::load(path)?
        }
        (None, Some(cache_path)) => {
            let key_path = signing_key
                .ok_or("--managed-policy requires --signing-key with pinned public keys")?;
            let keys = PinnedKeys::load(&key_path)?;
            let signed = managed::read_cache(cache_path)?;
            let context = VerificationContext {
                // Prefer the operator's explicit binding. Falling back to the envelope's
                // own identifier keeps the cache self-describing; the policy body must
                // still declare the same repository and client, checked below.
                expected_repository: repository
                    .as_deref()
                    .unwrap_or(&signed.envelope.repository_id),
                now: managed::now_secs()?,
                max_age_secs: max_policy_age,
                minimum_version: min_policy_version.map(|v| v.saturating_sub(1)),
            };
            signed.verify(&keys, &context)?;
            let base = cache_path.parent().unwrap_or(Path::new("."));
            let loaded = LoadedPolicy::load_from_bytes(signed.policy_yaml.as_bytes(), base)?;
            if loaded.policy.repository.id != signed.envelope.repository_id
                || loaded.policy.client != signed.envelope.client
            {
                return Err(
                    "signed envelope does not match the identity declared inside the policy".into(),
                );
            }
            loaded
        }
        _ => return Err("exactly one of --policy or --managed-policy is required".into()),
    };

    let engine = Engine::new(loaded);
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|_| "cannot read hook input")?;
    let event: serde_json::Value = serde_json::from_str(&raw).map_err(|_| "malformed hook JSON")?;
    let decision = engine.decide(&event);
    let tool = event
        .get("tool_name")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| {
            event
                .get("hook_event_name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
        });

    // Local audit is part of the enforced path: a decision that cannot be recorded
    // is not allowed to proceed.
    let content_hash = audit::write(
        audit_path,
        engine.client(),
        engine.repository(),
        tool,
        decision.rule.as_deref(),
        decision.action,
        &raw,
    )?;

    // Forwarding is telemetry. It is observable on stderr but never blocking.
    if let Some(queue_path) = queue {
        let queue = Queue::new(queue_path, QueueLimits::default());
        let outcome = queue.enqueue(
            managed::now_secs().unwrap_or_default(),
            engine.client(),
            engine.repository(),
            tool,
            decision.rule.as_deref(),
            decision.action,
            &content_hash,
        );
        match outcome {
            EnqueueOutcome::Queued => {}
            EnqueueOutcome::QueuedAfterDroppingOldest(dropped) => {
                eprintln!(
                    "aiguard: audit forwarding queue full; dropped {dropped} oldest record(s)"
                );
            }
            EnqueueOutcome::Failed => {
                eprintln!(
                    "aiguard: could not queue audit metadata for forwarding \
                     (local audit log was written; enforcement is unaffected)"
                );
            }
        }
    }

    println!(
        "{}",
        serde_json::to_string(&hook_output(&event, &decision))
            .map_err(|_| "cannot serialize decision")?
    );
    Ok(if enforce_exit_code && decision.action == "block" {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

/// Reject a plaintext endpoint unless it is loopback or explicitly permitted.
fn check_transport(url: &str, allow_plaintext: bool) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err("control-plane URL must use http:// or https://".into());
    };
    let host = rest
        .split('/')
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    let hostname = host.split(':').next().unwrap_or("");
    let loopback = matches!(hostname, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    if loopback || allow_plaintext {
        Ok(())
    } else {
        Err(
            "refusing to send a bearer token over plaintext HTTP to a non-loopback host; \
             use https:// or pass --allow-plaintext deliberately"
                .into(),
        )
    }
}

#[derive(Deserialize)]
struct BatchAck {
    accepted: Vec<String>,
}

fn fetch_policy(
    url: &str,
    repository: &str,
    token: &str,
    signing_key: &Path,
    output: &Path,
    max_policy_age: u64,
    allow_plaintext: bool,
) -> Result<u64, String> {
    check_transport(url, allow_plaintext)?;
    if !managed::valid_identifier(repository, 256) {
        return Err("repository identifier contains unsupported characters".into());
    }
    let keys = PinnedKeys::load(signing_key)?;

    // Anti-rollback: a replacement must be strictly newer than what is installed.
    //
    // The installed version is trusted only if its signature and bindings verify, but
    // deliberately *not* subject to the freshness checks: an expired cache still proves
    // that this agent once accepted that version, so letting it age out must not reopen
    // the rollback window.
    let installed_version = managed::read_cache(output)
        .ok()
        .filter(|cached| {
            cached
                .verify(
                    &keys,
                    &VerificationContext {
                        expected_repository: repository,
                        // Evaluating at the envelope's own issue time makes the time
                        // based checks vacuous while leaving every other check intact.
                        now: cached.envelope.issued_at,
                        max_age_secs: u64::MAX,
                        minimum_version: None,
                    },
                )
                .is_ok()
        })
        .map(|cached| cached.envelope.version);

    let endpoint = format!(
        "{}/v1/agent/policies/{repository}",
        url.trim_end_matches('/')
    );
    let mut response = ureq::get(&endpoint)
        .header("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(|_| "policy fetch failed")?;
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .map_err(|_| "control plane response was unreadable or oversized")?;
    let signed: SignedPolicy = serde_json::from_str(&body)
        .map_err(|_| "control plane returned an invalid signed policy response")?;

    let context = VerificationContext {
        expected_repository: repository,
        now: managed::now_secs()?,
        max_age_secs: max_policy_age,
        minimum_version: installed_version,
    };
    signed.verify(&keys, &context)?;

    // Verified bytes must also satisfy local policy rules before they are installed.
    let base = output.parent().unwrap_or(Path::new("."));
    let loaded = LoadedPolicy::load_from_bytes(signed.policy_yaml.as_bytes(), base)?;
    if loaded.policy.repository.id != signed.envelope.repository_id
        || loaded.policy.client != signed.envelope.client
    {
        return Err(
            "signed envelope does not match the identity declared inside the policy".into(),
        );
    }

    managed::write_cache(output, &signed)?;
    Ok(signed.envelope.version)
}

/// Drive one forwarding attempt, honoring and updating the persisted backoff window.
///
/// Forwarding is telemetry, so a delivery failure is reported on stderr and exits 0.
/// Only a misconfiguration the operator must fix — a bad URL scheme or an unwritable
/// queue — is an error exit.
fn forward_command(
    url: &str,
    token: &str,
    queue: &Queue,
    batch: usize,
    ignore_backoff: bool,
    allow_plaintext: bool,
) -> Result<ExitCode, String> {
    check_transport(url, allow_plaintext)?;
    let now = managed::now_secs()?;
    let remaining = queue.backoff_remaining(now);
    if remaining > 0 && !ignore_backoff {
        let state = queue.backoff_state();
        println!(
            "backing off after {} consecutive failure(s); next attempt in {remaining}s \
             ({} record(s) queued)",
            state.consecutive_failures,
            queue.depth()
        );
        return Ok(ExitCode::SUCCESS);
    }

    match forward(url, token, queue, batch) {
        Ok((sent, left)) => {
            queue.record_success();
            println!("forwarded {sent} audit records; {left} remain queued");
            Ok(ExitCode::SUCCESS)
        }
        Err(reason) => {
            let state = queue.record_failure(now, &reason);
            let depth = queue.depth();
            eprintln!(
                "aiguard: {reason}; {depth} record(s) remain queued, next attempt in {}s \
                 (enforcement is unaffected)",
                state.next_attempt_at.saturating_sub(now)
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn forward(url: &str, token: &str, queue: &Queue, batch: usize) -> Result<(usize, usize), String> {
    let pending = queue.read();
    if pending.is_empty() {
        return Ok((0, 0));
    }
    let batch_size = batch.clamp(1, 1000);
    let chunk: Vec<QueuedEvent> = pending.iter().take(batch_size).cloned().collect();
    let endpoint = format!("{}/v1/agent/audit-events", url.trim_end_matches('/'));
    let mut response = ureq::post(&endpoint)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(serde_json::json!({ "events": chunk }))
        .map_err(|_| "audit forwarding request failed")?;
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .map_err(|_| "control plane acknowledgement was unreadable")?;
    let ack: BatchAck = serde_json::from_str(&body)
        .map_err(|_| "control plane returned an invalid acknowledgement")?;

    // Only drop records the server explicitly acknowledged. Anything else is retried.
    queue.acknowledge(&ack.accepted)?;
    Ok((ack.accepted.len(), queue.depth()))
}
