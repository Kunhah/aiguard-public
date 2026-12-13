//! End-to-end coverage of the `aiguard` binary, especially the managed-policy hook
//! path where the signed cache is re-verified on every invocation.

use aiguard::managed::{Envelope, POLICY_SCHEMA, SignedPolicy, sha256_hex, write_cache};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_aiguard");

const POLICY_YAML: &str = r#"version: 1
client: hospital-a
classification: restricted
approved_ai: [claude-code]
repository:
  id: hospital-a-app
  root: repo
protected_paths: [".env*", "**/*.pem"]
detectors: [api_key, private_key, database_url, cpf, cnpj, credit_card]
cross_client_identifiers: [bank-b]
agent_permissions:
  filesystem: repository-only
  production_commands: require-approval
  destructive_commands: block
logging:
  store_prompt_content: false
"#;

struct Env {
    _temp: TempDir,
    dir: PathBuf,
    cache: PathBuf,
    keys: PathBuf,
    audit: PathBuf,
    repo: PathBuf,
}

fn setup_ttl(signer: &SigningKey, pinned: &SigningKey, age_offset: i64, ttl: u64) -> Env {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().to_path_buf();
    let repo = dir.join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/main.rs"), "fn main() {}").unwrap();
    fs::write(repo.join(".env"), "SECRET=1").unwrap();

    let now = aiguard::managed::now_secs().unwrap() as i64;
    let issued_at = (now + age_offset).max(0) as u64;
    let envelope = Envelope {
        schema: POLICY_SCHEMA.to_owned(),
        client: "hospital-a".into(),
        repository_id: "hospital-a-app".into(),
        version: 4,
        issued_at,
        expires_at: issued_at + ttl,
        policy_sha256: sha256_hex(POLICY_YAML.as_bytes()),
    };
    let signed = SignedPolicy {
        signature: STANDARD.encode(signer.sign(&envelope.signing_bytes()).to_bytes()),
        envelope,
        policy_yaml: POLICY_YAML.to_owned(),
    };
    let cache = dir.join("policy.signed.json");
    write_cache(&cache, &signed).unwrap();

    let keys = dir.join("pinned-keys.txt");
    fs::write(
        &keys,
        format!(
            "# pinned aiguard signing keys\n{}\n",
            STANDARD.encode(pinned.verifying_key().to_bytes())
        ),
    )
    .unwrap();

    Env {
        _temp: temp,
        audit: dir.join("audit.jsonl"),
        cache,
        keys,
        repo,
        dir,
    }
}

/// A freshly issued, long-enough-lived envelope: the common case.
fn setup(signer: &SigningKey, pinned: &SigningKey, age_offset: i64) -> Env {
    setup_ttl(signer, pinned, age_offset, 3600)
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str], stdin: &str) -> Run {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The binary may reject its arguments and exit before reading stdin, so a
    // broken pipe here is expected. The exit status and output are what matter.
    let _ = child.stdin.as_mut().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn hook(env: &Env, extra: &[&str], stdin: &str) -> Run {
    let mut args: Vec<&str> = vec![
        "hook",
        "--managed-policy",
        env.cache.to_str().unwrap(),
        "--signing-key",
        env.keys.to_str().unwrap(),
        "--audit",
        env.audit.to_str().unwrap(),
        "--enforce-exit-code",
    ];
    args.extend_from_slice(extra);
    run(&args, stdin)
}

fn read_event(repo: &Path) -> String {
    format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":"{}","tool_input":{{"file_path":"src/main.rs"}}}}"#,
        repo.display()
    )
}

#[test]
fn a_verified_managed_policy_allows_repository_source() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let result = hook(&env, &[], &read_event(&env.repo));
    assert_eq!(result.code, 0, "stderr: {}", result.stderr);
    assert!(
        result.stdout.contains("\"action\":\"allow\""),
        "{}",
        result.stdout
    );
    assert!(env.audit.exists(), "local audit record must be written");
}

#[test]
fn a_verified_managed_policy_still_blocks_protected_files() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let event = format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":"{}","tool_input":{{"file_path":".env"}}}}"#,
        env.repo.display()
    );
    let result = hook(&env, &[], &event);
    assert_eq!(result.code, 2);
    assert!(
        result.stdout.contains("protected_path"),
        "{}",
        result.stdout
    );
}

/// The decisive regression: the hook must re-verify the cache every run, so editing
/// the cached policy on disk fails closed instead of taking effect.
#[test]
fn a_tampered_cache_fails_closed_at_hook_time() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let mut signed: SignedPolicy = serde_json::from_slice(&fs::read(&env.cache).unwrap()).unwrap();
    signed.policy_yaml = signed.policy_yaml.replace(
        "protected_paths: [\".env*\", \"**/*.pem\"]",
        "protected_paths: [\"nothing\"]",
    );
    fs::write(&env.cache, serde_json::to_vec(&signed).unwrap()).unwrap();

    let result = hook(&env, &[], &read_event(&env.repo));
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("signed digest"),
        "stderr: {}",
        result.stderr
    );
}

/// A policy signed by a key the agent does not pin is refused, which is exactly the
/// case that a response-supplied signing key would have accepted.
#[test]
fn a_policy_signed_by_an_unpinned_key_fails_closed() {
    let attacker = SigningKey::from_bytes(&[9; 32]);
    let trusted = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&attacker, &trusted, -60);
    let result = hook(&env, &[], &read_event(&env.repo));
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("pinned signing key"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn a_stale_cache_fails_closed() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    // Long-lived envelope, so the maximum-age bound is what fails rather than expiry.
    let env = setup_ttl(&signer, &signer, -50_000, 500_000);
    let result = hook(&env, &["--max-policy-age", "3600"], &read_event(&env.repo));
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("older than"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn an_expired_cache_fails_closed() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -7200);
    let result = hook(
        &env,
        &["--max-policy-age", "999999"],
        &read_event(&env.repo),
    );
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("expired"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn a_pinned_minimum_version_refuses_an_older_policy() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    // The cache holds version 4; requiring 5 or newer must fail closed.
    let result = hook(&env, &["--min-policy-version", "5"], &read_event(&env.repo));
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("rollback"),
        "stderr: {}",
        result.stderr
    );
    // Requiring 4 is satisfied.
    let ok = hook(&env, &["--min-policy-version", "4"], &read_event(&env.repo));
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
}

#[test]
fn a_malformed_cache_fails_closed() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    fs::write(&env.cache, "{ not json").unwrap();
    let result = hook(&env, &[], &read_event(&env.repo));
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("malformed"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn a_missing_pinned_key_file_fails_closed() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    fs::remove_file(&env.keys).unwrap();
    let result = hook(&env, &[], &read_event(&env.repo));
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("pinned"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn managed_policy_requires_a_pinned_key_file() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let result = run(
        &[
            "hook",
            "--managed-policy",
            env.cache.to_str().unwrap(),
            "--audit",
            env.audit.to_str().unwrap(),
        ],
        &read_event(&env.repo),
    );
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("--signing-key"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn a_policy_source_is_mandatory_and_exclusive() {
    let missing = run(&["hook"], "{}");
    assert_ne!(missing.code, 0);
    let both = run(
        &["hook", "--policy", "a.yaml", "--managed-policy", "b.json"],
        "{}",
    );
    assert_ne!(both.code, 0);
}

#[test]
fn the_hook_queues_metadata_for_forwarding_without_blocking() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let queue = env.dir.join("queue.jsonl");
    let result = hook(
        &env,
        &["--queue", queue.to_str().unwrap()],
        &read_event(&env.repo),
    );
    assert_eq!(result.code, 0, "stderr: {}", result.stderr);
    let line = fs::read_to_string(&queue).unwrap();
    let value: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(value["action"], "allow");
    assert_eq!(value["repository_id"], "hospital-a-app");
    // Nothing from the event body may appear in the queue.
    assert!(!line.contains("src/main.rs"), "queue must not carry paths");
}

#[test]
fn queue_status_reports_depth_as_json() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let queue = env.dir.join("queue.jsonl");
    hook(
        &env,
        &["--queue", queue.to_str().unwrap()],
        &read_event(&env.repo),
    );
    let status = run(&["queue-status", "--queue", queue.to_str().unwrap()], "");
    assert_eq!(status.code, 0);
    let value: serde_json::Value = serde_json::from_str(status.stdout.trim()).unwrap();
    assert_eq!(value["depth"], 1);
}

/// Bearer tokens must not be sent in the clear to a non-loopback host by accident.
#[test]
fn plaintext_http_to_a_remote_host_is_refused() {
    let t = TempDir::new().unwrap();
    let result = run(
        &[
            "fetch-policy",
            "--url",
            "http://control.example.com",
            "--repository",
            "hospital-a-app",
            "--token",
            "test-token",
            "--signing-key",
            t.path().join("keys.txt").to_str().unwrap(),
            "--output",
            t.path().join("cache.json").to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("plaintext"),
        "stderr: {}",
        result.stderr
    );
}

#[test]
fn an_invalid_repository_identifier_is_rejected_before_any_request() {
    let t = TempDir::new().unwrap();
    let result = run(
        &[
            "fetch-policy",
            "--url",
            "https://control.example.com",
            "--repository",
            "../../etc/passwd",
            "--token",
            "test-token",
            "--signing-key",
            t.path().join("keys.txt").to_str().unwrap(),
            "--output",
            t.path().join("cache.json").to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("unsupported characters"),
        "stderr: {}",
        result.stderr
    );
}

#[cfg(unix)]
#[test]
fn the_policy_cache_and_audit_log_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    hook(&env, &[], &read_event(&env.repo));
    for path in [&env.cache, &env.audit] {
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} must be owner-only", path.display());
    }
}

#[test]
fn validate_accepts_a_good_policy_and_rejects_a_bad_one() {
    let t = TempDir::new().unwrap();
    fs::create_dir_all(t.path().join("repo")).unwrap();
    let good = t.path().join("good.yaml");
    fs::write(&good, POLICY_YAML).unwrap();
    assert_eq!(
        run(&["validate", "--policy", good.to_str().unwrap()], "").code,
        0
    );

    let bad = t.path().join("bad.yaml");
    fs::write(
        &bad,
        POLICY_YAML.replace("store_prompt_content: false", "store_prompt_content: true"),
    )
    .unwrap();
    assert_eq!(
        run(&["validate", "--policy", bad.to_str().unwrap()], "").code,
        2
    );
}

/// `--repository` binds the hook to an expected repository, so a cache swapped for
/// another repository's validly signed policy is refused rather than adopted.
#[test]
fn an_explicit_repository_binding_is_enforced() {
    let signer = SigningKey::from_bytes(&[1; 32]);
    let env = setup(&signer, &signer, -60);
    let wrong = hook(
        &env,
        &["--repository", "bank-b-app"],
        &read_event(&env.repo),
    );
    assert_eq!(wrong.code, 2);
    assert!(
        wrong.stderr.contains("different repository"),
        "stderr: {}",
        wrong.stderr
    );
    let right = hook(
        &env,
        &["--repository", "hospital-a-app"],
        &read_event(&env.repo),
    );
    assert_eq!(right.code, 0, "stderr: {}", right.stderr);
}

#[test]
fn repository_binding_is_rejected_for_unsigned_policies() {
    let t = TempDir::new().unwrap();
    fs::create_dir_all(t.path().join("repo")).unwrap();
    let policy = t.path().join("policy.yaml");
    fs::write(&policy, POLICY_YAML).unwrap();
    let result = run(
        &[
            "hook",
            "--policy",
            policy.to_str().unwrap(),
            "--repository",
            "hospital-a-app",
        ],
        "{}",
    );
    assert_eq!(result.code, 2);
    assert!(
        result.stderr.contains("--repository applies"),
        "stderr: {}",
        result.stderr
    );
}
