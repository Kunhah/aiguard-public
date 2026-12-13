//! HTTP-level integration tests against the real router, extractors, and middleware.
//!
//! These require a throwaway PostgreSQL database. Set `AIGUARD_TEST_DATABASE_URL` to
//! run them; without it each test reports that it was skipped rather than silently
//! passing, so a green run never implies coverage that did not execute.
//!
//! They share one database, so a mutex serializes them around a truncate.

use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use http_body_util::BodyExt;
use std::sync::OnceLock;
use tokio::sync::Mutex as AsyncMutex;
use tower::ServiceExt;

fn db_lock() -> &'static AsyncMutex<()> {
    static LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| AsyncMutex::new(()))
}

const BOOTSTRAP: &str = "bootstrap-token-for-tests-0123456789abcdef";

struct Harness {
    router: Router,
    public_key: String,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

/// Returns `None` when no test database is configured.
async fn harness() -> Option<Harness> {
    let url = env::var("AIGUARD_TEST_DATABASE_URL").ok()?;
    let guard = db_lock().lock().await;
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("test database is configured but unreachable");
    sqlx::migrate!().run(&pool).await.expect("migrations");
    sqlx::query(
        "TRUNCATE audit_events, token_repositories, admin_audit, policies, api_tokens CASCADE",
    )
    .execute(&pool)
    .await
    .expect("truncate");
    sqlx::query(
        "INSERT INTO api_tokens (token_hash, token_id, role, label)
         VALUES ($1, 'bootstrap', 'admin', 'bootstrap')",
    )
    .bind(hash(BOOTSTRAP))
    .execute(&pool)
    .await
    .expect("bootstrap token");

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let public_key = STANDARD.encode(signing_key.verifying_key().to_bytes());
    let state = AppState {
        pool,
        signing_key: Arc::new(signing_key),
        public_key: public_key.clone(),
        policy_ttl_secs: 3600,
        // A high ceiling so ordinary tests are unaffected; the limiter has its own test.
        limiter: Arc::new(RateLimiter::new(10_000, 60)),
    };
    Some(Harness {
        router: build_router(state),
        public_key,
        _guard: guard,
    })
}

/// Emits a visible note so a skipped run is never mistaken for a passing one.
macro_rules! require_db {
    () => {
        match harness().await {
            Some(h) => h,
            None => {
                eprintln!("SKIPPED: set AIGUARD_TEST_DATABASE_URL to run control-plane API tests");
                return;
            }
        }
    };
}

impl Harness {
    async fn send(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some(value) => request
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap(),
            None => request.body(Body::empty()).unwrap(),
        };
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    fn policy_yaml(&self, client: &str, repository: &str) -> String {
        format!(
            "version: 1\nclient: {client}\napproved_ai: [claude-code]\n\
             repository:\n  id: {repository}\n  root: ..\n\
             protected_paths: [\".env*\"]\ndetectors: [api_key]\n\
             agent_permissions:\n  filesystem: repository-only\n  \
             production_commands: require-approval\n  destructive_commands: block\n\
             logging:\n  store_prompt_content: false\n"
        )
    }

    async fn publish(&self, client: &str, repository: &str) -> serde_json::Value {
        let (status, body) = self
            .send(
                "POST",
                "/v1/admin/policies",
                Some(BOOTSTRAP),
                Some(serde_json::json!({
                    "client": client,
                    "repository_id": repository,
                    "policy_yaml": self.policy_yaml(client, repository),
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "publish failed: {body}");
        body
    }

    async fn agent_token(&self, repositories: &[&str]) -> String {
        let (status, body) = self
            .send(
                "POST",
                "/v1/admin/tokens",
                Some(BOOTSTRAP),
                Some(serde_json::json!({
                    "label": "test-agent",
                    "role": "agent",
                    "repositories": repositories,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "token issue failed: {body}");
        body["token"].as_str().unwrap().to_owned()
    }
}

fn audit_event(repository: &str, event_id_seed: char) -> serde_json::Value {
    serde_json::json!({
        "event_id": event_id_seed.to_string().repeat(64),
        "timestamp": 1_700_000_000i64,
        "client": "hospital-a",
        "repository_id": repository,
        "tool": "Read",
        "rule": "protected_path",
        "action": "block",
        "content_hash": "b".repeat(64),
    })
}

// ------------------------------------------------------------ authentication

#[tokio::test]
async fn health_needs_no_credential() {
    let h = require_db!();
    let (status, _) = h.send("GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn protected_routes_reject_missing_and_bogus_credentials() {
    let h = require_db!();
    for token in [None, Some("not-a-real-token")] {
        let (status, _) = h.send("GET", "/v1/admin/audit-events", token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn an_agent_token_cannot_reach_admin_routes() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    for uri in [
        "/v1/admin/audit-events",
        "/v1/admin/tokens",
        "/v1/admin/signing-key",
    ] {
        let (status, _) = h.send("GET", uri, Some(&agent), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri} must be admin-only");
    }
}

#[tokio::test]
async fn a_revoked_token_stops_working() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let (_, issued) = h
        .send(
            "POST",
            "/v1/admin/tokens",
            Some(BOOTSTRAP),
            Some(serde_json::json!({
                "label": "revoke-me", "role": "agent", "repositories": ["hospital-a-app"]
            })),
        )
        .await;
    let token = issued["token"].as_str().unwrap();
    let token_id = issued["token_id"].as_str().unwrap();

    let (before, _) = h
        .send(
            "GET",
            "/v1/agent/policies/hospital-a-app",
            Some(token),
            None,
        )
        .await;
    assert_eq!(before, StatusCode::OK);

    let (revoked, _) = h
        .send(
            "DELETE",
            &format!("/v1/admin/tokens/{token_id}"),
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert_eq!(revoked, StatusCode::OK);

    let (after, _) = h
        .send(
            "GET",
            "/v1/agent/policies/hospital-a-app",
            Some(token),
            None,
        )
        .await;
    assert_eq!(after, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_unscoped_agent_token_is_refused_at_issue_time() {
    let h = require_db!();
    let (status, _) = h
        .send(
            "POST",
            "/v1/admin/tokens",
            Some(BOOTSTRAP),
            Some(serde_json::json!({
                "label": "unscoped", "role": "agent", "repositories": []
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn token_listing_never_returns_secret_material() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    h.agent_token(&["hospital-a-app"]).await;
    let (status, body) = h
        .send("GET", "/v1/admin/tokens", Some(BOOTSTRAP), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = body.to_string();
    assert!(!text.contains("aig_"), "listing leaked a token: {text}");
    assert!(
        !text.contains("token_hash"),
        "listing leaked a hash: {text}"
    );
}

// ------------------------------------------------------------ scoping

#[tokio::test]
async fn an_agent_token_reads_only_its_scoped_repository() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    h.publish("bank-b", "bank-b-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;

    let (own, _) = h
        .send(
            "GET",
            "/v1/agent/policies/hospital-a-app",
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(own, StatusCode::OK);

    let (other, _) = h
        .send("GET", "/v1/agent/policies/bank-b-app", Some(&agent), None)
        .await;
    assert_eq!(
        other,
        StatusCode::FORBIDDEN,
        "cross-client policy read must be refused"
    );
}

#[tokio::test]
async fn an_agent_cannot_report_audit_for_another_repository() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    let (status, _) = h
        .send(
            "POST",
            "/v1/agent/audit-events",
            Some(&agent),
            Some(serde_json::json!({"events": [audit_event("bank-b-app", 'e')]})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_invalid_repository_identifier_is_rejected() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    let (status, _) = h
        .send(
            "GET",
            "/v1/agent/policies/..%2F..%2Fetc%2Fpasswd",
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------ policy lifecycle

/// The served envelope must verify under the public key an agent would have pinned,
/// and bind the repository it was requested for.
#[tokio::test]
async fn the_served_envelope_verifies_against_the_published_public_key() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    let (status, body) = h
        .send(
            "GET",
            "/v1/agent/policies/hospital-a-app",
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let envelope = Envelope {
        schema: body["envelope"]["schema"].as_str().unwrap().to_owned(),
        client: body["envelope"]["client"].as_str().unwrap().to_owned(),
        repository_id: body["envelope"]["repository_id"]
            .as_str()
            .unwrap()
            .to_owned(),
        version: body["envelope"]["version"].as_i64().unwrap(),
        issued_at: body["envelope"]["issued_at"].as_i64().unwrap(),
        expires_at: body["envelope"]["expires_at"].as_i64().unwrap(),
        policy_sha256: body["envelope"]["policy_sha256"]
            .as_str()
            .unwrap()
            .to_owned(),
    };
    assert_eq!(envelope.schema, POLICY_SCHEMA);
    assert_eq!(envelope.repository_id, "hospital-a-app");
    assert!(envelope.expires_at > envelope.issued_at);

    let policy_yaml = body["policy_yaml"].as_str().unwrap();
    assert_eq!(envelope.policy_sha256, hash(policy_yaml));

    let key_bytes: [u8; 32] = STANDARD.decode(&h.public_key).unwrap().try_into().unwrap();
    let key = VerifyingKey::from_bytes(&key_bytes).unwrap();
    let signature_bytes = STANDARD
        .decode(body["signature"].as_str().unwrap())
        .unwrap();
    let signature = Signature::from_slice(&signature_bytes).unwrap();
    key.verify(&envelope.signing_bytes(), &signature)
        .expect("served envelope must verify under the pinned key");
}

#[tokio::test]
async fn publishing_supersedes_the_previous_version() {
    let h = require_db!();
    let first = h.publish("hospital-a", "hospital-a-app").await;
    let second = h.publish("hospital-a", "hospital-a-app").await;
    assert_eq!(first["envelope"]["version"], 1);
    assert_eq!(second["envelope"]["version"], 2);

    let (status, history) = h
        .send(
            "GET",
            "/v1/admin/policies/hospital-a-app",
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let items = history["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "history must be retained, not overwritten");
    assert_eq!(items[0]["version"], 2);
    assert_eq!(items[0]["state"], "active");
    assert_eq!(items[1]["state"], "superseded");
    // History carries metadata and digests only.
    assert!(items[0].get("policy_yaml").is_none());
}

#[tokio::test]
async fn agents_receive_the_newest_version() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    let (_, body) = h
        .send(
            "GET",
            "/v1/agent/policies/hospital-a-app",
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(body["envelope"]["version"], 2);
}

#[tokio::test]
async fn a_revoked_policy_is_no_longer_served() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;

    let (status, _) = h
        .send(
            "POST",
            "/v1/admin/policies/hospital-a-app/revoke",
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (after, _) = h
        .send(
            "GET",
            "/v1/agent/policies/hospital-a-app",
            Some(&agent),
            None,
        )
        .await;
    assert_eq!(
        after,
        StatusCode::NOT_FOUND,
        "revoked policy must not serve"
    );
}

#[tokio::test]
async fn an_unsafe_policy_body_is_refused_at_publish_time() {
    let h = require_db!();
    let unsafe_yaml = h
        .policy_yaml("hospital-a", "hospital-a-app")
        .replace("store_prompt_content: false", "store_prompt_content: true");
    let (status, _) = h
        .send(
            "POST",
            "/v1/admin/policies",
            Some(BOOTSTRAP),
            Some(serde_json::json!({
                "client": "hospital-a",
                "repository_id": "hospital-a-app",
                "policy_yaml": unsafe_yaml,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------ audit

#[tokio::test]
async fn redelivering_a_batch_is_idempotent() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    let batch = serde_json::json!({"events": [audit_event("hospital-a-app", 'a')]});

    for _ in 0..3 {
        let (status, body) = h
            .send(
                "POST",
                "/v1/agent/audit-events",
                Some(&agent),
                Some(batch.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["accepted"].as_array().unwrap().len(), 1);
    }

    let (_, listed) = h
        .send("GET", "/v1/admin/audit-events", Some(BOOTSTRAP), None)
        .await;
    assert_eq!(
        listed["items"].as_array().unwrap().len(),
        1,
        "three identical deliveries must produce one row"
    );
}

#[tokio::test]
async fn audit_retrieval_filters_and_paginates() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    h.publish("bank-b", "bank-b-app").await;
    let agent = h.agent_token(&["hospital-a-app", "bank-b-app"]).await;

    let mut events = vec![];
    for (index, seed) in ['a', 'b', 'c'].iter().enumerate() {
        let mut event = audit_event("hospital-a-app", *seed);
        event["timestamp"] = serde_json::json!(1_700_000_000i64 + index as i64);
        events.push(event);
    }
    let mut other = audit_event("bank-b-app", 'd');
    other["client"] = serde_json::json!("bank-b");
    events.push(other);

    let (status, _) = h
        .send(
            "POST",
            "/v1/agent/audit-events",
            Some(&agent),
            Some(serde_json::json!({ "events": events })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, filtered) = h
        .send(
            "GET",
            "/v1/admin/audit-events?repository_id=hospital-a-app",
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert_eq!(filtered["items"].as_array().unwrap().len(), 3);

    let (_, by_client) = h
        .send(
            "GET",
            "/v1/admin/audit-events?client=bank-b",
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert_eq!(by_client["items"].as_array().unwrap().len(), 1);

    let (_, page) = h
        .send(
            "GET",
            "/v1/admin/audit-events?repository_id=hospital-a-app&limit=2",
            Some(BOOTSTRAP),
            None,
        )
        .await;
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let cursor = page["next_before"].as_i64().unwrap();
    let (_, next) = h
        .send(
            "GET",
            &format!("/v1/admin/audit-events?repository_id=hospital-a-app&before={cursor}"),
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert!(
        next["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["timestamp"].as_i64().unwrap() < cursor),
        "the cursor must not repeat rows"
    );
}

#[tokio::test]
async fn an_unknown_action_filter_is_rejected() {
    let h = require_db!();
    let (status, _) = h
        .send(
            "GET",
            "/v1/admin/audit-events?action=redact",
            Some(BOOTSTRAP),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_malformed_audit_event_is_rejected() {
    let h = require_db!();
    h.publish("hospital-a", "hospital-a-app").await;
    let agent = h.agent_token(&["hospital-a-app"]).await;
    let mut bad = audit_event("hospital-a-app", 'a');
    bad["content_hash"] = serde_json::json!("too-short");
    let (status, _) = h
        .send(
            "POST",
            "/v1/agent/audit-events",
            Some(&agent),
            Some(serde_json::json!({ "events": [bad] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------ limits and errors

#[tokio::test]
async fn an_oversized_body_is_refused() {
    let h = require_db!();
    let request = Request::builder()
        .method("POST")
        .uri("/v1/admin/policies")
        .header(AUTHORIZATION, format!("Bearer {BOOTSTRAP}"))
        .header("content-type", "application/json")
        .body(Body::from(vec![b'x'; MAX_BODY_BYTES + 4096]))
        .unwrap();
    let response = h.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn errors_carry_a_correlation_id_and_no_internal_detail() {
    let h = require_db!();
    let (status, body) = h
        .send("GET", "/v1/admin/audit-events", Some("bad-token"), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "authentication required");
    assert!(
        body["correlation_id"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
    let text = body.to_string();
    for leak in ["sqlx", "postgres", "SELECT", "token_hash"] {
        assert!(!text.contains(leak), "error leaked {leak}: {text}");
    }
}

#[tokio::test]
async fn a_credential_exceeding_its_rate_limit_is_refused() {
    let Some(h) = harness().await else {
        eprintln!("SKIPPED: set AIGUARD_TEST_DATABASE_URL to run control-plane API tests");
        return;
    };
    // Rebuild with a tight limit; the shared harness uses a deliberately high ceiling.
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&env::var("AIGUARD_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let state = AppState {
        pool,
        signing_key: Arc::new(SigningKey::from_bytes(&[7u8; 32])),
        public_key: h.public_key.clone(),
        policy_ttl_secs: 3600,
        limiter: Arc::new(RateLimiter::new(3, 60)),
    };
    let router = build_router(state);
    let send = || {
        router.clone().oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/admin/tokens")
                .header(AUTHORIZATION, format!("Bearer {BOOTSTRAP}"))
                .body(Body::empty())
                .unwrap(),
        )
    };
    for _ in 0..3 {
        assert_ne!(
            send().await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        send().await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the fourth request in the window must be refused"
    );
}
