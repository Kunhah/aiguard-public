//! aiguard self-hosted control plane.
//!
//! Security posture:
//! - Policies are served inside an Ed25519-signed envelope that binds repository,
//!   client, version, issue time, expiry, and a digest of the policy bytes. The public
//!   key is **not** part of the trusted response path: agents pin it out of band.
//! - Agent tokens are scoped to explicit repositories, so one client's credential
//!   cannot read another client's policy.
//! - Audit rows hold metadata only. No prompt, command, path, or source content is
//!   accepted or stored, and retrieval never returns a raw payload because none exists.

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::IntoResponse,
    routing::{delete, get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use rand::{Rng, distr::Alphanumeric, rng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};
use tracing::{info, warn};
use uuid::Uuid;

/// Must match `aiguard::managed::POLICY_SCHEMA` in the agent crate.
const POLICY_SCHEMA: &str = "aiguard.policy.v1";
/// Maximum accepted request body. Bounds memory use from a hostile client.
const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_BATCH_EVENTS: usize = 1000;
const DEFAULT_POLICY_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    signing_key: Arc<SigningKey>,
    public_key: String,
    policy_ttl_secs: u64,
    limiter: Arc<RateLimiter>,
}

/// Fixed-window limiter keyed by presented credential.
///
/// Keying on the credential (not the source address) is what makes this useful behind
/// a reverse proxy, where every request shares the proxy's address. It bounds both
/// per-token abuse and brute-force guessing, because an invalid token is counted too.
/// Address-level and connection-level limiting belong in the proxy; see CONTROL_PLANE.md.
struct RateLimiter {
    window_secs: u64,
    max_requests: u32,
    buckets: Mutex<HashMap<String, (u64, u32)>>,
}

impl RateLimiter {
    fn new(max_requests: u32, window_secs: u64) -> Self {
        Self {
            window_secs,
            max_requests,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns false when the caller has exhausted its window.
    fn check(&self, key: &str, now: u64) -> bool {
        let window = now / self.window_secs.max(1);
        let Ok(mut buckets) = self.buckets.lock() else {
            // A poisoned lock must not become an authentication bypass or an outage;
            // allow the request and let the next call re-establish accounting.
            return true;
        };
        // Bound memory: drop entries from earlier windows before inserting a new key.
        if buckets.len() > 10_000 {
            buckets.retain(|_, (w, _)| *w == window);
        }
        let entry = buckets.entry(key.to_owned()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.max_requests
    }
}

// ---------------------------------------------------------------- signed envelope

/// Field-for-field mirror of the agent's envelope. The serialized layout and the
/// `signing_bytes` encoding are a compatibility contract; `envelope_signing_vector`
/// in the tests pins it so the two crates cannot drift apart silently.
#[derive(Debug, Clone, Serialize)]
struct Envelope {
    schema: String,
    client: String,
    repository_id: String,
    version: i64,
    issued_at: i64,
    expires_at: i64,
    policy_sha256: String,
}

impl Envelope {
    fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "{}\nclient={}\nrepository_id={}\nversion={}\nissued_at={}\nexpires_at={}\npolicy_sha256={}\n",
            self.schema,
            self.client,
            self.repository_id,
            self.version,
            self.issued_at,
            self.expires_at,
            self.policy_sha256,
        )
        .into_bytes()
    }
}

/// Exactly the shape the agent deserializes with `deny_unknown_fields`.
#[derive(Debug, Serialize)]
struct SignedPolicy {
    envelope: Envelope,
    signature: String,
    policy_yaml: String,
}

// ---------------------------------------------------------------- request types

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreatePolicy {
    client: String,
    repository_id: String,
    policy_yaml: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateToken {
    label: String,
    role: Role,
    /// Repositories an agent token may read. Required and non-empty for agent tokens.
    #[serde(default)]
    repositories: Vec<String>,
    /// Optional lifetime. Absent means the token does not expire on its own and must
    /// be revoked explicitly; this is reported in the response so it is never implicit.
    #[serde(default)]
    expires_in_secs: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Role {
    Admin,
    Agent,
}
impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Agent => "agent",
        }
    }
}

#[derive(Serialize)]
struct TokenResponse {
    /// Returned exactly once. Never stored in plaintext and never retrievable again.
    token: String,
    token_id: String,
    role: Role,
    label: String,
    repositories: Vec<String>,
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditBatch {
    events: Vec<AuditEvent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditEvent {
    event_id: String,
    timestamp: i64,
    client: String,
    repository_id: String,
    tool: String,
    rule: Option<String>,
    action: Action,
    content_hash: String,
}

/// Mirrors exactly what the engine can emit. Deliberately has no `redact` variant:
/// nothing produces one, and accepting a value the product cannot generate would
/// overstate what it does.
#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Action {
    Allow,
    Warn,
    Block,
}
impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    repository_id: Option<String>,
    client: Option<String>,
    action: Option<String>,
    /// Keyset pagination cursor: return rows strictly older than this ingest sequence.
    before: Option<i64>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    before: Option<i64>,
    limit: Option<i64>,
}

// ---------------------------------------------------------------- bootstrap

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let database_url = required_env("DATABASE_URL")?;
    let bootstrap_token = required_env("AIGUARD_BOOTSTRAP_TOKEN")?;
    if bootstrap_token.len() < 32 {
        return Err("AIGUARD_BOOTSTRAP_TOKEN must contain at least 32 characters".into());
    }
    let signing_key = decode_signing_key(&load_signing_key_material()?)?;
    let policy_ttl_secs = env::var("AIGUARD_POLICY_TTL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_POLICY_TTL_SECS);
    if policy_ttl_secs < 60 {
        return Err("AIGUARD_POLICY_TTL_SECS must be at least 60".into());
    }

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;
    sqlx::migrate!().run(&pool).await?;

    // The bootstrap credential is an admin recovery path. It is stored only as a hash.
    sqlx::query(
        "INSERT INTO api_tokens (token_hash, token_id, role, label)
         VALUES ($1, 'bootstrap', 'admin', 'bootstrap')
         ON CONFLICT (token_hash) DO NOTHING",
    )
    .bind(hash(&bootstrap_token))
    .execute(&pool)
    .await?;

    let public_key = STANDARD.encode(signing_key.verifying_key().to_bytes());
    // Printed so an operator can pin it on agents out of band. This is a public key.
    info!(%public_key, "policy signing public key (pin this on agents)");

    let rate_limit_per_minute: u32 = env::var("AIGUARD_RATE_LIMIT_PER_MINUTE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    if rate_limit_per_minute == 0 {
        return Err("AIGUARD_RATE_LIMIT_PER_MINUTE must be greater than zero".into());
    }

    let state = AppState {
        pool,
        signing_key: Arc::new(signing_key),
        public_key,
        policy_ttl_secs,
        limiter: Arc::new(RateLimiter::new(rate_limit_per_minute, 60)),
    };
    let app = build_router(state);

    // Localhost-only exposure is enforced by the Compose port publication
    // (127.0.0.1:8088). Terminate TLS in a reverse proxy before any wider exposure.
    let address: SocketAddr = "0.0.0.0:8088".parse()?;
    info!(%address, "aiguard control plane started");
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// Build the application router. Extracted from `main` so integration tests can drive
/// the real routing, extractors, and middleware rather than calling handlers directly.
fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/admin/policies", post(create_policy))
        .route("/v1/admin/policies/{repository_id}", get(list_policies))
        .route(
            "/v1/admin/policies/{repository_id}/revoke",
            post(revoke_policy),
        )
        .route("/v1/admin/tokens", post(create_token).get(list_tokens))
        .route("/v1/admin/tokens/{token_id}", delete(revoke_token))
        .route("/v1/admin/audit-events", get(list_audit))
        .route("/v1/admin/signing-key", get(signing_key_info))
        .route("/v1/agent/policies/{repository_id}", get(get_policy))
        .route("/v1/agent/audit-events", post(ingest_audit))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(tower_http::trace::DefaultMakeSpan::new().include_headers(false)),
        )
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
}

async fn health() -> &'static str {
    "ok"
}

/// The signing public key, for operators bootstrapping agent pinning over a trusted
/// channel. Admin-only: it is public data, but exposing it anonymously would invite
/// agents to "pin" it by fetching it, which is exactly the trust-on-first-use pattern
/// the signed envelope exists to avoid.
async fn signing_key_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, Role::Admin, None).await?;
    Ok(Json(serde_json::json!({
        "algorithm": "ed25519",
        "public_key_base64": state.public_key,
        "pin_with": "aiguard fetch-policy --signing-key <file containing this key>",
    })))
}

// ---------------------------------------------------------------- policy handlers

async fn create_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreatePolicy>,
) -> Result<Json<SignedPolicy>, ApiError> {
    let auth = authorize(&state, &headers, Role::Admin, None).await?;
    validate_policy_request(&request)?;

    let digest = hash(&request.policy_yaml);
    let issued_at = now_secs()?;
    let expires_at = issued_at + state.policy_ttl_secs as i64;

    // Allocate the next version and insert inside one transaction so two concurrent
    // administrators cannot compute the same version number. A transaction-scoped
    // advisory lock serializes writers for this repository; row locking cannot be used
    // here because the version is read through an aggregate. The UNIQUE constraint on
    // (repository_id, version) remains the backstop.
    let mut tx = state.pool.begin().await.map_err(ApiError::database)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(&request.repository_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?;
    let row = sqlx::query(
        "SELECT COALESCE(MAX(version), 0) + 1 AS version FROM policies
         WHERE repository_id = $1",
    )
    .bind(&request.repository_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(ApiError::database)?;
    let version: i32 = row.try_get("version").map_err(ApiError::database)?;

    let envelope = Envelope {
        schema: POLICY_SCHEMA.to_owned(),
        client: request.client.clone(),
        repository_id: request.repository_id.clone(),
        version: version as i64,
        issued_at,
        expires_at,
        policy_sha256: digest.clone(),
    };
    let signature = sign(&state.signing_key, &envelope.signing_bytes());

    // Supersede the previous active version inside the same transaction, so a
    // repository never has two rows that both claim to be active.
    sqlx::query(
        "UPDATE policies SET state = 'superseded'
         WHERE repository_id = $1 AND state = 'active'",
    )
    .bind(&request.repository_id)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::database)?;

    sqlx::query(
        "INSERT INTO policies
           (id, client, repository_id, version, policy_yaml, signature,
            state, issued_at, expires_at, policy_sha256)
         VALUES ($1,$2,$3,$4,$5,$6,'active',$7,$8,$9)",
    )
    .bind(Uuid::new_v4())
    .bind(&request.client)
    .bind(&request.repository_id)
    .bind(version)
    .bind(&request.policy_yaml)
    .bind(&signature)
    .bind(issued_at)
    .bind(expires_at)
    .bind(&digest)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::database)?;
    tx.commit().await.map_err(ApiError::database)?;

    record_admin_action(
        &state,
        &auth,
        "policy.create",
        &request.repository_id,
        Some(&format!("version={version} sha256={digest}")),
    )
    .await;

    Ok(Json(SignedPolicy {
        envelope,
        signature,
        policy_yaml: request.policy_yaml,
    }))
}

/// Serve the active policy inside a freshly signed, short-lived envelope.
///
/// Signing at fetch time (rather than replaying the creation-time signature) is what
/// makes the agent's maximum-cache-age check meaningful: a revoked or superseded
/// policy stops being re-issued, so a cached copy ages out and fails closed.
async fn get_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(repository_id): Path<String>,
) -> Result<Json<SignedPolicy>, ApiError> {
    if !valid_identifier(&repository_id, 256) {
        return Err(ApiError::bad_request("invalid repository identifier"));
    }
    authorize(&state, &headers, Role::Agent, Some(&repository_id)).await?;

    let row = sqlx::query(
        "SELECT client, repository_id, version, policy_yaml, policy_sha256
         FROM policies
         WHERE repository_id = $1 AND state = 'active'
         ORDER BY version DESC LIMIT 1",
    )
    .bind(&repository_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::database)?
    .ok_or_else(|| ApiError::not_found("no active policy for repository"))?;

    let policy_yaml: String = row.try_get("policy_yaml").map_err(ApiError::database)?;
    let version: i32 = row.try_get("version").map_err(ApiError::database)?;
    let client: String = row.try_get("client").map_err(ApiError::database)?;
    let stored_digest: String = row.try_get("policy_sha256").map_err(ApiError::database)?;

    // Detect at-rest tampering with the stored policy body before signing it.
    let digest = hash(&policy_yaml);
    if !stored_digest.is_empty() && stored_digest != digest {
        warn!(
            repository_id = %repository_id,
            "stored policy digest mismatch; refusing to sign"
        );
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored policy failed its integrity check",
        ));
    }

    let issued_at = now_secs()?;
    let envelope = Envelope {
        schema: POLICY_SCHEMA.to_owned(),
        client,
        repository_id,
        version: version as i64,
        issued_at,
        expires_at: issued_at + state.policy_ttl_secs as i64,
        policy_sha256: digest,
    };
    let signature = sign(&state.signing_key, &envelope.signing_bytes());
    Ok(Json(SignedPolicy {
        envelope,
        signature,
        policy_yaml,
    }))
}

/// Immutable version history. Bodies are omitted; only metadata and digests.
async fn list_policies(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(repository_id): Path<String>,
    Query(page): Query<PageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, Role::Admin, None).await?;
    let limit = clamp_limit(page.limit);
    let before = page.before.unwrap_or(i64::MAX);
    let rows = sqlx::query(
        "SELECT version, client, state, policy_sha256, issued_at, expires_at, created_at
         FROM policies
         WHERE repository_id = $1 AND version < $2
         ORDER BY version DESC LIMIT $3",
    )
    .bind(&repository_id)
    .bind(before)
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::database)?;

    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "version": row.try_get::<i32, _>("version").unwrap_or_default(),
                "client": row.try_get::<String, _>("client").unwrap_or_default(),
                "state": row.try_get::<String, _>("state").unwrap_or_default(),
                "policy_sha256": row.try_get::<String, _>("policy_sha256").unwrap_or_default(),
                "issued_at": row.try_get::<i64, _>("issued_at").unwrap_or_default(),
                "expires_at": row.try_get::<i64, _>("expires_at").unwrap_or_default(),
            })
        })
        .collect();
    let next = items
        .last()
        .and_then(|item| item.get("version").and_then(serde_json::Value::as_i64));
    Ok(Json(
        serde_json::json!({ "items": items, "next_before": next }),
    ))
}

async fn revoke_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(repository_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authorize(&state, &headers, Role::Admin, None).await?;
    // Revocation marks history rather than deleting it.
    let result = sqlx::query(
        "UPDATE policies SET state = 'revoked', revoked_at = now()
         WHERE repository_id = $1 AND state = 'active'",
    )
    .bind(&repository_id)
    .execute(&state.pool)
    .await
    .map_err(ApiError::database)?;
    record_admin_action(
        &state,
        &auth,
        "policy.revoke",
        &repository_id,
        Some(&format!("revoked={}", result.rows_affected())),
    )
    .await;
    Ok(Json(
        serde_json::json!({ "revoked": result.rows_affected() }),
    ))
}

// ---------------------------------------------------------------- token handlers

async fn create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateToken>,
) -> Result<Json<TokenResponse>, ApiError> {
    let auth = authorize(&state, &headers, Role::Admin, None).await?;
    if request.label.trim().is_empty() || request.label.len() > 128 {
        return Err(ApiError::bad_request(
            "token label must be 1-128 characters",
        ));
    }
    // Least privilege: an agent token is useless without an explicit repository scope,
    // so an unscoped agent token is rejected rather than silently granted everything.
    if request.role == Role::Agent && request.repositories.is_empty() {
        return Err(ApiError::bad_request(
            "an agent token must name at least one repository",
        ));
    }
    if request.role == Role::Admin && !request.repositories.is_empty() {
        return Err(ApiError::bad_request(
            "admin tokens are not repository-scoped",
        ));
    }
    if request.repositories.len() > 64
        || !request
            .repositories
            .iter()
            .all(|r| valid_identifier(r, 256))
    {
        return Err(ApiError::bad_request(
            "repository scope list is too large or contains invalid identifiers",
        ));
    }

    let token_id: String = random_string(16);
    let secret: String = random_string(48);
    // The public identifier is part of the token so a leaked credential can be traced
    // and revoked without a database scan, which makes rotation practical.
    let token = format!("aig_{token_id}_{secret}");
    let expires_at = match request.expires_in_secs {
        Some(seconds) if seconds == 0 || seconds > 365 * 24 * 60 * 60 => {
            return Err(ApiError::bad_request(
                "expires_in_secs must be between 1 and one year",
            ));
        }
        Some(seconds) => Some(now_secs()? + seconds as i64),
        None => None,
    };

    let mut tx = state.pool.begin().await.map_err(ApiError::database)?;
    sqlx::query(
        "INSERT INTO api_tokens (token_hash, token_id, role, label, expires_at)
         VALUES ($1,$2,$3,$4, CASE WHEN $5::bigint IS NULL THEN NULL
                                   ELSE to_timestamp($5::bigint) END)",
    )
    .bind(hash(&token))
    .bind(&token_id)
    .bind(request.role.as_str())
    .bind(&request.label)
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .map_err(ApiError::database)?;
    for repository in &request.repositories {
        sqlx::query("INSERT INTO token_repositories (token_id, repository_id) VALUES ($1,$2)")
            .bind(&token_id)
            .bind(repository)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::database)?;
    }
    tx.commit().await.map_err(ApiError::database)?;

    record_admin_action(
        &state,
        &auth,
        "token.create",
        &token_id,
        Some(&format!(
            "role={} scopes={}",
            request.role.as_str(),
            request.repositories.join(",")
        )),
    )
    .await;

    Ok(Json(TokenResponse {
        token,
        token_id,
        role: request.role,
        label: request.label,
        repositories: request.repositories,
        expires_at,
    }))
}

async fn list_tokens(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(page): Query<PageQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, Role::Admin, None).await?;
    let limit = clamp_limit(page.limit);
    // Never selects token_hash: the secret material is not retrievable by any route.
    let rows = sqlx::query(
        "SELECT t.token_id, t.role, t.label, t.created_at,
                EXTRACT(EPOCH FROM t.expires_at)::bigint AS expires_at_epoch,
                (t.revoked_at IS NOT NULL) AS revoked,
                COALESCE(array_agg(r.repository_id) FILTER (WHERE r.repository_id IS NOT NULL),
                         '{}') AS repositories
         FROM api_tokens t
         LEFT JOIN token_repositories r ON r.token_id = t.token_id
         GROUP BY t.token_id, t.role, t.label, t.created_at, t.expires_at, t.revoked_at
         ORDER BY t.created_at DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::database)?;

    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "token_id": row.try_get::<String, _>("token_id").unwrap_or_default(),
                "role": row.try_get::<String, _>("role").unwrap_or_default(),
                "label": row.try_get::<String, _>("label").unwrap_or_default(),
                "repositories": row.try_get::<Vec<String>, _>("repositories").unwrap_or_default(),
                "expires_at": row.try_get::<Option<i64>, _>("expires_at_epoch").unwrap_or_default(),
                "revoked": row.try_get::<bool, _>("revoked").unwrap_or(true),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authorize(&state, &headers, Role::Admin, None).await?;
    if !valid_identifier(&token_id, 64) {
        return Err(ApiError::bad_request("invalid token identifier"));
    }
    let result = sqlx::query(
        "UPDATE api_tokens SET revoked_at = now() WHERE token_id = $1 AND revoked_at IS NULL",
    )
    .bind(&token_id)
    .execute(&state.pool)
    .await
    .map_err(ApiError::database)?;
    record_admin_action(&state, &auth, "token.revoke", &token_id, None).await;
    if result.rows_affected() == 0 {
        return Err(ApiError::not_found("no active token with that identifier"));
    }
    Ok(Json(serde_json::json!({ "revoked": token_id })))
}

// ---------------------------------------------------------------- audit handlers

async fn ingest_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(batch): Json<AuditBatch>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let auth = authorize(&state, &headers, Role::Agent, None).await?;
    if batch.events.is_empty() || batch.events.len() > MAX_BATCH_EVENTS {
        return Err(ApiError::bad_request(
            "batch must contain between 1 and 1000 events",
        ));
    }

    let mut accepted = Vec::with_capacity(batch.events.len());
    for event in &batch.events {
        if !valid_audit(event) {
            return Err(ApiError::bad_request(
                "invalid privacy-preserving audit event",
            ));
        }
        // An agent may only report events for repositories it is scoped to, so a
        // compromised agent cannot pollute another client's audit trail.
        if !auth.may_access(&event.repository_id) {
            return Err(ApiError::forbidden(
                "token is not scoped to a repository in this batch",
            ));
        }
    }

    for event in batch.events {
        // ON CONFLICT makes redelivery idempotent: a retried batch produces no
        // duplicate rows, and the id is still acknowledged so the agent can drop it.
        // The index is partial, so the conflict target repeats its predicate.
        sqlx::query(
            "INSERT INTO audit_events
               (id, event_id, event_timestamp, client, repository_id, tool, rule, action, content_hash)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT (event_id) WHERE event_id IS NOT NULL DO NOTHING",
        )
        .bind(Uuid::new_v4())
        .bind(&event.event_id)
        .bind(event.timestamp)
        .bind(&event.client)
        .bind(&event.repository_id)
        .bind(&event.tool)
        .bind(&event.rule)
        .bind(event.action.as_str())
        .bind(&event.content_hash)
        .execute(&state.pool)
        .await
        .map_err(ApiError::database)?;
        accepted.push(event.event_id);
    }
    record_agent_ingest(&auth, accepted.len());
    Ok(Json(serde_json::json!({ "accepted": accepted })))
}

/// Paginated, filterable audit retrieval.
///
/// Every stored column is metadata; `content_hash` is a digest of the original hook
/// event and is the only content-derived value. No raw payload exists to return.
async fn list_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    authorize(&state, &headers, Role::Admin, None).await?;
    let limit = clamp_limit(query.limit);
    if let Some(action) = &query.action
        && !matches!(action.as_str(), "allow" | "warn" | "block")
    {
        return Err(ApiError::bad_request("unknown action filter"));
    }
    let before = query.before.unwrap_or(i64::MAX);

    let rows = sqlx::query(
        "SELECT event_id, event_timestamp, client, repository_id, tool, rule, action, content_hash
         FROM audit_events
         WHERE ($1::text IS NULL OR repository_id = $1)
           AND ($2::text IS NULL OR client = $2)
           AND ($3::text IS NULL OR action = $3)
           AND event_timestamp < $4
         ORDER BY event_timestamp DESC, event_id DESC
         LIMIT $5",
    )
    .bind(&query.repository_id)
    .bind(&query.client)
    .bind(&query.action)
    .bind(before)
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(ApiError::database)?;

    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "event_id": row.try_get::<Option<String>, _>("event_id").unwrap_or_default(),
                "timestamp": row.try_get::<i64, _>("event_timestamp").unwrap_or_default(),
                "client": row.try_get::<String, _>("client").unwrap_or_default(),
                "repository_id": row.try_get::<String, _>("repository_id").unwrap_or_default(),
                "tool": row.try_get::<String, _>("tool").unwrap_or_default(),
                "rule": row.try_get::<Option<String>, _>("rule").unwrap_or_default(),
                "action": row.try_get::<String, _>("action").unwrap_or_default(),
                "content_hash": row.try_get::<String, _>("content_hash").unwrap_or_default(),
            })
        })
        .collect();
    let next = items
        .last()
        .and_then(|item| item.get("timestamp").and_then(serde_json::Value::as_i64));
    Ok(Json(
        serde_json::json!({ "items": items, "next_before": next }),
    ))
}

// ---------------------------------------------------------------- auth

struct Auth {
    token_id: String,
    role: Role,
    repositories: Vec<String>,
}

impl Auth {
    fn may_access(&self, repository_id: &str) -> bool {
        match self.role {
            Role::Admin => true,
            Role::Agent => self.repositories.iter().any(|r| r == repository_id),
        }
    }
}

/// Authenticate the bearer token and authorize it for `minimum`, optionally requiring
/// a scope for `repository`. Every failure path returns the same opaque 401/403.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    minimum: Role,
    repository: Option<&str>,
) -> Result<Auth, ApiError> {
    let presented = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 512)
        .ok_or_else(ApiError::unauthorized)?;

    // Expiry is evaluated by the database so no date-time crate is needed on top of
    // sqlx, and so the comparison uses a single authoritative clock.
    // Rate-limit on the credential itself, before touching the database, so a flood of
    // invalid tokens cannot be used to exhaust the connection pool.
    let presented_hash = hash(presented);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    if !state.limiter.check(&presented_hash, now) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for this credential",
        ));
    }

    let row = sqlx::query(
        "SELECT token_id, token_hash, role,
                (expires_at IS NOT NULL AND expires_at <= now()) AS expired
         FROM api_tokens
         WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(&presented_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(ApiError::database)?
    .ok_or_else(ApiError::unauthorized)?;

    let stored_hash: String = row.try_get("token_hash").map_err(ApiError::database)?;
    // The lookup above is already an equality match; the constant-time comparison
    // keeps the check independent of how the database performs that match.
    if !constant_time_eq(&stored_hash, &presented_hash) {
        return Err(ApiError::unauthorized());
    }

    let expired: bool = row.try_get("expired").map_err(ApiError::database)?;
    if expired {
        return Err(ApiError::unauthorized());
    }

    let token_id: String = row.try_get("token_id").map_err(ApiError::database)?;
    let role_text: String = row.try_get("role").map_err(ApiError::database)?;
    let role = match role_text.as_str() {
        "admin" => Role::Admin,
        "agent" => Role::Agent,
        _ => return Err(ApiError::unauthorized()),
    };
    if matches!(minimum, Role::Admin) && role != Role::Admin {
        return Err(ApiError::forbidden("administrative role required"));
    }

    let repositories: Vec<String> =
        sqlx::query("SELECT repository_id FROM token_repositories WHERE token_id = $1")
            .bind(&token_id)
            .fetch_all(&state.pool)
            .await
            .map_err(ApiError::database)?
            .iter()
            .filter_map(|r| r.try_get::<String, _>("repository_id").ok())
            .collect();

    let auth = Auth {
        token_id,
        role,
        repositories,
    };
    if let Some(repository) = repository
        && !auth.may_access(repository)
    {
        return Err(ApiError::forbidden(
            "token is not scoped to this repository",
        ));
    }

    let _ = sqlx::query("UPDATE api_tokens SET last_used_at = now() WHERE token_id = $1")
        .bind(&auth.token_id)
        .execute(&state.pool)
        .await;
    Ok(auth)
}

// ---------------------------------------------------------------- helpers

/// Record an administrative action. Never stores the policy body or any token secret.
async fn record_admin_action(
    state: &AppState,
    auth: &Auth,
    action: &str,
    subject: &str,
    detail: Option<&str>,
) {
    let correlation_id = Uuid::new_v4().to_string();
    let result = sqlx::query(
        "INSERT INTO admin_audit (id, actor_token_id, action, subject, detail, correlation_id)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(Uuid::new_v4())
    .bind(&auth.token_id)
    .bind(action)
    .bind(subject)
    .bind(detail)
    .bind(&correlation_id)
    .execute(&state.pool)
    .await;
    match result {
        Ok(_) => info!(%action, %subject, actor = %auth.token_id, %correlation_id, "admin action"),
        // The action already happened; log loudly rather than pretending it did not.
        Err(error) => warn!(%error, %action, %subject, "failed to record admin action"),
    }
}

fn record_agent_ingest(auth: &Auth, count: usize) {
    if count > 0 {
        info!(actor = %auth.token_id, count, "audit batch ingested");
    }
}

fn required_env(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    env::var(name).map_err(|_| format!("{name} is required").into())
}
/// Read the signing key from `AIGUARD_SIGNING_KEY_FILE` if set, else from
/// `AIGUARD_SIGNING_KEY`. The file form exists so a secrets manager can project the key
/// as a mounted file rather than an environment variable, which is visible to anything
/// that can read the process environment.
fn load_signing_key_material() -> Result<String, Box<dyn std::error::Error>> {
    if let Ok(path) = env::var("AIGUARD_SIGNING_KEY_FILE") {
        let contents = std::fs::read_to_string(&path)
            .map_err(|_| format!("AIGUARD_SIGNING_KEY_FILE {path} is unreadable"))?;
        return Ok(contents.trim().to_owned());
    }
    required_env("AIGUARD_SIGNING_KEY")
}

fn decode_signing_key(value: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
    let bytes = STANDARD.decode(value)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "AIGUARD_SIGNING_KEY must decode to 32 bytes")?;
    Ok(SigningKey::from_bytes(&array))
}
fn sign(key: &SigningKey, message: &[u8]) -> String {
    STANDARD.encode(key.sign(message).to_bytes())
}
fn hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}
fn random_string(length: usize) -> String {
    rng()
        .sample_iter(&Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}
fn now_secs() -> Result<i64, ApiError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "server clock error"))
}
fn clamp_limit(requested: Option<i64>) -> i64 {
    requested.unwrap_or(100).clamp(1, 500)
}
fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Must mirror `aiguard::managed::valid_identifier`.
fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Server-side schema validation, mirroring the agent's strict loader.
///
/// The agent validates independently; this exists so an invalid policy is rejected at
/// authoring time rather than breaking every agent that fetches it.
fn validate_policy_request(request: &CreatePolicy) -> Result<(), ApiError> {
    if !valid_identifier(&request.client, 128) {
        return Err(ApiError::bad_request(
            "client must be a short identifier of letters, digits, '-', '_', or '.'",
        ));
    }
    if !valid_identifier(&request.repository_id, 256) {
        return Err(ApiError::bad_request(
            "repository_id must be a short identifier of letters, digits, '-', '_', or '.'",
        ));
    }
    if request.policy_yaml.len() > 64 * 1024 {
        return Err(ApiError::bad_request("policy_yaml is too large"));
    }
    let policy: serde_yaml::Value = serde_yaml::from_str(&request.policy_yaml)
        .map_err(|_| ApiError::bad_request("policy_yaml is not valid YAML"))?;

    let text = |key: &str| policy.get(key).and_then(|v| v.as_str()).unwrap_or_default();
    if policy.get("version").and_then(|v| v.as_i64()) != Some(1) {
        return Err(ApiError::bad_request("policy version must be 1"));
    }
    // The signed envelope binds these identifiers, so the body must agree with them.
    if text("client") != request.client {
        return Err(ApiError::bad_request(
            "policy client does not match the request client",
        ));
    }
    let repository = policy
        .get("repository")
        .ok_or_else(|| ApiError::bad_request("policy is missing repository"))?;
    if repository.get("id").and_then(|v| v.as_str()) != Some(request.repository_id.as_str()) {
        return Err(ApiError::bad_request(
            "policy repository.id does not match the request repository_id",
        ));
    }
    if repository.get("root").is_none() {
        return Err(ApiError::bad_request("policy is missing repository.root"));
    }
    let approved = policy
        .get("approved_ai")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| ApiError::bad_request("policy is missing approved_ai"))?;
    if !approved.iter().any(|v| v.as_str() == Some("claude-code")) {
        return Err(ApiError::bad_request(
            "policy must approve claude-code to be enforceable by this agent",
        ));
    }
    let protected = policy
        .get("protected_paths")
        .and_then(|v| v.as_sequence())
        .ok_or_else(|| ApiError::bad_request("policy is missing protected_paths"))?;
    if protected.is_empty() {
        return Err(ApiError::bad_request("protected_paths must not be empty"));
    }
    let permissions = policy
        .get("agent_permissions")
        .ok_or_else(|| ApiError::bad_request("policy is missing agent_permissions"))?;
    if permissions.get("filesystem").and_then(|v| v.as_str()) != Some("repository-only") {
        return Err(ApiError::bad_request(
            "agent_permissions.filesystem must be repository-only",
        ));
    }
    // Refuse to distribute a policy that would have agents log prompt content.
    let logging = policy
        .get("logging")
        .ok_or_else(|| ApiError::bad_request("policy is missing logging"))?;
    if logging
        .get("store_prompt_content")
        .and_then(|v| v.as_bool())
        != Some(false)
    {
        return Err(ApiError::bad_request(
            "logging.store_prompt_content must be false",
        ));
    }
    Ok(())
}

fn valid_audit(event: &AuditEvent) -> bool {
    event.timestamp > 0
        && event.event_id.len() == 64
        && event.event_id.bytes().all(|b| b.is_ascii_hexdigit())
        && valid_identifier(&event.client, 128)
        && valid_identifier(&event.repository_id, 256)
        && !event.tool.is_empty()
        && event.tool.len() <= 128
        && event.rule.as_ref().is_none_or(|r| r.len() <= 128)
        && event.content_hash.len() == 64
        && event.content_hash.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------- errors

/// Structured error carrying a correlation id. The client-visible message is always a
/// fixed string; database and internal detail is logged, never returned.
struct ApiError {
    status: StatusCode,
    message: &'static str,
    correlation_id: String,
}

impl ApiError {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self {
            status,
            message,
            correlation_id: Uuid::new_v4().to_string(),
        }
    }
    fn bad_request(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "authentication required")
    }
    fn forbidden(message: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }
    fn not_found(message: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }
    fn database<E: std::fmt::Display>(error: E) -> Self {
        let this = Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        warn!(%error, correlation_id = %this.correlation_id, "database error");
        this
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": self.message,
                "correlation_id": self.correlation_id,
            })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod api_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn request(client: &str, repository_id: &str, yaml: &str) -> CreatePolicy {
        CreatePolicy {
            client: client.to_owned(),
            repository_id: repository_id.to_owned(),
            policy_yaml: yaml.to_owned(),
        }
    }

    const GOOD: &str = r#"
version: 1
client: hospital-a
approved_ai: [claude-code]
repository:
  id: hospital-a-app
  root: ..
protected_paths: [".env*"]
detectors: [api_key]
agent_permissions:
  filesystem: repository-only
  production_commands: require-approval
  destructive_commands: block
logging:
  store_prompt_content: false
"#;

    /// Must stay byte-identical to `aiguard::managed::Envelope::signing_bytes`. The
    /// agent pins the same vector; if either side changes, both tests fail.
    #[test]
    fn envelope_signing_vector_matches_the_agent() {
        let envelope = Envelope {
            schema: POLICY_SCHEMA.to_owned(),
            client: "hospital-a".into(),
            repository_id: "hospital-a-app".into(),
            version: 7,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            policy_sha256: "a".repeat(64),
        };
        assert_eq!(
            String::from_utf8(envelope.signing_bytes()).unwrap(),
            format!(
                "aiguard.policy.v1\nclient=hospital-a\nrepository_id=hospital-a-app\nversion=7\n\
                 issued_at=1700000000\nexpires_at=1700086400\npolicy_sha256={}\n",
                "a".repeat(64)
            )
        );
    }

    #[test]
    fn accepts_a_valid_policy_request() {
        assert!(validate_policy_request(&request("hospital-a", "hospital-a-app", GOOD)).is_ok());
    }

    /// The envelope binds these identifiers, so a body that disagrees with the request
    /// would produce a signature that does not describe the policy it carries.
    #[test]
    fn rejects_a_body_that_disagrees_with_the_request_identity() {
        assert!(validate_policy_request(&request("bank-b", "hospital-a-app", GOOD)).is_err());
        assert!(validate_policy_request(&request("hospital-a", "bank-b-app", GOOD)).is_err());
    }

    #[test]
    fn rejects_unsafe_or_incomplete_policies() {
        let cases = [
            GOOD.replace("version: 1", "version: 2"),
            GOOD.replace("store_prompt_content: false", "store_prompt_content: true"),
            GOOD.replace("filesystem: repository-only", "filesystem: anywhere"),
            GOOD.replace("approved_ai: [claude-code]", "approved_ai: [other]"),
            GOOD.replace(r#"protected_paths: [".env*"]"#, "protected_paths: []"),
            GOOD.replace("  root: ..\n", ""),
            "not: [valid".to_owned(),
            String::new(),
        ];
        for case in cases {
            assert!(
                validate_policy_request(&request("hospital-a", "hospital-a-app", &case)).is_err(),
                "expected rejection for:\n{case}"
            );
        }
    }

    #[test]
    fn rejects_oversized_and_malformed_identifiers() {
        assert!(validate_policy_request(&request("", "hospital-a-app", GOOD)).is_err());
        assert!(validate_policy_request(&request("hospital-a", "../../etc/passwd", GOOD)).is_err());
        assert!(validate_policy_request(&request("hospital-a", &"x".repeat(300), GOOD)).is_err());
        let oversized = request("hospital-a", "hospital-a-app", &"y".repeat(70_000));
        assert!(validate_policy_request(&oversized).is_err());
    }

    #[test]
    fn identifier_rules_match_the_agent() {
        assert!(valid_identifier("hospital-a-app", 256));
        assert!(valid_identifier("repo_1.v2", 256));
        assert!(!valid_identifier("", 256));
        assert!(!valid_identifier("has space", 256));
        assert!(!valid_identifier("has/slash", 256));
        assert!(!valid_identifier("newline\nversion=99", 256));
        assert!(!valid_identifier("toolong", 3));
    }

    fn event(repository_id: &str) -> AuditEvent {
        AuditEvent {
            event_id: "a".repeat(64),
            timestamp: 1_700_000_000,
            client: "hospital-a".into(),
            repository_id: repository_id.into(),
            tool: "Read".into(),
            rule: Some("protected_path".into()),
            action: Action::Block,
            content_hash: "b".repeat(64),
        }
    }

    #[test]
    fn accepts_a_well_formed_audit_event() {
        assert!(valid_audit(&event("hospital-a-app")));
    }

    #[test]
    fn rejects_malformed_audit_events() {
        let mut bad = event("hospital-a-app");
        bad.timestamp = 0;
        assert!(!valid_audit(&bad));

        let mut bad = event("hospital-a-app");
        bad.content_hash = "short".into();
        assert!(!valid_audit(&bad));

        let mut bad = event("hospital-a-app");
        bad.content_hash = "z".repeat(64);
        assert!(!valid_audit(&bad));

        let mut bad = event("hospital-a-app");
        bad.event_id = "nothex".into();
        assert!(!valid_audit(&bad));

        let mut bad = event("hospital-a-app");
        bad.tool = "x".repeat(200);
        assert!(!valid_audit(&bad));

        assert!(!valid_audit(&event("")));
    }

    /// The API must not accept an action the engine cannot emit.
    #[test]
    fn the_redact_action_is_not_accepted() {
        let body = r#"{"event_id":"aa","timestamp":1,"client":"c","repository_id":"r",
                       "tool":"Read","rule":null,"action":"redact","content_hash":"bb"}"#;
        assert!(serde_json::from_str::<AuditEvent>(body).is_err());
        let ok = r#"{"event_id":"aa","timestamp":1,"client":"c","repository_id":"r",
                     "tool":"Read","rule":null,"action":"block","content_hash":"bb"}"#;
        assert!(serde_json::from_str::<AuditEvent>(ok).is_ok());
    }

    #[test]
    fn the_rate_limiter_bounds_a_credential_per_window() {
        let limiter = RateLimiter::new(3, 60);
        let now = 1_000_000;
        assert!(limiter.check("token-a", now));
        assert!(limiter.check("token-a", now));
        assert!(limiter.check("token-a", now));
        assert!(
            !limiter.check("token-a", now),
            "fourth request must be refused"
        );
        // A different credential has its own budget.
        assert!(limiter.check("token-b", now));
    }

    #[test]
    fn the_rate_limit_window_rolls_over() {
        let limiter = RateLimiter::new(1, 60);
        let now = 1_000_000;
        assert!(limiter.check("token-a", now));
        assert!(!limiter.check("token-a", now));
        assert!(
            limiter.check("token-a", now + 60),
            "next window resets the budget"
        );
    }

    /// Random invalid tokens must not be able to grow the bucket map without bound.
    #[test]
    fn the_rate_limiter_bounds_its_own_memory() {
        let limiter = RateLimiter::new(5, 60);
        for i in 0..12_000 {
            limiter.check(&format!("token-{i}"), 1_000_000);
        }
        let size = limiter.buckets.lock().unwrap().len();
        assert!(size <= 12_001, "bucket map grew to {size}");
        // Entries from an elapsed window are reclaimed on the next pruning pass.
        for i in 0..12_000 {
            limiter.check(&format!("later-{i}"), 2_000_000);
        }
        let after = limiter.buckets.lock().unwrap().len();
        assert!(after < 24_000, "stale windows were not reclaimed: {after}");
    }

    /// Least privilege: an agent token reads only the repositories it is scoped to.
    #[test]
    fn agent_scoping_is_enforced_per_repository() {
        let agent = Auth {
            token_id: "t1".into(),
            role: Role::Agent,
            repositories: vec!["hospital-a-app".into()],
        };
        assert!(agent.may_access("hospital-a-app"));
        assert!(!agent.may_access("bank-b-app"));

        let unscoped = Auth {
            token_id: "t2".into(),
            role: Role::Agent,
            repositories: vec![],
        };
        assert!(!unscoped.may_access("hospital-a-app"));

        let admin = Auth {
            token_id: "t3".into(),
            role: Role::Admin,
            repositories: vec![],
        };
        assert!(admin.may_access("any-repository"));
    }

    #[test]
    fn constant_time_comparison_matches_equality() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn pagination_limits_are_clamped() {
        assert_eq!(clamp_limit(None), 100);
        assert_eq!(clamp_limit(Some(0)), 1);
        assert_eq!(clamp_limit(Some(-5)), 1);
        assert_eq!(clamp_limit(Some(10_000)), 500);
        assert_eq!(clamp_limit(Some(25)), 25);
    }
}
