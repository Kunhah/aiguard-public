//! Managed-policy integrity.
//!
//! A managed policy is only trusted when an Ed25519 signature over a bound
//! [`Envelope`] verifies against a **locally pinned** public key. A signing key
//! offered by the control plane in the same response as the policy is never
//! trusted: doing so would let any party that can answer the request choose its
//! own key and forge policy.
//!
//! The signature covers repository, client, version, issue time, expiry, and a
//! digest of the policy bytes, so a valid signature for one repository or one
//! version cannot be replayed for another.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Schema tag included in the signed bytes. A verifier only accepts this exact value,
/// so a future envelope layout cannot be presented to an older agent.
pub const POLICY_SCHEMA: &str = "aiguard.policy.v1";

/// Tolerance for a control plane whose clock is slightly ahead of the agent's.
pub const CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;

/// Bound metadata that is covered by the signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub schema: String,
    pub client: String,
    pub repository_id: String,
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub policy_sha256: String,
}

/// The wire and on-disk representation: envelope, detached signature, policy bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy {
    pub envelope: Envelope,
    /// Base64 Ed25519 signature over [`Envelope::signing_bytes`].
    pub signature: String,
    pub policy_yaml: String,
}

/// An identifier that is safe to embed in the canonical signing string.
///
/// Restricting the charset is a security control, not cosmetic: a value containing
/// a newline or `=` could otherwise shift a later field within the signing string
/// and make two different envelopes produce identical signed bytes.
pub fn valid_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn now_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock is before the Unix epoch".to_owned())
}

impl Envelope {
    /// Deterministic bytes covered by the signature.
    ///
    /// Every field is fixed-order and newline-delimited. Callers must reject
    /// identifiers outside [`valid_identifier`] before signing or verifying so this
    /// encoding stays unambiguous.
    pub fn signing_bytes(&self) -> Vec<u8> {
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

    fn check_shape(&self) -> Result<(), String> {
        if self.schema != POLICY_SCHEMA {
            return Err(format!(
                "unsupported policy envelope schema: expected {POLICY_SCHEMA}"
            ));
        }
        if !valid_identifier(&self.client, 128) {
            return Err("envelope client identifier is empty or has unsupported characters".into());
        }
        if !valid_identifier(&self.repository_id, 256) {
            return Err(
                "envelope repository identifier is empty or has unsupported characters".into(),
            );
        }
        if self.version == 0 {
            return Err("envelope policy version must be greater than zero".into());
        }
        if self.policy_sha256.len() != 64
            || !self.policy_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("envelope policy digest is not a SHA-256 hex string".into());
        }
        if self.expires_at <= self.issued_at {
            return Err("envelope expiry is not after its issue time".into());
        }
        Ok(())
    }
}

/// Public keys pinned on this machine. Multiple keys are supported so a signing key
/// can be rotated by distributing the new key before the control plane starts using it.
#[derive(Debug, Clone, Default)]
pub struct PinnedKeys(Vec<VerifyingKey>);

impl PinnedKeys {
    /// Parse a pinned-key file: one base64 32-byte Ed25519 public key per line.
    /// Blank lines and `#` comments are ignored. An empty key set is rejected, so a
    /// truncated or empty file fails closed instead of silently trusting nothing.
    pub fn parse(contents: &str) -> Result<Self, String> {
        let mut keys = Vec::new();
        for (index, line) in contents.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let number = index + 1;
            let bytes = STANDARD
                .decode(line)
                .map_err(|_| format!("pinned key file line {number} is not valid base64"))?;
            let array: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("pinned key file line {number} is not 32 bytes"))?;
            let key = VerifyingKey::from_bytes(&array)
                .map_err(|_| format!("pinned key file line {number} is not a valid Ed25519 key"))?;
            keys.push(key);
        }
        if keys.is_empty() {
            return Err("pinned key file contains no usable signing keys".into());
        }
        Ok(Self(keys))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let contents =
            fs::read_to_string(path).map_err(|_| "pinned signing key file is unavailable")?;
        Self::parse(&contents)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn verifies(&self, message: &[u8], signature: &Signature) -> bool {
        self.0.iter().any(|k| k.verify(message, signature).is_ok())
    }
}

/// Everything a verifier needs to know about local expectations.
pub struct VerificationContext<'a> {
    /// Repository the caller asked for. The envelope must match it exactly.
    pub expected_repository: &'a str,
    /// Current wall-clock time in seconds since the Unix epoch.
    pub now: u64,
    /// Maximum accepted age since `issued_at`, independent of the envelope's own expiry.
    /// This bounds staleness even if the control plane issues very long-lived policies.
    pub max_age_secs: u64,
    /// Version of the policy already installed, if any. A replacement must be strictly newer.
    pub minimum_version: Option<u64>,
}

impl SignedPolicy {
    /// Verify a signed policy, failing closed on every error path.
    ///
    /// Checks, in order: envelope shape, pinned-key signature, repository binding,
    /// policy digest, monotonic version, issue time against clock skew, expiry, and
    /// maximum age.
    pub fn verify(&self, keys: &PinnedKeys, context: &VerificationContext) -> Result<(), String> {
        self.envelope.check_shape()?;

        let signature_bytes = STANDARD
            .decode(&self.signature)
            .map_err(|_| "policy signature is not valid base64".to_owned())?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| "policy signature is malformed".to_owned())?;
        if !keys.verifies(&self.envelope.signing_bytes(), &signature) {
            return Err("policy signature does not verify against any pinned signing key".into());
        }

        if self.envelope.repository_id != context.expected_repository {
            return Err("signed policy is bound to a different repository".into());
        }
        if self.envelope.policy_sha256 != sha256_hex(self.policy_yaml.as_bytes()) {
            return Err("policy bytes do not match the signed digest".into());
        }
        if let Some(minimum) = context.minimum_version
            && self.envelope.version <= minimum
        {
            return Err(format!(
                "policy version {} is not newer than the installed version {minimum}; \
                 refusing a rollback",
                self.envelope.version
            ));
        }
        if self.envelope.issued_at > context.now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err("signed policy is issued in the future beyond allowed clock skew".into());
        }
        if context.now >= self.envelope.expires_at {
            return Err("signed policy has expired".into());
        }
        let age = context.now.saturating_sub(self.envelope.issued_at);
        if age > context.max_age_secs {
            return Err(format!(
                "signed policy is {age}s old, older than the configured maximum of {}s",
                context.max_age_secs
            ));
        }
        Ok(())
    }
}

/// Read and parse a cached signed policy without verifying it.
/// Callers must verify before use.
pub fn read_cache(path: &Path) -> Result<SignedPolicy, String> {
    let bytes = fs::read(path).map_err(|_| "managed policy cache is unavailable".to_owned())?;
    serde_json::from_slice(&bytes).map_err(|_| "managed policy cache is malformed".to_owned())
}

/// Atomically install a signed policy cache with owner-only permissions.
///
/// The temporary file is created with restrictive permissions *before* any content is
/// written and uses a unique name, so the policy is never briefly world-readable and a
/// predictable temporary path cannot be pre-created by another local user.
pub fn write_cache(path: &Path, signed: &SignedPolicy) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or("policy cache path has no parent directory")?;
    fs::create_dir_all(parent).map_err(|_| "cannot create policy cache directory")?;

    let unique = format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("policy"),
        std::process::id(),
        now_secs().unwrap_or_default()
    );
    let temporary = parent.join(unique);

    let serialized =
        serde_json::to_vec_pretty(signed).map_err(|_| "cannot serialize policy cache")?;
    write_private(&temporary, &serialized).inspect_err(|_| {
        let _ = fs::remove_file(&temporary);
    })?;
    fs::rename(&temporary, path).map_err(|_| {
        let _ = fs::remove_file(&temporary);
        "cannot atomically install policy cache".to_owned()
    })?;
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "cannot create policy cache file")?;
    file.write_all(contents)
        .map_err(|_| "cannot write policy cache")?;
    file.sync_all()
        .map_err(|_| "cannot flush policy cache to disk")?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| "cannot create policy cache file")?;
    file.write_all(contents)
        .map_err(|_| "cannot write policy cache")?;
    file.sync_all()
        .map_err(|_| "cannot flush policy cache to disk")?;
    Ok(())
}
