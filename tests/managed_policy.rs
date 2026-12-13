//! Managed-policy integrity: signature binding, pinning, rollback, staleness.

use aiguard::managed::{
    Envelope, POLICY_SCHEMA, PinnedKeys, SignedPolicy, VerificationContext, sha256_hex,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};

const NOW: u64 = 1_800_000_000;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pinned(keys: &[&SigningKey]) -> PinnedKeys {
    let text = keys
        .iter()
        .map(|k| STANDARD.encode(k.verifying_key().to_bytes()))
        .collect::<Vec<_>>()
        .join("\n");
    PinnedKeys::parse(&text).unwrap()
}

fn policy_yaml() -> String {
    "version: 1\nclient: hospital-a\n".to_owned()
}

fn signed_with(signer: &SigningKey, mutate: impl FnOnce(&mut Envelope)) -> SignedPolicy {
    let yaml = policy_yaml();
    let mut envelope = Envelope {
        schema: POLICY_SCHEMA.to_owned(),
        client: "hospital-a".into(),
        repository_id: "hospital-a-app".into(),
        version: 7,
        issued_at: NOW - 60,
        expires_at: NOW + 3600,
        policy_sha256: sha256_hex(yaml.as_bytes()),
    };
    mutate(&mut envelope);
    let signature = STANDARD.encode(signer.sign(&envelope.signing_bytes()).to_bytes());
    SignedPolicy {
        envelope,
        signature,
        policy_yaml: yaml,
    }
}

fn context(minimum_version: Option<u64>) -> VerificationContext<'static> {
    VerificationContext {
        expected_repository: "hospital-a-app",
        now: NOW,
        max_age_secs: 86_400,
        minimum_version,
    }
}

#[test]
fn accepts_a_correctly_bound_policy() {
    let signer = key(1);
    let signed = signed_with(&signer, |_| {});
    assert!(signed.verify(&pinned(&[&signer]), &context(None)).is_ok());
}

/// The core regression: a policy signed by a key the agent has not pinned must fail,
/// even though the signature is internally consistent. This is the attack that a
/// response-supplied signing key would have allowed.
#[test]
fn rejects_a_policy_signed_by_an_unpinned_key() {
    let attacker = key(9);
    let signed = signed_with(&attacker, |_| {});
    let error = signed
        .verify(&pinned(&[&key(1)]), &context(None))
        .unwrap_err();
    assert!(error.contains("pinned signing key"), "{error}");
}

#[test]
fn accepts_any_pinned_key_so_rotation_is_possible() {
    let outgoing = key(1);
    let incoming = key(2);
    let signed = signed_with(&incoming, |_| {});
    assert!(
        signed
            .verify(&pinned(&[&outgoing, &incoming]), &context(None))
            .is_ok()
    );
}

#[test]
fn rejects_tampered_policy_bytes() {
    let signer = key(1);
    let mut signed = signed_with(&signer, |_| {});
    signed.policy_yaml.push_str("\nlogging: {}\n");
    let error = signed
        .verify(&pinned(&[&signer]), &context(None))
        .unwrap_err();
    assert!(error.contains("signed digest"), "{error}");
}

#[test]
fn rejects_a_tampered_signature() {
    let signer = key(1);
    let mut signed = signed_with(&signer, |_| {});
    signed.signature = STANDARD.encode([0u8; 64]);
    assert!(signed.verify(&pinned(&[&signer]), &context(None)).is_err());
}

/// A policy legitimately signed for one repository must not be usable for another.
#[test]
fn rejects_a_policy_bound_to_another_repository() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| e.repository_id = "bank-b-app".into());
    let error = signed
        .verify(&pinned(&[&signer]), &context(None))
        .unwrap_err();
    assert!(error.contains("different repository"), "{error}");
}

/// Replaying an older, validly signed version must be refused.
#[test]
fn rejects_a_version_rollback() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| e.version = 3);
    let error = signed
        .verify(&pinned(&[&signer]), &context(Some(7)))
        .unwrap_err();
    assert!(error.contains("refusing a rollback"), "{error}");
    // The same envelope is fine when nothing newer is installed.
    assert!(
        signed
            .verify(&pinned(&[&signer]), &context(Some(2)))
            .is_ok()
    );
}

#[test]
fn rejects_an_expired_policy() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| {
        e.issued_at = NOW - 7200;
        e.expires_at = NOW - 3600;
    });
    let error = signed
        .verify(&pinned(&[&signer]), &context(None))
        .unwrap_err();
    assert!(error.contains("expired"), "{error}");
}

#[test]
fn rejects_a_policy_older_than_the_maximum_cache_age() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| {
        e.issued_at = NOW - 50_000;
        e.expires_at = NOW + 50_000;
    });
    let context = VerificationContext {
        expected_repository: "hospital-a-app",
        now: NOW,
        max_age_secs: 3600,
        minimum_version: None,
    };
    let error = signed.verify(&pinned(&[&signer]), &context).unwrap_err();
    assert!(error.contains("maximum"), "{error}");
}

#[test]
fn rejects_a_policy_issued_far_in_the_future() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| {
        e.issued_at = NOW + 100_000;
        e.expires_at = NOW + 200_000;
    });
    let error = signed
        .verify(&pinned(&[&signer]), &context(None))
        .unwrap_err();
    assert!(error.contains("future"), "{error}");
}

#[test]
fn rejects_an_unknown_envelope_schema() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| e.schema = "aiguard.policy.v2".into());
    assert!(signed.verify(&pinned(&[&signer]), &context(None)).is_err());
}

/// An identifier containing a newline could otherwise forge a different envelope that
/// serializes to the same signed bytes.
#[test]
fn rejects_identifiers_that_could_forge_the_signing_string() {
    let signer = key(1);
    let signed = signed_with(&signer, |e| {
        e.repository_id = "hospital-a-app\nversion=99".into();
    });
    assert!(signed.verify(&pinned(&[&signer]), &context(None)).is_err());
}

#[test]
fn rejects_an_empty_or_malformed_pinned_key_file() {
    assert!(PinnedKeys::parse("").is_err());
    assert!(PinnedKeys::parse("# only a comment\n").is_err());
    assert!(PinnedKeys::parse("not-base64!!").is_err());
    assert!(PinnedKeys::parse(&STANDARD.encode([0u8; 16])).is_err());
}

#[test]
fn ignores_comments_and_blank_lines_in_the_pinned_key_file() {
    let signer = key(3);
    let text = format!(
        "# aiguard pinned signing keys\n\n{}\n\n",
        STANDARD.encode(signer.verifying_key().to_bytes())
    );
    assert_eq!(PinnedKeys::parse(&text).unwrap().len(), 1);
}

/// Pins the exact bytes covered by the signature. The control plane reproduces this
/// encoding independently; if either side changes, this vector must change too.
#[test]
fn signing_vector_is_stable() {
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
