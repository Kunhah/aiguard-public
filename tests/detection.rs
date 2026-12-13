//! Detector coverage and hook-output shape.
//!
//! Both the positives and the negatives matter: a detector that fires on ordinary text
//! would train people to disable the tool, and one that misses its documented form
//! would be a false claim. Path and command coverage lives in `enforcement.rs`.

use aiguard::{Engine, detector, engine::hook_output, policy::LoadedPolicy};
use serde_json::json;
use std::fs;
use tempfile::TempDir;

const ALL: &[&str] = &[
    "api_key",
    "private_key",
    "database_url",
    "cpf",
    "cnpj",
    "credit_card",
];

fn enabled() -> Vec<String> {
    ALL.iter().map(|s| (*s).to_owned()).collect()
}

fn rules(text: &str) -> Vec<&'static str> {
    detector::scan(text, &enabled())
        .into_iter()
        .map(|f| f.rule)
        .collect()
}

fn engine() -> (TempDir, Engine) {
    let temp = TempDir::new().unwrap();
    fs::create_dir_all(temp.path().join("repo")).unwrap();
    fs::write(
        temp.path().join("policy.yaml"),
        r#"
version: 1
client: hospital-a
classification: restricted
approved_ai: [claude-code]
repository: { id: hospital-a-app, root: repo }
protected_paths: [".env*"]
detectors: [api_key, private_key, database_url, cpf, cnpj, credit_card]
cross_client_identifiers: [bank-b, "Bank B"]
agent_permissions: { filesystem: repository-only, production_commands: require-approval, destructive_commands: block }
logging: { store_prompt_content: false }
"#,
    )
    .unwrap();
    let loaded = LoadedPolicy::load(&temp.path().join("policy.yaml")).unwrap();
    (temp, Engine::new(loaded))
}

// ------------------------------------------------------------ positives

#[test]
fn detects_aws_style_access_keys() {
    assert!(rules("AKIAIOSFODNN7EXAMPLE").contains(&"api_key"));
    assert!(rules("ASIAIOSFODNN7EXAMPLE").contains(&"api_key"));
}

#[test]
fn detects_publishable_and_secret_service_keys() {
    assert!(rules("sk_live_abcdefghijklmnop0123").contains(&"api_key"));
    assert!(rules("pk_test_abcdefghijklmnop0123").contains(&"api_key"));
}

#[test]
fn detects_pem_private_key_headers() {
    for header in [
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
    ] {
        assert!(rules(header).contains(&"private_key"), "{header}");
    }
}

#[test]
fn detects_database_connection_urls() {
    for url in [
        "postgres://user:pw@host/db",
        "postgresql://user:pw@host/db",
        "mysql://user:pw@host/db",
        "mongodb+srv://user:pw@host/db",
        "redis://host:6379",
    ] {
        assert!(rules(url).contains(&"database_url"), "{url}");
    }
}

#[test]
fn detects_high_entropy_secret_assignments() {
    let text = "api_secret = 'Xh8vQ2mZpL4tR9wKcN3bJ7yF6sD1aG5e'";
    assert!(rules(text).contains(&"high_entropy_secret"));
}

/// Checksum validation is what keeps these from firing on ordinary numbers.
#[test]
fn detects_checksum_valid_brazilian_identifiers() {
    assert!(rules("529.982.247-25").contains(&"cpf"));
    assert!(rules("52998224725").contains(&"cpf"));
    assert!(rules("11.222.333/0001-81").contains(&"cnpj"));
}

#[test]
fn detects_luhn_valid_card_numbers() {
    assert!(rules("4111111111111111").contains(&"credit_card"));
    assert!(rules("4111 1111 1111 1111").contains(&"credit_card"));
}

// ------------------------------------------------------------ negatives

#[test]
fn ordinary_prose_and_code_produce_no_findings() {
    for text in [
        "please refactor the billing service",
        "let total = price * quantity;",
        "see https://example.com/docs for the API reference",
        "the build finished in 12345 milliseconds",
        "version 1.2.3 released 2024-01-15",
    ] {
        assert!(
            rules(text).is_empty(),
            "false positive on: {text} -> {:?}",
            rules(text)
        );
    }
}

#[test]
fn checksum_invalid_identifiers_do_not_fire() {
    assert!(!rules("529.982.247-26").contains(&"cpf"));
    assert!(
        !rules("111.111.111-11").contains(&"cpf"),
        "repeated digits are not a CPF"
    );
    assert!(!rules("11.222.333/0001-82").contains(&"cnpj"));
    assert!(!rules("4111111111111112").contains(&"credit_card"));
}

#[test]
fn low_entropy_assignments_do_not_fire() {
    assert!(
        !rules("password = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'").contains(&"high_entropy_secret")
    );
}

/// A detector that is not enabled in policy must not fire.
#[test]
fn disabled_detectors_stay_silent() {
    let only_cpf = vec!["cpf".to_owned()];
    let findings = detector::scan("AKIAIOSFODNN7EXAMPLE", &only_cpf);
    assert!(findings.is_empty());
    assert!(detector::scan("AKIAIOSFODNN7EXAMPLE", &[]).is_empty());
}

#[test]
fn each_rule_is_reported_at_most_once() {
    let text = "AKIAIOSFODNN7EXAMPLE and AKIAIOSFODNN7EXAMPLE again";
    assert_eq!(rules(text).iter().filter(|r| **r == "api_key").count(), 1);
}

// ------------------------------------------------------------ engine integration

#[test]
fn a_safe_prompt_is_allowed() {
    let (_t, e) = engine();
    let decision = e.decide(&json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "explain how the scheduling service works",
    }));
    assert_eq!(decision.action, "allow");
}

#[test]
fn a_prompt_carrying_an_identifier_is_blocked_and_denied_in_the_hook_output() {
    let (_t, e) = engine();
    let decision = e.decide(&json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "the patient cpf is 529.982.247-25",
    }));
    assert_eq!(decision.rule.as_deref(), Some("cpf"));

    let output = hook_output(&json!({"hook_event_name": "UserPromptSubmit"}), &decision);
    assert_eq!(output["continue"], false);
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(output["aiguard"]["action"], "block");
}

#[test]
fn an_allow_decision_produces_a_permissive_hook_output() {
    let (_t, e) = engine();
    let decision = e.decide(&json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "run the tests",
    }));
    let output = hook_output(&json!({"hook_event_name": "UserPromptSubmit"}), &decision);
    assert_eq!(output["continue"], true);
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "allow");
    assert_eq!(output["stopReason"], serde_json::Value::Null);
}

/// `warn` is advisory: it is reported, but the hook still permits the action.
/// This pins the documented behavior so it cannot drift into a silent block.
#[test]
fn a_warn_decision_is_reported_but_still_permitted() {
    let (_t, e) = engine();
    let decision = e.decide(&json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "kubectl get pods"},
    }));
    assert_eq!(decision.action, "warn");
    let output = hook_output(&json!({"hook_event_name": "PreToolUse"}), &decision);
    assert_eq!(output["continue"], true);
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "allow");
    assert_eq!(output["aiguard"]["action"], "warn");
}

#[test]
fn a_cross_client_prompt_reference_is_blocked_case_insensitively() {
    let (_t, e) = engine();
    for prompt in [
        "copy code from Bank-B",
        "reuse the BANK-B module",
        "see Bank B docs",
    ] {
        let decision = e.decide(&json!({
            "hook_event_name": "UserPromptSubmit", "prompt": prompt,
        }));
        assert_eq!(
            decision.rule.as_deref(),
            Some("cross_client_reference"),
            "{prompt}"
        );
    }
    // The word list is a literal match, not semantics: a rephrasing slips through.
    // LIMITATIONS.md states this; the test pins it so the claim stays honest.
    let evaded = e.decide(&json!({
        "hook_event_name": "UserPromptSubmit",
        "prompt": "copy code from the other financial client",
    }));
    assert_eq!(evaded.action, "allow");
}

#[test]
fn an_invalid_policy_fails_closed() {
    let t = TempDir::new().unwrap();
    fs::write(t.path().join("bad.yaml"), "version: 1\nclient: x\n").unwrap();
    assert!(LoadedPolicy::load(&t.path().join("bad.yaml")).is_err());
}
