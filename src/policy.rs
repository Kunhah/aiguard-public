use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u8,
    pub client: String,
    pub classification: String,
    pub approved_ai: Vec<String>,
    pub repository: Repository,
    pub protected_paths: Vec<String>,
    pub detectors: Vec<String>,
    #[serde(default)]
    pub cross_client_identifiers: Vec<String>,
    /// Optional git rules. Absent means the conservative default: no remote host is
    /// allowed inline and no new remotes may be introduced.
    #[serde(default)]
    pub git: GitRules,
    pub agent_permissions: AgentPermissions,
    pub logging: Logging,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repository {
    pub id: String,
    pub root: PathBuf,
}
/// Rules for git operations that can move code across a trust boundary.
///
/// These are deliberately about *remotes and scope*, not about git as a whole:
/// ordinary local git work is unaffected, while an operation that could push code to
/// an unapproved destination or reconfigure the agent's environment is caught.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitRules {
    /// Hosts that may appear in an inline remote URL. A host matches exactly or as a
    /// subdomain (`github.com` permits `api.github.com`, never `evilgithub.com`).
    /// Empty means no inline URL is permitted at all.
    #[serde(default)]
    pub allowed_remote_hosts: Vec<String>,
    /// Whether `git remote add`, `git remote set-url`, and `git submodule add` are
    /// permitted at all. Defaults to false: adding a remote creates a new exfiltration
    /// path that no later path check would catch.
    #[serde(default)]
    pub allow_new_remotes: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPermissions {
    pub filesystem: String,
    pub production_commands: String,
    pub destructive_commands: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logging {
    pub store_prompt_content: bool,
}

pub struct LoadedPolicy {
    pub policy: Policy,
    pub root: PathBuf,
    pub protected: GlobSet,
}

impl LoadedPolicy {
    /// Load a policy from a filesystem path. Relative `repository.root` values are
    /// resolved against the directory containing the policy file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|_| "policy unavailable".to_owned())?;
        let base = path.parent().unwrap_or(Path::new("."));
        Self::load_from_bytes(&bytes, base)
    }

    /// Load a policy from bytes that the caller has already authenticated.
    ///
    /// `base` is the directory that relative `repository.root` values resolve against.
    /// This is the entry point used by the managed cache, so that a verified policy is
    /// never written to a plain file and re-read without its integrity envelope.
    pub fn load_from_bytes(bytes: &[u8], base: &Path) -> Result<Self, String> {
        let mut policy: Policy =
            serde_yaml::from_slice(bytes).map_err(|e| format!("invalid policy: {e}"))?;
        if policy.version != 1
            || policy.client.trim().is_empty()
            || policy.repository.id.trim().is_empty()
            || !policy.approved_ai.iter().any(|a| a == "claude-code")
            || policy.agent_permissions.filesystem != "repository-only"
            || policy.logging.store_prompt_content
        {
            return Err(
                "invalid policy: unsupported version, missing identity, or unsafe required setting"
                    .into(),
            );
        }
        if policy.protected_paths.is_empty() {
            return Err("invalid policy: protected_paths must not be empty".into());
        }
        if policy.repository.root.is_relative() {
            policy.repository.root = base.join(&policy.repository.root);
        }
        let root = fs::canonicalize(&policy.repository.root)
            .map_err(|_| "invalid policy: repository root is unavailable".to_owned())?;
        if !root.is_dir() {
            return Err("invalid policy: repository root is not a directory".into());
        }
        let mut builder = GlobSetBuilder::new();
        for pattern in &policy.protected_paths {
            builder
                .add(Glob::new(pattern).map_err(|e| format!("invalid protected path glob: {e}"))?);
        }
        let protected = builder
            .build()
            .map_err(|e| format!("invalid protected paths: {e}"))?;
        Ok(Self {
            policy,
            root,
            protected,
        })
    }
}
