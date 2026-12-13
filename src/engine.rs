use crate::{detector, policy::LoadedPolicy};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: &'static str,
    pub rule: Option<String>,
    pub reason: String,
}
impl Decision {
    fn allow() -> Self {
        Self {
            action: "allow",
            rule: None,
            reason: "allowed by local policy".into(),
        }
    }
    fn block(rule: &str, reason: &str) -> Self {
        Self {
            action: "block",
            rule: Some(rule.into()),
            reason: reason.into(),
        }
    }
    fn warn(rule: &str, reason: &str) -> Self {
        Self {
            action: "warn",
            rule: Some(rule.into()),
            reason: reason.into(),
        }
    }
}

/// Request fields that are known to carry filesystem paths and are therefore
/// boundary-checked. Anything *else* that looks like a path is refused instead of
/// guessed at, so an unrecognised path-bearing operation fails closed.
const PATH_FIELDS: &[&str] = &[
    "file_path",
    "filepath",
    "path",
    "paths",
    "dir",
    "directory",
    "cwd",
    "root",
    "source",
    "source_path",
    "src",
    "destination",
    "destination_path",
    "dst",
    "target_path",
    "notebook_path",
    "output_path",
    "input_path",
];

/// Shell constructs whose effect cannot be determined by static inspection.
/// Blocking them is deliberate: the alternative is to allow an unanalysable command.
const UNANALYSABLE: &[&str] = &[
    "$(",
    "`",
    "eval ",
    "eval\t",
    "base64 -d",
    "base64 --decode",
    "base64 -D",
    "xxd -r",
    "|sh",
    "| sh",
    "|bash",
    "| bash",
    "|zsh",
    "| zsh",
    "sh -c",
    "bash -c",
    "zsh -c",
];

const DESTRUCTIVE: &[&str] = &[
    "rm -rf",
    "rm -fr",
    "drop database",
    "drop table",
    "truncate ",
    "git reset --hard",
    "git clean -fd",
    "git push --force",
    "git push -f",
    "kubectl delete",
    "terraform destroy",
    "shutdown",
    "mkfs",
    "dd if=",
    ":(){",
];

const PRODUCTION: &[&str] = &[
    "kubectl ", "psql ", "mysql ", "aws ", "gcloud ", "az ", "ssh ", "scp ", "rsync ", "helm ",
    "docker ",
];

pub struct Engine {
    policy: LoadedPolicy,
}
impl Engine {
    pub fn new(policy: LoadedPolicy) -> Self {
        Self { policy }
    }
    pub fn client(&self) -> &str {
        &self.policy.policy.client
    }
    pub fn repository(&self) -> &str {
        &self.policy.policy.repository.id
    }
    pub fn decide(&self, event: &Value) -> Decision {
        let event_name = event
            .get("hook_event_name")
            .and_then(Value::as_str)
            .unwrap_or("");
        match event_name {
            "UserPromptSubmit" => self.prompt(event),
            "PreToolUse" => self.tool(event),
            _ => Decision::block("malformed_event", "unsupported or missing hook event"),
        }
    }
    fn prompt(&self, event: &Value) -> Decision {
        let Some(prompt) = event.get("prompt").and_then(Value::as_str) else {
            return Decision::block("malformed_event", "prompt is missing or not text");
        };
        if let Some(f) = detector::scan(prompt, &self.policy.policy.detectors).first() {
            return Decision::block(f.rule, "sensitive content detected in prompt");
        }
        let lowered = prompt.to_ascii_lowercase();
        if self
            .policy
            .policy
            .cross_client_identifiers
            .iter()
            .any(|marker| lowered.contains(&marker.to_ascii_lowercase()))
        {
            return Decision::block(
                "cross_client_reference",
                "prompt references another configured client",
            );
        }
        Decision::allow()
    }
    fn tool(&self, event: &Value) -> Decision {
        let tool = event.get("tool_name").and_then(Value::as_str).unwrap_or("");
        let input = event.get("tool_input").unwrap_or(&Value::Null);
        match tool {
            "Read" | "Write" | "Edit" => self.file_tool(tool, input, event),
            "Bash" => self.bash(input),
            name if name.starts_with("mcp__") || name == "MCP" => self.mcp(input, event),
            _ => Decision::block(
                "unsupported_tool",
                "tool is not covered by this fail-closed prototype policy",
            ),
        }
    }

    /// Resolve a requested path and decide whether it is inside the repository and
    /// permitted by policy. Shared by file tools and MCP path fields.
    fn check_path(&self, raw: &str, cwd: &Path, may_create: bool) -> Decision {
        if raw.is_empty() {
            return Decision::block("malformed_event", "path field is empty");
        }
        // A NUL byte truncates a path at the syscall boundary, so a value containing
        // one could pass inspection and resolve to a different file.
        if raw.contains('\0') {
            return Decision::block("path_resolution", "path contains an interior NUL byte");
        }
        let candidate = if Path::new(raw).is_absolute() {
            PathBuf::from(raw)
        } else {
            cwd.join(raw)
        };
        let Ok(resolved) = resolve_for_access(&candidate, may_create) else {
            return Decision::block("path_resolution", "path cannot be safely canonicalized");
        };
        if !resolved.starts_with(&self.policy.root) {
            return Decision::block(
                "repository_boundary",
                "file access is outside the active repository",
            );
        }
        let rel = resolved
            .strip_prefix(&self.policy.root)
            .unwrap_or(&resolved);
        if self.policy.protected.is_match(rel)
            || rel.components().any(
                |c| matches!(c, Component::Normal(n) if n.to_string_lossy().starts_with(".env")),
            )
        {
            return Decision::block("protected_path", "file is protected by policy");
        }
        Decision::allow()
    }

    fn file_tool(&self, tool: &str, input: &Value, event: &Value) -> Decision {
        let path = input
            .get("file_path")
            .or_else(|| input.get("path"))
            .and_then(Value::as_str);
        let Some(raw) = path else {
            return Decision::block("malformed_event", "file tool has no file_path");
        };
        let cwd = self.event_cwd(event);
        self.check_path(raw, &cwd, tool == "Write")
    }

    fn event_cwd(&self, event: &Value) -> PathBuf {
        event
            .get("cwd")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| self.policy.root.clone())
    }

    fn bash(&self, input: &Value) -> Decision {
        let Some(command) = input.get("command").and_then(Value::as_str) else {
            return Decision::block("malformed_event", "Bash tool has no command");
        };
        // Collapse whitespace so that `rm    -rf` and `rm\t-rf` are matched the same
        // way as `rm -rf`. The command itself is never executed.
        let normalized = command.split_whitespace().collect::<Vec<_>>().join(" ");
        let lower = normalized.to_ascii_lowercase();

        if DESTRUCTIVE.iter().any(|p| lower.contains(p)) {
            return Decision::block(
                "destructive_command",
                "destructive command blocked by policy",
            );
        }
        if UNANALYSABLE.iter().any(|p| lower.contains(p)) {
            return Decision::block(
                "unanalyzable_command",
                "command uses substitution, eval, decoding, or a piped shell that this \
                 policy cannot analyze; run it manually after review",
            );
        }
        let tokens = shell_tokens(&normalized);
        // Git rules run before the generic path scan because a remote URL is not a
        // path and would otherwise pass every filesystem check unnoticed.
        if let Some(decision) = self.git_rules(&tokens) {
            return decision;
        }
        // Boundary checks run before the production warning so that a command which is
        // both production-capable and repository-escaping is blocked, not merely warned.
        if let Some(decision) = self.shell_path_escape(&normalized) {
            return decision;
        }
        if PRODUCTION.iter().any(|p| lower.contains(p))
            && self.policy.policy.agent_permissions.production_commands == "require-approval"
        {
            return Decision::warn(
                "production_command",
                "production-capable command requires human approval",
            );
        }
        Decision::allow()
    }

    /// Conservative, quote-aware scan for shell arguments that leave the repository.
    ///
    /// This is a heuristic over tokens, not a shell parser: it does not expand
    /// variables or globs. It is documented as best-effort in `LIMITATIONS.md`.
    fn shell_path_escape(&self, command: &str) -> Option<Decision> {
        for token in shell_tokens(command) {
            let sensitive = token.starts_with("/etc/")
                || token.starts_with("/root/")
                || token.starts_with("/proc/")
                || token.contains("/.ssh")
                || token.contains("/.aws")
                || token.starts_with("~/.ssh")
                || token.starts_with("~/.aws");
            if sensitive {
                return Some(Decision::block(
                    "repository_boundary",
                    "shell command references a sensitive path outside the active repository",
                ));
            }
            let traversal = token.split('/').any(|segment| segment == "..");
            let absolute = token.starts_with('/');
            if !traversal && !absolute {
                continue;
            }
            // An absolute or traversing path is only acceptable if it still resolves
            // inside the repository root.
            let candidate = if absolute {
                PathBuf::from(&token)
            } else {
                self.policy.root.join(&token)
            };
            let resolved = fs::canonicalize(&candidate).unwrap_or_else(|_| normalize(&candidate));
            if !resolved.starts_with(&self.policy.root) {
                return Some(Decision::block(
                    "repository_boundary",
                    "shell command references a path outside the active repository",
                ));
            }
        }
        None
    }

    /// Deterministic checks for git operations that can move code across a trust
    /// boundary or reconfigure the agent's environment.
    ///
    /// Only the command text is inspected; git is never executed, and no repository
    /// state is consulted. Ordinary local work (`git status`, `git commit`,
    /// `git push origin main`) is untouched because it names no inline URL.
    fn git_rules(&self, tokens: &[String]) -> Option<Decision> {
        let program = tokens.first()?;
        if Path::new(program).file_name()?.to_str()? != "git" {
            return None;
        }

        // Skip git's global options to find the subcommand. Options that take a
        // separate value must consume it, or the value would be mistaken for the
        // subcommand and hide what the command actually does.
        const TAKES_VALUE: &[&str] = &[
            "-C",
            "-c",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--super-prefix",
            "--exec-path",
        ];
        let mut rest = tokens[1..].iter().map(String::as_str);
        let mut subcommand = None;
        while let Some(token) = rest.next() {
            if TAKES_VALUE.contains(&token) {
                // The path-valued ones are still checked by the boundary scan.
                let _ = rest.next();
                continue;
            }
            if token.starts_with('-') {
                continue;
            }
            subcommand = Some(token);
            break;
        }
        let arguments: Vec<&str> = rest.collect();

        // Subcommand rules first: they give the most specific remediation message.
        match subcommand {
            // Writing global or system git config escapes the repository boundary and
            // can persist beyond the session.
            Some("config")
                if arguments
                    .iter()
                    .any(|a| matches!(*a, "--global" | "--system")) =>
            {
                return Some(Decision::block(
                    "git_config_scope",
                    "git config outside the repository is blocked by policy",
                ));
            }
            // Introducing a remote creates a destination no later path check can see.
            Some("remote")
                if arguments
                    .iter()
                    .any(|a| matches!(*a, "add" | "set-url" | "rename"))
                    && !self.policy.policy.git.allow_new_remotes =>
            {
                return Some(Decision::block(
                    "git_remote",
                    "adding or changing a git remote is blocked by policy",
                ));
            }
            Some("submodule")
                if arguments.first() == Some(&"add")
                    && !self.policy.policy.git.allow_new_remotes =>
            {
                return Some(Decision::block(
                    "git_remote",
                    "adding a git submodule is blocked by policy",
                ));
            }
            _ => {}
        }

        // Any inline remote URL must name an approved host, whatever the subcommand.
        for token in &tokens[1..] {
            let Some(host) = remote_host(token) else {
                continue;
            };
            if self.crosses_client(token) {
                return Some(Decision::block(
                    "cross_client_reference",
                    "git command references another configured client",
                ));
            }
            if !self.host_allowed(&host) {
                return Some(Decision::block(
                    "git_remote",
                    "git command names a remote host that policy does not allow",
                ));
            }
        }
        None
    }

    fn crosses_client(&self, text: &str) -> bool {
        let lowered = text.to_ascii_lowercase();
        self.policy
            .policy
            .cross_client_identifiers
            .iter()
            .any(|marker| lowered.contains(&marker.to_ascii_lowercase()))
    }

    /// Exact host match, or a subdomain of an allowed host. Never a substring match:
    /// `evilgithub.com` must not be accepted because `github.com` is allowed.
    fn host_allowed(&self, host: &str) -> bool {
        self.policy
            .policy
            .git
            .allowed_remote_hosts
            .iter()
            .any(|allowed| {
                let allowed = allowed.to_ascii_lowercase();
                host == allowed || host.ends_with(&format!(".{allowed}"))
            })
    }

    fn mcp(&self, input: &Value, event: &Value) -> Decision {
        let text = serde_json::to_string(input).unwrap_or_default();
        if let Some(f) = detector::scan(&text, &self.policy.policy.detectors).first() {
            return Decision::block(f.rule, "sensitive content in MCP request");
        }
        let cwd = self.event_cwd(event);
        self.mcp_paths(input, &cwd)
    }

    /// Walk an MCP request, boundary-checking known path fields and refusing any
    /// other value that looks like a filesystem path.
    fn mcp_paths(&self, value: &Value, cwd: &Path) -> Decision {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let known = PATH_FIELDS.contains(&key.to_ascii_lowercase().as_str());
                    if known {
                        let decision = self.mcp_path_value(child, cwd);
                        if decision.action != "allow" {
                            return decision;
                        }
                        continue;
                    }
                    let decision = self.mcp_paths(child, cwd);
                    if decision.action != "allow" {
                        return decision;
                    }
                }
                Decision::allow()
            }
            Value::Array(items) => {
                for item in items {
                    let decision = self.mcp_paths(item, cwd);
                    if decision.action != "allow" {
                        return decision;
                    }
                }
                Decision::allow()
            }
            Value::String(text) => {
                if looks_like_path(text) {
                    Decision::block(
                        "unsupported_mcp_path",
                        "MCP request carries a filesystem path in an unrecognized field; \
                         this fail-closed policy cannot bound it",
                    )
                } else {
                    Decision::allow()
                }
            }
            _ => Decision::allow(),
        }
    }

    /// A known path field must be a string (or list of strings) inside the repository.
    fn mcp_path_value(&self, value: &Value, cwd: &Path) -> Decision {
        match value {
            Value::String(text) => {
                let text = text.strip_prefix("file://").unwrap_or(text);
                self.check_path(text, cwd, false)
            }
            Value::Array(items) => {
                for item in items {
                    let decision = self.mcp_path_value(item, cwd);
                    if decision.action != "allow" {
                        return decision;
                    }
                }
                Decision::allow()
            }
            Value::Null => Decision::allow(),
            _ => Decision::block(
                "malformed_event",
                "MCP path field is not a string or list of strings",
            ),
        }
    }
}

/// Extract the host from a remote URL, covering both `scheme://host/path` and the
/// scp-like `user@host:path` form git accepts. Returns `None` for anything that is not
/// a remote URL, so ordinary arguments and local paths are ignored.
fn remote_host(token: &str) -> Option<String> {
    if let Some((_scheme, rest)) = token.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = host_port
            .trim_start_matches('[')
            .split([':', ']'])
            .next()
            .unwrap_or("");
        return (!host.is_empty()).then(|| host.to_ascii_lowercase());
    }
    // scp-like syntax: `user@host:path`. A leading '/' or './' means a local path,
    // and a Windows-style drive letter is not a remote.
    if token.starts_with('/') || token.starts_with('.') || !token.contains('@') {
        return None;
    }
    let (user_host, path) = token.split_once(':')?;
    if path.is_empty() && !token.ends_with(':') {
        return None;
    }
    let host = user_host.rsplit('@').next().unwrap_or("");
    (!host.is_empty() && host.contains('.')).then(|| host.to_ascii_lowercase())
}

/// Heuristic used only to decide whether an *unrecognized* field must fail closed.
fn looks_like_path(text: &str) -> bool {
    text.starts_with('/')
        || text.starts_with("file://")
        || text.starts_with("~/")
        || text.split('/').any(|segment| segment == "..")
}

/// Split a command into quote-aware tokens. This never executes anything and does not
/// expand variables; it exists to inspect argument shapes.
fn shell_tokens(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for c in command.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => current.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c.is_whitespace() || matches!(c, ';' | '|' | '&') => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Lexically remove `.` and `..` when a path cannot be canonicalized because it does
/// not exist. Used only for the shell heuristic, never for a file-tool decision.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a path for access, failing closed on anything that cannot be proven safe.
///
/// A symlink at the final component is always resolved through `canonicalize`, so a
/// **dangling** symlink is an error rather than being treated as a creatable file.
/// Without this, `Write` to a symlink pointing at a not-yet-existing file outside the
/// repository would pass the boundary check and then follow the link on write.
fn resolve_for_access(path: &Path, may_create: bool) -> Result<PathBuf, std::io::Error> {
    match fs::symlink_metadata(path) {
        // Something exists at this path (possibly a dangling symlink). Only a fully
        // resolvable target is acceptable.
        Ok(_) => fs::canonicalize(path),
        Err(_) if may_create => {
            let parent = path
                .parent()
                .ok_or_else(|| std::io::Error::other("no parent"))?;
            let name = path
                .file_name()
                .ok_or_else(|| std::io::Error::other("no name"))?;
            Ok(fs::canonicalize(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}

pub fn hook_output(event: &Value, decision: &Decision) -> Value {
    let event_name = event
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let deny = decision.action == "block";
    json!({"continue":!deny,"stopReason":if deny {Some(&decision.reason)} else {None},"hookSpecificOutput":{"hookEventName":event_name,"permissionDecision":if deny {"deny"} else {"allow"},"permissionDecisionReason":decision.reason},"aiguard":{"action":decision.action,"rule":decision.rule}})
}
