use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Serialize)]
struct Audit<'a> {
    timestamp: u64,
    client: &'a str,
    repository: &'a str,
    tool: &'a str,
    rule: Option<&'a str>,
    action: &'a str,
    content_hash: String,
}
/// Append one privacy-preserving decision record and return its content hash.
///
/// The hash is returned so the forwarding queue can reuse the exact value that was
/// written locally rather than recomputing it over a second copy of the raw event.
///
/// A failure here fails closed: the caller treats an unrecorded decision as a
/// blocked decision.
#[allow(clippy::too_many_arguments)]
pub fn write(
    path: &Path,
    client: &str,
    repository: &str,
    tool: &str,
    rule: Option<&str>,
    action: &str,
    content: &str,
) -> Result<String, String> {
    let content_hash = format!("{:x}", Sha256::digest(content.as_bytes()));
    let event = Audit {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock error")?
            .as_secs(),
        client,
        repository,
        tool,
        rule,
        action,
        content_hash: content_hash.clone(),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| "cannot create audit directory")?;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    // Create the log owner-only from the outset; setting permissions after the first
    // write would leave a window in which the record is world-readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| "cannot open audit log")?;
    file.write_all(
        serde_json::to_string(&event)
            .map_err(|_| "cannot serialize audit")?
            .as_bytes(),
    )
    .and_then(|_| file.write_all(b"\n"))
    .map_err(|_| "cannot write audit log")?;
    file.sync_all().map_err(|_| "cannot flush audit log")?;
    Ok(content_hash)
}
