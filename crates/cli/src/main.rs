use anyhow::Context;
use clap::{CommandFactory, Parser, Subcommand};
#[allow(unused_imports)]
use clap_complete::Shell;
use sha2::Digest as _;
use std::path::PathBuf;

mod demo;
mod explain;

#[derive(Parser)]
#[command(name = "toolcage")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run argv array under policy with audit (no shell)
    Run {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        audit: PathBuf,
        #[arg(long, default_value = "tier0")]
        tier: String,
        /// Host path bind-mounted as `/workspace` inside Tier0 (defaults to cwd).
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// ESCAPE HATCH: run UNCONFINED on the host (tier0 only, never tier1/2).
        /// Off by default: without a wired backend the call is denied, not downgraded.
        #[arg(long, default_value_t = false)]
        unsafe_no_isolation: bool,
        /// Dry run: validate policy and dry-run without executing.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(trailing_var_arg = true, required = true)]
        argv: Vec<String>,
    },
    /// Check a network request against policy
    CheckNet {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "/")]
        path: String,
    },
    /// Fetch via proxy+broker (guest-safe, scrubbed). Secret from --secret-value stays host-side.
    Fetch {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        audit: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long, default_value = "/")]
        path: String,
        #[arg(long, default_value = "github_token")]
        cred: String,
        /// Secret value. UNSAFE: argv is visible to other local users via
        /// `ps` / `/proc/*/cmdline` and usually lands in shell history. Prefer
        /// --secret-file.
        #[arg(long, default_value = "")]
        secret_value: String,
        /// File holding the secret value. Read host-side, never on argv —
        /// the safe way to pass a credential to `fetch`.
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// Out-of-band approval (operator approved). Without it, gated actions pause.
        #[arg(long, default_value_t = false)]
        approve: bool,
        /// Optional capability token JSON file (dual-auth: policy AND token).
        #[arg(long)]
        token: Option<PathBuf>,
        /// Capability HMAC key file (64 hex chars), required to verify --token.
        #[arg(long)]
        key_hex: Option<PathBuf>,
        /// Revoked rev_id (repeatable). Checked against the presented token
        /// AND its signed ancestry — revoking a root kills every token
        /// delegated from it.
        #[arg(long = "revocation")]
        revocations: Vec<String>,
        /// Revocation list JSON file (as written by `token revoke`). Revoked
        /// ids from the file are merged with --revocation ids.
        #[arg(long)]
        revocation_file: Option<PathBuf>,
    },
    /// Validate a policy YAML file.
    Policy {
        #[command(subcommand)]
        op: PolicyOp,
    },
    /// Mint root token / attenuate child (never widens).
    Token {
        #[command(subcommand)]
        op: TokenOp,
    },
    /// Golden image: sign the manifest the runtime loads.
    Image {
        #[command(subcommand)]
        op: ImageOp,
    },
    /// MCP front door (stdio JSON-RPC).
    Mcp {
        #[command(subcommand)]
        op: McpOp,
    },
    Doctor {
        /// Output as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Self-contained 60-second tour: allowed run, denied shell, tampered log.
    Demo {
        /// Scratch directory for the demo's policy, log, and keys.
        #[arg(long, default_value = "/tmp/toolcage-demo")]
        dir: PathBuf,
    },
    Panic {
        #[arg(long)]
        audit: PathBuf,
        #[arg(long, default_value = "operator panic")]
        reason: String,
    },
    Audit {
        #[command(subcommand)]
        op: AuditOp,
    },
    /// Manage approval requests.
    Approval {
        #[command(subcommand)]
        op: ApprovalOp,
    },
    /// Generate shell completion scripts.
    Completion {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
enum Audit {
    Verify {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Verify Merkle inclusion proof for a specific event index.
        #[arg(long)]
        index: Option<usize>,
    },
    /// Sign checkpoint over current head (key file = 64 hex chars, 32 bytes).
    Checkpoint {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        key_hex: PathBuf,
    },
    /// Generate Ed25519 keypair (linux /dev/urandom); prints hex pubkey.
    Keygen {
        #[arg(long)]
        out_prefix: PathBuf,
    },
    /// List events from an audit log, newest first. Optional filters by
    /// session, action, or decision; --limit caps the rows shown.
    Events {
        #[arg(long)]
        log: PathBuf,
        #[arg(long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        decision: Option<String>,
    },
    /// Export audit log to different formats (JSON, CSV, JSONL).
    Export {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "jsonl")]
        format: String,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        decision: Option<String>,
    },
    /// Show statistics about an audit log.
    Stats {
        #[arg(long)]
        log: PathBuf,
    },
    /// Tail/follow an audit log in real-time (like `tail -f`).
    Tail {
        #[arg(long)]
        log: PathBuf,
        /// Number of lines to show from the end before following.
        #[arg(long, default_value = "10")]
        lines: usize,
        /// Follow the log as it grows (like tail -f).
        #[arg(long, default_value_t = false)]
        follow: bool,
        /// Filter by session (comma-separated for multiple).
        #[arg(long)]
        session: Option<String>,
        /// Filter by action (comma-separated for multiple).
        #[arg(long)]
        action: Option<String>,
        /// Filter by decision (comma-separated for multiple).
        #[arg(long)]
        decision: Option<String>,
        /// Show only events after this timestamp (RFC3339 or UNIX epoch).
        #[arg(long)]
        since: Option<String>,
        /// Show only events before this timestamp (RFC3339 or UNIX epoch).
        #[arg(long)]
        until: Option<String>,
        /// Colorize output by decision (allow=green, deny=red, etc.).
        #[arg(long, default_value_t = false)]
        color: bool,
        /// Output raw JSON lines without parsing or filtering.
        #[arg(long, default_value_t = false)]
        raw: bool,
    },
}

type AuditOp = Audit;

#[derive(Subcommand)]
enum ApprovalOp {
    /// List pending approval requests.
    List {
        /// Path to the approval queue file (required, e.g. <audit>.approval-queue.json).
        #[arg(long)]
        queue_path: Option<PathBuf>,
    },
    /// Approve a pending request by ID.
    Approve {
        #[arg(long)]
        id: String,
        /// Path to the approval queue file (required, e.g. <audit>.approval-queue.json).
        #[arg(long)]
        queue_path: Option<PathBuf>,
    },
    /// Deny a pending request by ID.
    Deny {
        #[arg(long)]
        id: String,
        /// Path to the approval queue file (required, e.g. <audit>.approval-queue.json).
        #[arg(long)]
        queue_path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ImageOp {
    /// Sign <dir>/manifest.json -> <dir>/signature.bin: Ed25519 over the
    /// manifest hash, exactly what GoldenImage::load verifies before it
    /// trusts the image. Prints the public key to pin.
    Sign {
        /// Directory holding manifest.json (as written by images/build.sh).
        #[arg(long)]
        dir: PathBuf,
        /// Ed25519 secret key file (32-byte hex), as written by `audit keygen`.
        #[arg(long)]
        key_hex: PathBuf,
    },
    /// Verify <dir>/signature.bin against <dir>/manifest.json using a pinned
    /// public key. Fails if the signature does not verify or files are missing.
    Verify {
        /// Directory holding manifest.json and signature.bin.
        #[arg(long)]
        dir: PathBuf,
        /// Pinned public key file (32-byte hex), as printed by `image sign`.
        #[arg(long)]
        pubkey: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyOp {
    /// Validate a policy YAML file and report any issues.
    Validate {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Show the parsed policy as JSON.
    Show {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Check policy against the JSON schema.
    SchemaCheck {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        schema: Option<PathBuf>,
    },
    /// Generate a sample policy YAML file.
    Generate {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "sample-policy.yaml")]
        name: String,
    },
}

#[derive(Subcommand)]
enum McpOp {
    /// Serve stdio JSON-RPC (tools/call x4).
    Serve {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        audit: PathBuf,
        /// Isolation tier for run_command (guest processes are contained here).
        #[arg(long, default_value = "tier0")]
        tier: String,
        /// Host path bind-mounted as `/workspace` inside Tier0 (defaults to cwd).
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// ESCAPE HATCH: run tools UNCONFINED on the host (tier0 only, never tier1/2).
        #[arg(long, default_value_t = false)]
        unsafe_no_isolation: bool,
        /// Capability HMAC key file (64 hex chars) for token verification.
        #[arg(long)]
        key_hex: Option<PathBuf>,
        /// Session capability token (JSON, as minted by `token mint`). REQUIRED
        /// when --key-hex is armed: the front door is dual-auth, policy AND
        /// token, so an agent cannot drop the token to escape its attenuation.
        #[arg(long)]
        token: Option<PathBuf>,
        /// Revoked rev_id (repeatable). Checked against every presented token
        /// and its parent chain on every call.
        #[arg(long = "revocation")]
        revocations: Vec<String>,
        /// Revocation list JSON file (as written by `token revoke`). Revoked
        /// ids from the file are merged with --revocation ids.
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        /// LEARN MODE: record each denial and print a proposed allowlist
        /// addition at exit. Proposals are for operator review — never
        /// auto-applied (an injected agent must not grow its own allowlist).
        #[arg(long, default_value_t = false)]
        learn: bool,
        /// Run as a background daemon.
        #[arg(long, default_value_t = false)]
        background: bool,
    },
    /// Manage MCP server registry.
    Servers {
        #[command(subcommand)]
        op: McpServerOp,
    },
    /// Single call (for tests): --name run_command --args-json '{...}'.
    Call {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        audit: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "{}")]
        args_json: String,
        /// Isolation tier for run_command (guest processes are contained here).
        #[arg(long, default_value = "tier0")]
        tier: String,
        /// Host path bind-mounted as `/workspace` inside Tier0 (defaults to cwd).
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// ESCAPE HATCH: run tools UNCONFINED on the host (tier0 only, never tier1/2).
        #[arg(long, default_value_t = false)]
        unsafe_no_isolation: bool,
        /// Capability HMAC key file (64 hex chars) for token verification.
        #[arg(long)]
        key_hex: Option<PathBuf>,
        /// Session capability token (JSON, as minted by `token mint`). REQUIRED
        /// when --key-hex is armed: the front door is dual-auth, policy AND
        /// token, so an agent cannot drop the token to escape its attenuation.
        #[arg(long)]
        token: Option<PathBuf>,
        /// Revoked rev_id (repeatable). Checked against every presented token
        /// and its parent chain on every call.
        #[arg(long = "revocation")]
        revocations: Vec<String>,
        /// Revocation list JSON file (as written by `token revoke`). Revoked
        /// ids from the file are merged with --revocation ids.
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        /// LEARN MODE: if the call is denied, print a proposed allowlist
        /// addition. For operator review only — never auto-applied.
        #[arg(long, default_value_t = false)]
        learn: bool,
        /// Out-of-band approval for gated actions (operator approved). Without
        /// it, a gated call pauses (exit 3) instead of proceeding.
        #[arg(long, default_value_t = false)]
        approve: bool,
    },
}

#[derive(Subcommand)]
enum McpServerOp {
    /// Register an MCP server binary.
    Register {
        #[arg(long)]
        name: String,
        #[arg(long)]
        command: PathBuf,
        #[arg(long)]
        policy: PathBuf,
    },
    /// List registered MCP servers.
    List,
    /// Check an MCP server binary against policy.
    Check {
        #[arg(long)]
        command: PathBuf,
        #[arg(long)]
        policy: PathBuf,
    },
}

/// Wire the isolation backend for a session. Fail-closed by default: there is
/// always a backend, and it must honor the policy's min_isolation (exit 2
/// otherwise). `--unsafe-no-isolation` is the only route to `None`, it is
/// refused for tier1/tier2 (asking for strong isolation and none at once is a
/// contradiction), and it always warns — the run is additionally flagged
/// `isolation:unisolated` in the audit log by the supervisor.
/// Can backend tier `tier` honor a policy demanding `min_isolation`?
/// Lattice: Tier0 < Tier1 < Tier2; a tier honors its own floor and anything
/// below it, never above. Unknown min_isolation strings deny. Used by the
/// CLI so the policy floor is enforced even when --unsafe-no-isolation runs
/// with no backend instance to consult.
fn tier_honors_min(tier: toolcage_backend::Tier, min_isolation: &str) -> bool {
    let need = match toolcage_backend::Tier::parse(min_isolation) {
        Ok(n) => n,
        Err(_) => return false,
    };
    matches!(
        (need, tier),
        (toolcage_backend::Tier::Tier0, _)
            | (
                toolcage_backend::Tier::Tier1,
                toolcage_backend::Tier::Tier1 | toolcage_backend::Tier::Tier2
            )
            | (toolcage_backend::Tier::Tier2, toolcage_backend::Tier::Tier2)
    )
}

/// Resolve a path for containment checks even when the target (or multiple
/// parent directories) does not exist yet: anchors relative paths to cwd,
/// walks up to the deepest existing ancestor, canonicalizes it, and re-appends
/// the remaining components (handling `.` and `..`).
fn resolve_for_containment(p: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let raw = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    if let Ok(canon) = std::fs::canonicalize(&raw) {
        return canon;
    }
    let mut comps: Vec<Component<'_>> = raw.components().collect();
    let mut tail: Vec<Component<'_>> = Vec::new();
    while !comps.is_empty() {
        let candidate: PathBuf = comps.iter().collect();
        if let Ok(canon) = std::fs::canonicalize(&candidate) {
            let mut out = canon;
            for c in tail.into_iter().rev() {
                match c {
                    Component::Normal(s) => out.push(s),
                    Component::ParentDir => {
                        out.pop();
                    }
                    Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                }
            }
            return out;
        }
        if let Some(last) = comps.pop() {
            tail.push(last);
        }
    }
    raw
}

/// I6 / I2 guard: the guest has read-write access to `workspace`, so host
/// control files (policy YAML, audit log, capability/signing keys) must never
/// live inside it. Otherwise a guest can edit its own policy, rewrite the
/// audit log, or read the host HMAC key.
fn reject_control_files_in_workspace(
    workspace: &std::path::Path,
    control_files: &[Option<&std::path::Path>],
) {
    let ws = resolve_for_containment(workspace);
    for f in control_files.iter().flatten() {
        let abs = resolve_for_containment(f);
        if abs.starts_with(&ws) {
            eprintln!(
                "denied: host control file {} lies inside writable workspace {} (I6)",
                abs.display(),
                ws.display()
            );
            std::process::exit(2);
        }
    }
}

fn wire_backend(
    tier_str: &str,
    t: toolcage_backend::Tier,
    pol: &toolcage_policy::Policy,
    spec: &toolcage_backend::SessionSpec,
    unsafe_no_isolation: bool,
) -> Option<Box<dyn toolcage_backend::Backend>> {
    // The policy's min_isolation floor applies to every run, including
    // --unsafe-no-isolation: an unconfined tier0 backend cannot honor a
    // policy demanding tier1/tier2, so refuse here instead of silently
    // running unconfined and weakening the policy.
    if !tier_honors_min(t, &pol.min_isolation) {
        eprintln!(
            "denied: tier {tier_str} cannot honor min_isolation {}",
            pol.min_isolation
        );
        std::process::exit(2);
    }
    if unsafe_no_isolation {
        if t != toolcage_backend::Tier::Tier0 {
            eprintln!("denied: --unsafe-no-isolation conflicts with --tier {tier_str}");
            std::process::exit(2);
        }
        eprintln!(
            "warning: --unsafe-no-isolation: commands run UNCONFINED on the host \
             (audited as isolation:unisolated)"
        );
        return None;
    }
    let mut b: Box<dyn toolcage_backend::Backend> = match t {
        toolcage_backend::Tier::Tier0 => Box::new(toolcage_backend_ns::NsBackend::new()),
        toolcage_backend::Tier::Tier1 => Box::new(toolcage_backend_gv::GvBackend::new()),
        toolcage_backend::Tier::Tier2 => Box::new(toolcage_backend_fc::FcBackend::new()),
    };
    if let Err(e) = b.create(spec) {
        eprintln!("denied: create isolated session: {e:#}");
        std::process::exit(2);
    }
    Some(b)
}

/// Budget persistence file for an audit log. The suffix is APPENDED, not
/// substituted for the extension: `with_extension("budgets.json")` collapsed
/// `audit.jsonl` / `audit.log` / `audit.v1` / `audit.v2` into one shared
/// `audit.budgets.json`, so one session could drain another's damage bound.
fn budget_file(audit: &std::path::Path) -> PathBuf {
    PathBuf::from(format!("{}.budgets.json", audit.display()))
}

/// Approval queue persistence file derived from an audit log path.
fn approval_queue_file(audit: &std::path::Path) -> PathBuf {
    PathBuf::from(format!("{}.approval-queue.json", audit.display()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn budget_file_appends_not_replaces_extension() {
        use super::budget_file;
        use std::path::Path;
        // Distinct logs get distinct budget stores.
        let a = budget_file(Path::new("audit.jsonl"));
        let b = budget_file(Path::new("audit.log"));
        assert_eq!(a, Path::new("audit.jsonl.budgets.json"));
        assert_eq!(b, Path::new("audit.log.budgets.json"));
        assert_ne!(a, b, "distinct logs must not share a budget store");
        // The old with_extension naming collapsed them all.
        assert_ne!(a, Path::new("audit.budgets.json"));
    }

    #[test]
    fn approval_queue_file_appends_suffix() {
        use super::approval_queue_file;
        use std::path::Path;
        let q = approval_queue_file(Path::new("/var/log/audit.jsonl"));
        assert_eq!(q, Path::new("/var/log/audit.jsonl.approval-queue.json"));
    }

    #[test]
    fn resolve_for_containment_handles_relative_and_missing_ancestors() {
        use super::resolve_for_containment;
        use std::path::Path;
        let ws = resolve_for_containment(Path::new("."));
        let rel = resolve_for_containment(Path::new("nonexistent_dir/sub/audit.jsonl"));
        assert!(
            rel.starts_with(&ws),
            "relative nested path {} must resolve inside cwd {}",
            rel.display(),
            ws.display()
        );
        let bare = resolve_for_containment(Path::new("not_yet_created_audit.jsonl"));
        assert!(
            bare.starts_with(&ws),
            "bare relative file {} must resolve inside cwd {}",
            bare.display(),
            ws.display()
        );
    }
}

fn load_token(p: &Option<PathBuf>) -> anyhow::Result<Option<toolcage_capability::Token>> {
    if let Some(f) = p {
        Ok(Some(serde_json::from_str(&std::fs::read_to_string(f)?)?))
    } else {
        Ok(None)
    }
}

/// Session revocation list from `--revocation` flags. The presented token is
/// tracked so that revoking a *parent* id invalidates the whole subtree.
fn build_revocations(
    ids: &[String],
    tok: Option<&toolcage_capability::Token>,
) -> toolcage_capability::RevocationList {
    let mut rl = toolcage_capability::RevocationList::default();
    for id in ids {
        rl.revoke(id);
    }
    if let Some(t) = tok {
        rl.track(t);
    }
    rl
}

/// Write secret material (keys / tokens / credentials) atomically mode 0600:
/// creates a unique sibling temp file with `create_new` + mode 0600, fsyncs,
/// enforces 0600 permissions, and renames over `path` (eliminating 0644 TOCTOU
/// and symlink-following hazards).
fn write_secret(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp)?;
    let res: anyhow::Result<()> = (|| {
        f.write_all(bytes)?;
        f.sync_all()?;
        // chmod, not just create-mode: `mode(0o600)` is masked by the umask,
        // so enforce exact 0600 before publishing.
        #[cfg(unix)]
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Write public material (a public key, a checkpoint) explicitly 0644.
/// Like write_secret, the mode must not depend on the caller's umask — the
/// tests (and operators) should see one mode, not `0666 & !umask`.
fn write_public(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a 64-char (32-byte) hex string into [u8; 32]. Returns an error
/// (never panics) on wrong length, odd length, or non-hex input — replaces
/// the old `hex[2*i..2*i+2]` slicing that panicked on short or non-ASCII input.
fn parse_hex32(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    let b = s.as_bytes();
    anyhow::ensure!(
        b.len() == 64,
        "expected 64 hex chars (32 bytes), got {} chars",
        b.len()
    );
    let mut out = [0u8; 32];
    for (i, (slot, &[hi_b, lo_b])) in out.iter_mut().zip(b.as_chunks::<2>().0).enumerate() {
        let hi =
            hex_nibble(hi_b).ok_or_else(|| anyhow::anyhow!("bad hex at position {}", 2 * i))?;
        let lo =
            hex_nibble(lo_b).ok_or_else(|| anyhow::anyhow!("bad hex at position {}", 2 * i + 1))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[derive(Subcommand)]
enum TokenOp {
    /// Generate the capability HMAC key (host-side secret, 64 hex chars).
    Keygen {
        #[arg(long)]
        out_prefix: PathBuf,
    },
    /// Mint a root token (signed with the host key).
    ///
    /// Mint always grants the FIXED broad root right set — there are no
    /// shaping flags by design (CLI-1): the operator's knob for scope is
    /// `token attenuate`, which can only NARROW, never widen. A minted root
    /// is for the session owner; every delegated consumer gets an
    /// attenuated child with explicit hosts/methods/budget.
    Mint {
        #[arg(long)]
        rev: String,
        #[arg(long)]
        out: PathBuf,
        /// Host key file (64 hex chars), from `token keygen`.
        #[arg(long)]
        key_hex: PathBuf,
    },
    /// Attenuate parent token into narrower child.
    Attenuate {
        #[arg(long)]
        parent: PathBuf,
        #[arg(long)]
        rev: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "")]
        hosts: String,
        /// Methods to keep (comma-separated). Empty = inherit the parent's
        /// methods unchanged; an empty set grants nothing on this axis.
        #[arg(long, default_value = "")]
        methods: String,
        #[arg(long, default_value_t = 100)]
        budget: u64,
        /// Host key file (64 hex chars), from `token keygen`.
        #[arg(long)]
        key_hex: PathBuf,
    },
    /// Write a revocation list (revoked rev_ids) to a JSON file. Use the file
    /// with --revocation-file on fetch/mcp to revoke tokens at check time.
    Revoke {
        /// Revoked rev_id (repeatable). Revoking a rev_id kills its whole
        /// subtree, including descendants never tracked explicitly.
        #[arg(long)]
        rev: Vec<String>,
        /// Output JSON file (array of revoked rev_ids).
        #[arg(long)]
        out: PathBuf,
    },
    /// Inspect a capability token and display its contents.
    Inspect {
        #[arg(long)]
        token: PathBuf,
        #[arg(long)]
        key_hex: PathBuf,
    },
    /// List capability tokens in a directory.
    List {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        key_hex: PathBuf,
    },
    /// Verify a capability token is valid (check signature, expiry, revocation).
    Verify {
        #[arg(long)]
        token: PathBuf,
        #[arg(long)]
        key_hex: PathBuf,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
    },
}

/// True when a route() error is an allowlist-remediable POLICY denial (the
/// only thing learn mode should propose from). Token denials, missing-argument
/// denials, shell/metadata blocks, approval pauses, and infrastructure errors
/// are excluded so learn mode cannot social-engineer operator review.
fn is_policy_denial(e: &anyhow::Error) -> bool {
    let msg = e.to_string();
    msg.contains("\"net:deny-default\"")
        || msg.contains("\"fs:deny-default\"")
        || msg.contains("\"fs:deny-ro\"")
        || msg.contains("\"deny:exec-not-allowlisted\"")
}

fn load_key(p: &Option<PathBuf>) -> anyhow::Result<Option<toolcage_capability::Key>> {
    match p {
        Some(f) => Ok(Some(toolcage_capability::Key::from_hex(
            &std::fs::read_to_string(f)?,
        )?)),
        None => Ok(None),
    }
}

/// Validate that token and key_hex are either both provided or both absent.
/// Dual-auth requires both: the token carries the attenuated rights, the key
/// verifies its HMAC. Providing only one is a configuration error.
fn validate_dual_auth(
    token: &Option<PathBuf>,
    key_hex: &Option<PathBuf>,
    context: &str,
) -> anyhow::Result<()> {
    let has_token = token.is_some();
    let has_key = key_hex.is_some();
    if has_token != has_key {
        anyhow::bail!(
            "{} requires both --token and --key-hex (dual-auth: policy AND token), got token={has_token} key={has_key}",
            context
        );
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            policy,
            audit,
            tier,
            workspace,
            unsafe_no_isolation,
            dry_run,
            argv,
        } => {
            let text = std::fs::read_to_string(&policy)
                .with_context(|| format!("read policy from {}", policy.display()))?;
            let pol = toolcage_policy::load_yaml(&text)?;
            // Fail-closed tier selection: refuse policy the backend cannot honor.
            let t = toolcage_backend::Tier::parse(&tier)?;
            // Resolve workspace to an absolute path so it works from inside the
            // namespace regardless of cwd changes.
            let workspace = std::fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
            let qpath = approval_queue_file(&audit);
            reject_control_files_in_workspace(
                &workspace,
                &[Some(&policy), Some(&audit), Some(&qpath)],
            );

            if dry_run {
                if !tier_honors_min(t, &pol.min_isolation) {
                    eprintln!(
                        "denied: tier {tier} cannot honor min_isolation {}",
                        pol.min_isolation
                    );
                    std::process::exit(2);
                }
                if unsafe_no_isolation && t != toolcage_backend::Tier::Tier0 {
                    eprintln!("denied: --unsafe-no-isolation conflicts with --tier {tier}");
                    std::process::exit(2);
                }
                // Dry run: validate policy and command without executing
                // Create supervisor without backend for dry-run
                let sup = toolcage_supervisor::Supervisor {
                    policy: pol,
                    audit_path: audit.clone(),
                    session: format!("dry-run-{}", std::process::id()),
                    tier: t,
                    backend: None,
                    allow_unisolated: false,
                    cap_key: None,
                    token_rev_id: String::default(),
                    approval_queue: toolcage_approval::Queue::default(),
                    approval_queue_path: None,
                    policy_path: None,
                    hot_reload: false,
                    #[cfg(feature = "cedar")]
                    cedar_engine: None,
                    #[cfg(feature = "hot-reload")]
                    policy_watcher: None,
                };
                let req = toolcage_policy::Request {
                    action: "proc.exec".into(),
                    host: None,
                    method: None,
                    path: None,
                    fs_path: None,
                    argv: Some(argv.clone()),
                };
                let d = sup.check(&req);
                if !d.allow {
                    explain::report_denial(&d.rule_ids);
                    std::process::exit(2);
                }
                println!("dry-run: command would be allowed");
                println!("policy decision: {:?}", d.rule_ids);
                std::process::exit(0);
            }

            let spec = toolcage_backend::SessionSpec {
                id: format!("run-{}", std::process::id()),
                tier: t,
                mem_mb: pol.limits.memory_mb,
                cpu_millis: pol.limits.cpu_seconds * 1000,
                workspace_mb: 0, // not enforced yet; cgroup placement lands with the drivers
                workspace: workspace.display().to_string(),
            };
            let backend = wire_backend(&tier, t, &pol, &spec, unsafe_no_isolation);
            let approval_queue = toolcage_approval::Queue::load(&qpath)?;
            let mut sup = toolcage_supervisor::Supervisor {
                policy: pol,
                audit_path: audit,
                session: spec.id.clone(),
                tier: t,
                backend,
                allow_unisolated: unsafe_no_isolation,
                cap_key: None,
                token_rev_id: String::default(),
                approval_queue,
                approval_queue_path: Some(qpath),
                policy_path: None,
                hot_reload: false,
                #[cfg(feature = "cedar")]
                cedar_engine: None,
                #[cfg(feature = "hot-reload")]
                policy_watcher: None,
            };

            let o = sup.exec(&argv)?;
            // Explicit: the exit() calls below skip Supervisor's Drop.
            sup.teardown();
            if !o.allowed {
                if o.rule_ids.iter().any(|r| r == "approval:required") {
                    eprintln!("paused: approval required {:?}", o.rule_ids);
                    std::process::exit(3);
                }
                explain::report_denial(&o.rule_ids);
                std::process::exit(2);
            }
            print!("{}", String::from_utf8_lossy(&o.stdout));
            eprint!("{}", String::from_utf8_lossy(&o.stderr));
            use std::io::Write as _Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            // exit_code is None when the child died from a signal or was
            // killed by the wall-clock timeout: that is a failure, not
            // success. unwrap_or(0) used to report both as exit 0.
            std::process::exit(o.exit_code.unwrap_or(1));
        }
        Cmd::CheckNet {
            policy,
            host,
            method,
            path,
        } => {
            let text = std::fs::read_to_string(&policy)
                .with_context(|| format!("read policy from {}", policy.display()))?;
            let pol = toolcage_policy::load_yaml(&text)?;
            let d = toolcage_proxy::decide(&pol, &host, &method, &path);
            println!(
                "{} {:?} {} upstream={:?}",
                if d.allow { "allow" } else { "deny" },
                d.rule_ids,
                d.reason,
                d.upstream
            );
            if !d.allow {
                explain::report_denial(&d.rule_ids);
                std::process::exit(2);
            }
        }
        Cmd::Fetch {
            policy,
            audit,
            host,
            method,
            path,
            cred,
            secret_value,
            secret_file,
            approve,
            token,
            key_hex,
            revocations,
            revocation_file,
        } => {
            let text = std::fs::read_to_string(&policy)
                .with_context(|| format!("read policy from {}", policy.display()))?;
            let pol = toolcage_policy::load_yaml(&text)?;
            validate_dual_auth(&token, &key_hex, "fetch")?;
            let cap_key = load_key(&key_hex)?;
            // The credential is host-side material. Prefer --secret-file so it
            // never reaches argv, where every local user can read it from
            // ps / /proc/*/cmdline (and it lands in shell history).
            let secret_value = match &secret_file {
                Some(f) => std::fs::read_to_string(f)?.trim().to_string(),
                None => {
                    if !secret_value.is_empty() {
                        eprintln!(
                            "warning: --secret-value puts the credential on the command \
                             line (visible to other users via ps); prefer --secret-file"
                        );
                    }
                    secret_value
                }
            };
            // Destination the policy binds this credential to (used below when
            // the secret is loaded into the broker).
            let cred_use_with = pol
                .credentials
                .iter()
                .find(|c| c.name == cred)
                .map(|c| c.use_with.clone());
            // Persistent egress budget file, tied to the audit log so repeated
            // `fetch` calls accumulate damage across invocations (restart-safe).
            let budget_file = budget_file(&audit);
            let qpath = approval_queue_file(&audit);
            let approval_queue = toolcage_approval::Queue::load(&qpath)?;
            let tok = load_token(&token)?;
            let mut sup = toolcage_supervisor::Supervisor {
                policy: pol,
                audit_path: audit,
                session: "cli".into(),
                tier: toolcage_backend::Tier::Tier0,
                backend: None,
                allow_unisolated: false,
                cap_key,
                token_rev_id: tok.as_ref().map(|t| t.rev_id.clone()).unwrap_or_default(),
                approval_queue,
                approval_queue_path: Some(qpath),
                policy_path: None,
                hot_reload: false,
                #[cfg(feature = "cedar")]
                cedar_engine: None,
                #[cfg(feature = "hot-reload")]
                policy_watcher: None,
            };
            let mut broker = toolcage_broker::Broker::new();
            if !secret_value.is_empty() {
                // Bind the secret to the destination the policy names for this
                // credential. With no policy rule there is no authorized
                // destination, so the secret is not loaded at all rather than
                // bound to a hardcoded host.
                match cred_use_with {
                    Some(use_with) => {
                        broker.insert(toolcage_broker::Credential {
                            name: cred.clone(),
                            value: secret_value,
                            use_with,
                            methods: vec![],
                            paths: vec![],
                            expires_at: None,
                            encrypted_value: None,
                        });
                    }
                    None => {
                        eprintln!("warning: no policy credential named {cred}; secret not loaded");
                    }
                }
            }
            let mut rl = build_revocations(&revocations, tok.as_ref());
            // Merge revocations from a persisted file (token revoke output).
            if let Some(f) = &revocation_file {
                rl.merge(toolcage_capability::RevocationList::load(f)?);
            }
            // The budget store is a DAMAGE BOUND: if it cannot be loaded, the
            // accumulated damage is unknown, and proceeding with zeroed
            // counters means an unbounded ceiling. Fail closed — the operator
            // fixes or removes the corrupt store; nothing runs on a guess.
            // (A missing file is NOT an error: with_path starts fresh then.)
            let mut budgets = toolcage_proxy::Budgets::with_path(&budget_file)?;
            let mut proxy = toolcage_proxy::Proxy::new()?;
            let o = sup.fetch_via_proxy(
                &broker,
                &mut budgets,
                &mut proxy,
                &host,
                &method,
                &path,
                tok.as_ref(),
                &rl,
                approve,
            )?;
            if o.need_approval {
                eprintln!("paused: approval required {:?}", o.rule_ids);
                std::process::exit(3);
            }
            if !o.allowed {
                eprintln!("denied: {:?}", o.rule_ids);
                std::process::exit(2);
            }
            println!("{o:?}");
            println!("{}", o.body);
        }
        Cmd::Policy { op } => match op {
            PolicyOp::Validate { policy } => {
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("read policy from {}", policy.display()))?;
                let _ = toolcage_policy::load_yaml(&text)?;
                println!("policy {} is valid", policy.display());
            }
            PolicyOp::Show { policy, format } => {
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("read policy from {}", policy.display()))?;
                let pol: toolcage_policy::Policy = toolcage_policy::load_yaml(&text)?;
                match format.as_str() {
                    "json" => println!("{}", serde_json::to_string_pretty(&pol)?),
                    _ => println!("policy {} is valid", policy.display()),
                }
            }
            PolicyOp::SchemaCheck { policy, schema } => {
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("read policy from {}", policy.display()))?;
                let _ = toolcage_policy::load_yaml(&text)?;
                if let Some(schema_path) = schema {
                    anyhow::bail!(
                        "custom schema validation ({}) is not implemented; built-in policy v0 validation ran via `policy validate`",
                        schema_path.display()
                    );
                }
                println!("policy {} passes policy v0 schema check", policy.display());
            }
            PolicyOp::Generate { out, name } => {
                anyhow::ensure!(
                    !name.contains(['\n', '\r']),
                    "policy name must not contain newlines"
                );
                let sample = format!(
                    r#"# Sample toolcage policy v0
tool: {name}
version: 0
min_isolation: tier0

# Filesystem access rules
fs:
  mounts:
    - path: /workspace
      mode: rw
      source: .
    - path: /tmp
      mode: rw

# Network access rules
net:
  mode: allowlist
  hosts:
    - host: api.github.com
      methods: [GET, POST]
      paths: ["/repos/**"]
    - host: api.example.com
      methods: [GET]
      paths: ["/v1/**"]

# Exec allowlist (argv-only, no shells)
exec:
  allowlist:
    - cat
    - ls
    - curl
    - git

# Resource limits
limits:
  memory_mb: 512
  cpu_seconds: 30
  egress_bytes: 10485760
  egress_requests: 100

# Approval gates
approval:
  require_for:
    - http.request: {{ methods: [POST, PUT, DELETE], hosts: ["api.github.com"] }}

# Credentials (referenced by tokens)
credentials:
  - name: github_token
    use_with: api.github.com
"#
                );
                std::fs::write(&out, sample)?;
                println!("Generated sample policy at {}", out.display());
            }
        },
        Cmd::Token { op } => match op {
            TokenOp::Keygen { out_prefix } => {
                // Read exactly 32 bytes from urandom (fs::read would block forever).
                use std::io::Read;
                let mut rnd = std::fs::File::open("/dev/urandom")?;
                let mut kb = [0u8; 32];
                rnd.read_exact(&mut kb)?;
                let k = toolcage_capability::Key::from_bytes(kb);
                // REVIEW: key file stays host-side (never a guest, never a
                // token). Never commit *.key.hex.
                // Append .key.hex instead of with_extension: with_extension
                // replaces the existing extension, so out/a.v1 and out/a.v2
                // would both collapse to out/a.key.hex and clobber each other.
                let key_name = format!("{}.key.hex", out_prefix.display());
                let dest = std::path::Path::new(&key_name);
                write_secret(dest, k.to_hex().as_bytes())?;
                println!("wrote {}", dest.display());
            }
            TokenOp::Mint { rev, out, key_hex } => {
                let key = toolcage_capability::Key::from_hex(&std::fs::read_to_string(&key_hex)?)?;
                // Far-future expiry: allows() enforces wall-clock expiry fail-closed.
                let t = toolcage_capability::Token::root(
                    &key,
                    &rev,
                    toolcage_capability::Rights {
                        fs_prefixes: vec!["/workspace".into()],
                        net_hosts: vec!["github".into(), "registry.npmjs.org".into()],
                        methods: vec!["GET".into(), "POST".into()],
                        cred_use: vec!["github_token".into()],
                        budget_bytes: 1000,
                        expires_at: 9_999_999_999,
                    },
                )?;
                write_secret(&out, serde_json::to_string_pretty(&t)?.as_bytes())?;
                println!("minted {rev} -> {}", out.display());
            }
            TokenOp::Attenuate {
                parent,
                rev,
                out,
                hosts,
                methods,
                budget,
                key_hex,
            } => {
                let key = toolcage_capability::Key::from_hex(&std::fs::read_to_string(&key_hex)?)?;
                let p: toolcage_capability::Token =
                    serde_json::from_str(&std::fs::read_to_string(&parent)?)?;
                let hs: Vec<String> = if hosts.is_empty() {
                    vec![]
                } else {
                    hosts.split(',').map(|s| s.to_string()).collect()
                };
                // Empty --methods = inherit parent's methods (narrowing is
                // per-axis: unchanged on an axis is still <= the parent).
                let ms: Vec<String> = if methods.is_empty() {
                    p.rights.methods.clone()
                } else {
                    methods.split(',').map(|s| s.to_string()).collect()
                };
                // Child expiry: 1h from now, clamped to parent expiry so attenuation
                // never widens (and stays usable with wall-clock enforcement).
                // A pre-epoch clock (broken VM RTC) yields u64::MAX: the clamp
                // then narrows to the parent's expiry — never widens, never
                // immortal (the old unwrap() panicked here).
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(u64::MAX);
                let child_exp = if p.rights.expires_at == 0 {
                    now.saturating_add(3600)
                } else {
                    p.rights.expires_at.min(now.saturating_add(3600))
                };
                let c = p.attenuate(
                    &key,
                    &rev,
                    toolcage_capability::Rights {
                        fs_prefixes: vec![],
                        net_hosts: hs,
                        methods: ms,
                        cred_use: vec![],
                        budget_bytes: budget.min(p.rights.budget_bytes),
                        expires_at: child_exp,
                    },
                )?;
                write_secret(&out, serde_json::to_string_pretty(&c)?.as_bytes())?;
                println!("attenuated {} -> {rev}", p.rev_id);
            }
            TokenOp::Revoke { rev, out } => {
                let mut rl = toolcage_capability::RevocationList::default();
                for id in &rev {
                    toolcage_capability::validate_rev_id(id)?;
                    rl.revoke(id);
                }
                rl.save(&out)?;
                println!("revoked {} ids -> {}", rev.len(), out.display());
            }
            TokenOp::List { dir, key_hex } => {
                let key = toolcage_capability::Key::from_hex(&std::fs::read_to_string(&key_hex)?)?;
                let mut found = false;
                for entry in std::fs::read_dir(&dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("json") {
                        if let Ok(text) = std::fs::read_to_string(&path) {
                            if let Ok(tok) =
                                serde_json::from_str::<toolcage_capability::Token>(&text)
                            {
                                if tok.verify_tag(&key) {
                                    println!("{}: rev_id={} valid=yes", path.display(), tok.rev_id);
                                    found = true;
                                }
                            }
                        }
                    }
                }
                if !found {
                    println!("No valid tokens found in {}", dir.display());
                }
            }
            TokenOp::Verify {
                token,
                key_hex,
                revocation_file,
            } => {
                let key = toolcage_capability::Key::from_hex(&std::fs::read_to_string(&key_hex)?)?;
                let tok: toolcage_capability::Token =
                    serde_json::from_str(&std::fs::read_to_string(&token)?)?;

                // Verify the token
                let valid = tok.verify_tag(&key);
                let revoked = if let Some(rev_file) = revocation_file {
                    let rl = toolcage_capability::RevocationList::load(&rev_file)?;
                    rl.is_revoked(&tok)
                } else {
                    false
                };
                let expired =
                    tok.rights.expires_at != 0 && !tok.allows(&key, None, None, None, None);

                if !valid {
                    println!("Token: INVALID (bad signature)");
                    std::process::exit(2);
                }
                if revoked {
                    println!("Token: REVOKED");
                    std::process::exit(2);
                }
                if expired {
                    println!("Token: EXPIRED");
                    std::process::exit(2);
                }
                println!("Token: VALID");
                println!("  rev_id: {}", tok.rev_id);
                println!(
                    "  parent: {}",
                    tok.parent.as_deref().unwrap_or("none (root)")
                );
                println!(
                    "  expires: {}",
                    if tok.rights.expires_at == 0 {
                        "never".to_string()
                    } else {
                        tok.rights.expires_at.to_string()
                    }
                );
                println!("  budget: {} bytes", tok.rights.budget_bytes);
            }
            TokenOp::Inspect { token, key_hex } => {
                let key = toolcage_capability::Key::from_hex(&std::fs::read_to_string(&key_hex)?)?;
                let tok: toolcage_capability::Token =
                    serde_json::from_str(&std::fs::read_to_string(&token)?)?;

                // Verify the token
                let valid = tok.verify_tag(&key);
                let expired =
                    tok.rights.expires_at != 0 && !tok.allows(&key, None, None, None, None);

                println!("Token: {}", tok.rev_id);
                println!("Parent: {}", tok.parent.as_deref().unwrap_or("none (root)"));
                println!("Valid: {}", if valid { "yes" } else { "no" });
                println!("Expired: {}", if expired { "yes" } else { "no" });
                println!(
                    "Expires at: {}",
                    if tok.rights.expires_at == 0 {
                        "never".to_string()
                    } else {
                        tok.rights.expires_at.to_string()
                    }
                );
                println!("Budget: {} bytes", tok.rights.budget_bytes);
                println!("FS prefixes: {:?}", tok.rights.fs_prefixes);
                println!("Network hosts: {:?}", tok.rights.net_hosts);
                println!("Methods: {:?}", tok.rights.methods);
                println!("Credential use: {:?}", tok.rights.cred_use);
                println!("Ancestors: {:?}", tok.ancestors);
            }
        },
        Cmd::Image { op } => match op {
            ImageOp::Sign { dir, key_hex } => {
                let sk = parse_hex32(&std::fs::read_to_string(&key_hex)?)?;
                let manifest_path = dir.join("manifest.json");
                let text = std::fs::read_to_string(&manifest_path)
                    .with_context(|| format!("read {}", manifest_path.display()))?;
                // The loader verifies over the manifest HASH.
                let hash = sha2::Sha256::digest(text.as_bytes());
                let sig = toolcage_audit::sign_bytes(&sk, hash.as_slice())?;
                anyhow::ensure!(sig.len() == 64, "signature must be 64 bytes");
                let sig_path = dir.join("signature.bin");
                write_public(&sig_path, &sig)?;
                let pk = toolcage_audit::pubkey_of(&sk)?;
                let pk_hex = hex_encode(&pk);
                println!("signed {} (pubkey {pk_hex})", sig_path.display());
            }
            ImageOp::Verify { dir, pubkey } => {
                let manifest_path = dir.join("manifest.json");
                let sig_path = dir.join("signature.bin");
                let text = std::fs::read_to_string(&manifest_path)
                    .with_context(|| format!("read {}", manifest_path.display()))?;
                let sig_bytes = std::fs::read(&sig_path)
                    .with_context(|| format!("read {}", sig_path.display()))?;
                let pk_hex = std::fs::read_to_string(&pubkey)
                    .with_context(|| format!("read {}", pubkey.display()))?;
                let pk = parse_hex32(&pk_hex)?;
                let hash = sha2::Sha256::digest(text.as_bytes());
                toolcage_audit::verify_bytes(&sig_bytes, hash.as_slice(), &pk)?;
                println!(
                    "verified {} against {}",
                    manifest_path.display(),
                    sig_path.display()
                );
            }
        },
        Cmd::Mcp { op } => match op {
            McpOp::Serve {
                policy,
                audit,
                tier,
                workspace,
                unsafe_no_isolation,
                key_hex,
                token,
                revocations,
                revocation_file,
                learn,
                background,
            } => {
                if background {
                    anyhow::bail!("--background is not supported for stdio MCP transport");
                }
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("read policy from {}", policy.display()))?;
                let pol = toolcage_policy::load_yaml(&text)?;
                validate_dual_auth(&token, &key_hex, "mcp serve")?;
                let t = toolcage_backend::Tier::parse(&tier)?;
                let cap_key = load_key(&key_hex)?;
                let tok = load_token(&token)?;
                let mut rl = build_revocations(&revocations, tok.as_ref());
                if let Some(f) = &revocation_file {
                    rl.merge(toolcage_capability::RevocationList::load(f)?);
                }
                // Persistent egress budget store, derived from the audit log.
                let budget_file = budget_file(&audit);
                let qpath = approval_queue_file(&audit);
                let workspace =
                    std::fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
                reject_control_files_in_workspace(
                    &workspace,
                    &[
                        Some(&policy),
                        Some(&audit),
                        Some(&qpath),
                        key_hex.as_deref(),
                        token.as_deref(),
                        revocation_file.as_deref(),
                    ],
                );
                let spec = toolcage_backend::SessionSpec {
                    id: format!("mcp-{}", std::process::id()),
                    tier: t,
                    mem_mb: pol.limits.memory_mb,
                    cpu_millis: pol.limits.cpu_seconds * 1000,
                    workspace_mb: 0,
                    workspace: workspace.display().to_string(),
                };
                // Tools run as contained guest processes under the same policy and
                // audit trail as `run` — a poisoned tool is a sandboxed process.
                let backend = wire_backend(&tier, t, &pol, &spec, unsafe_no_isolation);
                let approval_queue = toolcage_approval::Queue::load(&qpath)?;
                let mut sup = toolcage_supervisor::Supervisor {
                    policy: pol,
                    audit_path: audit,
                    session: spec.id.clone(),
                    tier: t,
                    backend,
                    allow_unisolated: unsafe_no_isolation,
                    cap_key,
                    token_rev_id: tok.as_ref().map(|t| t.rev_id.clone()).unwrap_or_default(),
                    approval_queue,
                    approval_queue_path: Some(qpath),
                    policy_path: None,
                    hot_reload: false,
                    #[cfg(feature = "cedar")]
                    cedar_engine: None,
                    #[cfg(feature = "hot-reload")]
                    policy_watcher: None,
                };
                let broker = toolcage_broker::Broker::new();
                let mut proxy = toolcage_proxy::Proxy::new()?;
                // Damage bound: a store that exists but cannot be parsed is
                // an error, not a silent reset to unbounded (see the fetch
                // call site).
                let mut budgets = toolcage_proxy::Budgets::with_path(&budget_file)?;
                let mut learn_mode = toolcage_mcp::LearnMode::default();
                let stdin = std::io::stdin();
                // One frame at a time, bounded DURING buffering. BufRead::lines()
                // accumulates until \n with no cap, so a guest-controlled client
                // could amp memory to gigabytes before the old length check ever
                // ran; fill_buf chunks are capped here instead.
                fn read_frame(r: &mut impl std::io::BufRead, cap: usize) -> std::io::Result<Frame> {
                    let mut buf: Vec<u8> = Vec::new();
                    let mut oversized = false;
                    loop {
                        let available = r.fill_buf()?;
                        if available.is_empty() {
                            return Ok(if oversized {
                                Frame::TooLarge
                            } else if buf.is_empty() {
                                Frame::Eof
                            } else {
                                Frame::Line(std::mem::take(&mut buf))
                            });
                        }
                        match available.iter().position(|&b| b == b'\n') {
                            Some(i) => {
                                if !oversized && buf.len() + i > cap {
                                    oversized = true;
                                }
                                if !oversized {
                                    buf.extend_from_slice(&available[..i]);
                                }
                                r.consume(i + 1);
                                return Ok(if oversized {
                                    Frame::TooLarge
                                } else {
                                    Frame::Line(buf)
                                });
                            }
                            None => {
                                if !oversized {
                                    if buf.len() + available.len() > cap {
                                        buf.extend_from_slice(&available[..cap - buf.len()]);
                                        oversized = true;
                                    } else {
                                        buf.extend_from_slice(available);
                                    }
                                }
                                let len = available.len();
                                r.consume(len);
                            }
                        }
                    }
                }
                enum Frame {
                    Line(Vec<u8>),
                    TooLarge,
                    Eof,
                }
                const FRAME_CAP: usize = 64 * 1024;
                let mut raw = stdin.lock();
                loop {
                    let line = match read_frame(&mut raw, FRAME_CAP)? {
                        Frame::Eof => break,
                        Frame::TooLarge => {
                            let r = toolcage_mcp::RpcResp::error(
                                serde_json::Value::Null,
                                toolcage_mcp::PARSE_ERROR,
                                "frame too large",
                            );
                            println!("{}", serde_json::to_string(&r)?);
                            continue;
                        }
                        Frame::Line(line) => line,
                    };
                    let line = match String::from_utf8(line) {
                        Ok(s) => s,
                        Err(_) => {
                            let r = toolcage_mcp::RpcResp::error(
                                serde_json::Value::Null,
                                toolcage_mcp::PARSE_ERROR,
                                "invalid utf-8",
                            );
                            println!("{}", serde_json::to_string(&r)?);
                            continue;
                        }
                    };
                    if line.trim().is_empty() {
                        continue;
                    }
                    // Parse through the raw Value first: an explicit
                    // "id": null IS present — per JSON-RPC 2.0 it is a request
                    // (answered with id null), not a notification. serde maps
                    // JSON null to Option::None on RpcReq.id, which would
                    // misfile it as a notification and strand the client.
                    let raw: serde_json::Value = match serde_json::from_str(&line) {
                        Ok(v) => v,
                        Err(e) => {
                            // Parse error: the id is unknowable, so it is null.
                            let r = toolcage_mcp::RpcResp::error(
                                serde_json::Value::Null,
                                toolcage_mcp::PARSE_ERROR,
                                format!("parse error: {e}"),
                            );
                            println!("{}", serde_json::to_string(&r)?);
                            continue;
                        }
                    };
                    let has_id_member = raw.get("id").is_some();
                    let req: toolcage_mcp::RpcReq = match serde_json::from_value(raw) {
                        Ok(r) => r,
                        Err(e) => {
                            // Valid JSON that does not match the JSON-RPC 2.0
                            // request object shape is INVALID_REQUEST (-32600).
                            let r = toolcage_mcp::RpcResp::error(
                                serde_json::Value::Null,
                                toolcage_mcp::INVALID_REQUEST,
                                format!("invalid request: {e}"),
                            );
                            println!("{}", serde_json::to_string(&r)?);
                            continue;
                        }
                    };
                    // JSON-RPC 2.0 request shape: version, id type and size.
                    if let Err((code, msg)) = req.validate() {
                        // Spec: when the id itself is in error (invalid
                        // request), the response id MUST be Null — not a
                        // reflection of the illegal value.
                        let r = toolcage_mcp::RpcResp::error(serde_json::Value::Null, code, msg);
                        println!("{}", serde_json::to_string(&r)?);
                        continue;
                    }
                    // A notification (NO id member) is processed but MUST NOT
                    // be answered. An explicit null id is a request (above).
                    let respond = has_id_member || !req.is_notification();
                    let id = req.id.clone().unwrap_or(serde_json::Value::Null);
                    let resp = if req.method == "tools/call" {
                        match serde_json::from_value::<toolcage_mcp::CallParams>(req.params) {
                            Ok(cp) => match toolcage_mcp::route(
                                &mut sup,
                                &broker,
                                &mut proxy,
                                &mut budgets,
                                tok.as_ref(),
                                &rl,
                                &cp.name,
                                &cp.arguments,
                                false,
                            ) {
                                Ok(v) => toolcage_mcp::RpcResp::ok(id, v),
                                Err(e) => {
                                    if learn && is_policy_denial(&e) {
                                        learn_mode.record(&cp.name, &cp.arguments);
                                    }
                                    toolcage_mcp::RpcResp::deny(id, &[e.to_string()])
                                }
                            },
                            Err(e) => toolcage_mcp::RpcResp::error(
                                id,
                                toolcage_mcp::INVALID_PARAMS,
                                format!("invalid params: {e}"),
                            ),
                        }
                    } else if req.method == "tools/list" {
                        toolcage_mcp::RpcResp::ok(
                            id,
                            serde_json::json!({"tools": ["run_command","read_file","write_file","http_fetch"]}),
                        )
                    } else {
                        toolcage_mcp::RpcResp::error(
                            id,
                            toolcage_mcp::METHOD_NOT_FOUND,
                            "method not found",
                        )
                    };
                    if respond {
                        println!("{}", serde_json::to_string(&resp)?);
                    }
                }
                // Learn mode: dump the accumulated proposal at exit (EOF).
                // Proposals are for operator review and are NEVER applied
                // automatically — an injected agent must not be able to grow
                // its own allowlist.
                if learn {
                    let p = learn_mode.propose();
                    if p["add_hosts"].as_array().is_some_and(|v| !v.is_empty())
                        || p["add_paths"].as_array().is_some_and(|v| !v.is_empty())
                        || p["add_fs"].as_array().is_some_and(|v| !v.is_empty())
                    {
                        eprintln!(
                            "learn: proposed allowlist additions (REVIEW, never auto-applied):\n{}",
                            serde_json::to_string_pretty(&p)?
                        );
                    }
                }
            }
            McpOp::Call {
                policy,
                audit,
                name,
                args_json,
                tier,
                workspace,
                unsafe_no_isolation,
                key_hex,
                token,
                revocations,
                revocation_file,
                learn,
                approve,
            } => {
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("read policy from {}", policy.display()))?;
                let pol = toolcage_policy::load_yaml(&text)?;
                validate_dual_auth(&token, &key_hex, "mcp call")?;
                let t = toolcage_backend::Tier::parse(&tier)?;
                let cap_key = load_key(&key_hex)?;
                let tok = load_token(&token)?;
                let mut rl = build_revocations(&revocations, tok.as_ref());
                if let Some(f) = &revocation_file {
                    rl.merge(toolcage_capability::RevocationList::load(f)?);
                }
                // Persistent egress budget store, derived from the audit log.
                let budget_file = budget_file(&audit);
                let qpath = approval_queue_file(&audit);
                let workspace =
                    std::fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
                reject_control_files_in_workspace(
                    &workspace,
                    &[
                        Some(&policy),
                        Some(&audit),
                        Some(&qpath),
                        key_hex.as_deref(),
                        token.as_deref(),
                        revocation_file.as_deref(),
                    ],
                );
                let spec = toolcage_backend::SessionSpec {
                    id: format!("mcp-call-{}", std::process::id()),
                    tier: t,
                    mem_mb: pol.limits.memory_mb,
                    cpu_millis: pol.limits.cpu_seconds * 1000,
                    workspace_mb: 0,
                    workspace: workspace.display().to_string(),
                };
                let backend = wire_backend(&tier, t, &pol, &spec, unsafe_no_isolation);
                let approval_queue = toolcage_approval::Queue::load(&qpath)?;
                let mut sup = toolcage_supervisor::Supervisor {
                    policy: pol,
                    audit_path: audit,
                    session: spec.id.clone(),
                    tier: t,
                    backend,
                    allow_unisolated: unsafe_no_isolation,
                    cap_key,
                    token_rev_id: tok.as_ref().map(|t| t.rev_id.clone()).unwrap_or_default(),
                    approval_queue,
                    approval_queue_path: Some(qpath),
                    policy_path: None,
                    hot_reload: false,
                    #[cfg(feature = "cedar")]
                    cedar_engine: None,
                    #[cfg(feature = "hot-reload")]
                    policy_watcher: None,
                };
                let broker = toolcage_broker::Broker::new();
                let mut proxy = toolcage_proxy::Proxy::new()?;
                // Damage bound: a store that exists but cannot be parsed is
                // an error, not a silent reset to unbounded (see the fetch
                // call site).
                let mut budgets = toolcage_proxy::Budgets::with_path(&budget_file)?;
                let args: serde_json::Value = serde_json::from_str(&args_json)?;
                match toolcage_mcp::route(
                    &mut sup,
                    &broker,
                    &mut proxy,
                    &mut budgets,
                    tok.as_ref(),
                    &rl,
                    &name,
                    &args,
                    approve,
                ) {
                    Ok(v) => println!("{v}"),
                    Err(e) => {
                        if learn && is_policy_denial(&e) {
                            let mut lm = toolcage_mcp::LearnMode::default();
                            lm.record(&name, &args);
                            eprintln!(
                                "learn: proposed allowlist addition (REVIEW, never auto-applied):\n{}",
                                serde_json::to_string_pretty(&lm.propose())?
                            );
                        }
                        let msg = e.to_string();
                        if msg.starts_with("paused") {
                            // Approval pause: documented as exit 3 (same as
                            // `fetch`), so operator scripts can distinguish
                            // "needs a human" from a policy denial. The
                            // message is already "paused: approval required
                            // …" — print it verbatim.
                            eprintln!("{msg}");
                            // exit() skips destructors: tear the session down first (I7).
                            sup.teardown();
                            std::process::exit(3);
                        }
                        eprintln!("denied: {msg}");
                        // exit() skips destructors: tear the session down first (I7).
                        sup.teardown();
                        std::process::exit(2);
                    }
                }
            }
            McpOp::Servers { op } => match op {
                McpServerOp::Register {
                    name,
                    command,
                    policy,
                } => {
                    // Validate the server command against the policy
                    let text = std::fs::read_to_string(&policy)
                        .with_context(|| format!("read policy from {}", policy.display()))?;
                    let pol = toolcage_policy::load_yaml(&text)?;
                    let argv: Vec<String> = command
                        .to_string_lossy()
                        .split_whitespace()
                        .map(|s| s.to_string())
                        .collect();
                    toolcage_mcp::check_server_cmd_with_policy(&pol, &argv)
                        .with_context(|| "server command validation failed".to_string())?;

                    // Register the server
                    let mut registry = toolcage_mcp::ServerRegistry::load(None)?;
                    let entry = toolcage_mcp::ServerEntry {
                        name: name.clone(),
                        command: argv,
                        policy_path: policy,
                    };
                    registry.register(entry)?;
                    println!("MCP server '{}' registered successfully", name);
                }
                McpServerOp::List => {
                    let registry = toolcage_mcp::ServerRegistry::load(None)?;
                    let servers = registry.list();
                    if servers.is_empty() {
                        println!("No MCP servers registered");
                    } else {
                        println!("Registered MCP servers:");
                        for s in servers {
                            println!("  {} -> {}", s.name, s.command.join(" "));
                            println!("    Policy: {}", s.policy_path.display());
                        }
                    }
                }
                McpServerOp::Check { command, policy } => {
                    let text = std::fs::read_to_string(&policy)
                        .with_context(|| format!("read policy from {}", policy.display()))?;
                    let pol = toolcage_policy::load_yaml(&text)?;
                    let argv: Vec<String> = command
                        .to_string_lossy()
                        .split_whitespace()
                        .map(|s| s.to_string())
                        .collect();
                    match toolcage_mcp::check_server_cmd_with_policy(&pol, &argv) {
                        Ok(()) => println!("MCP server '{}' is valid", command.display()),
                        Err(e) => {
                            eprintln!("MCP server '{}' is invalid: {e}", command.display());
                            std::process::exit(2);
                        }
                    }
                }
            },
        },
        Cmd::Approval { op } => match op {
            ApprovalOp::List { queue_path } => {
                let queue_path = queue_path.ok_or_else(|| {
                    anyhow::anyhow!("--queue-path is required (e.g. <audit>.approval-queue.json)")
                })?;
                let queue = toolcage_approval::Queue::load(&queue_path)?;
                let pending = queue.list_pending();
                if pending.is_empty() {
                    println!("No pending approval requests");
                } else {
                    println!("Pending approval requests:");
                    for p in pending {
                        println!(
                            "  {}: action={} host={:?} method={:?} created_at={}",
                            p.id, p.action, p.host, p.method, p.created_at
                        );
                    }
                }
            }
            ApprovalOp::Approve { id, queue_path } => {
                let queue_path = queue_path.ok_or_else(|| {
                    anyhow::anyhow!("--queue-path is required (e.g. <audit>.approval-queue.json)")
                })?;
                let mut queue = toolcage_approval::Queue::load(&queue_path)?;
                if queue.decide(&id, toolcage_approval::Verdict::Approve) {
                    queue.save(&queue_path)?;
                    println!("Approved request {}", id);
                } else {
                    eprintln!("Request {} not found or already decided", id);
                    std::process::exit(2);
                }
            }
            ApprovalOp::Deny { id, queue_path } => {
                let queue_path = queue_path.ok_or_else(|| {
                    anyhow::anyhow!("--queue-path is required (e.g. <audit>.approval-queue.json)")
                })?;
                let mut queue = toolcage_approval::Queue::load(&queue_path)?;
                if queue.decide(&id, toolcage_approval::Verdict::Deny) {
                    queue.save(&queue_path)?;
                    println!("Denied request {}", id);
                } else {
                    eprintln!("Request {} not found or already decided", id);
                    std::process::exit(2);
                }
            }
        },
        Cmd::Demo { dir } => {
            demo::run_demo(&dir)?;
        }
        Cmd::Doctor { json } => {
            let p = toolcage_backend_ns::NsBackend::probe();
            let gv = toolcage_backend_gv::GvBackend::probe();
            let kvm = std::path::Path::new("/dev/kvm").exists();

            if json {
                let output = serde_json::json!({
                    "namespaces": p.namespaces,
                    "cgroup2": p.cgroup2,
                    "landlock_abi": p.landlock_abi,
                    "seccomp": p.seccomp,
                    "kvm": kvm,
                    "runsc_present": gv.runsc_present,
                    "runsc_version": gv.runsc_version,
                });
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!(
                    "namespaces={} cgroup2={} landlock_abi={} seccomp={}",
                    p.namespaces, p.cgroup2, p.landlock_abi, p.seccomp
                );
                println!("kvm={}", kvm);
                println!("runsc={} version={:?}", gv.runsc_present, gv.runsc_version);
                let st = std::process::Command::new("bash")
                    .arg(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../../scripts/doctor.sh"
                    ))
                    .status();
                if st.is_err() {
                    println!("(shell-half doctor.sh not found at the build tree; native probes above are the report)");
                }
            }
        }
        Cmd::Panic { audit, reason } => {
            let head = toolcage_supervisor::panic_freeze(&audit, &reason)?;
            println!("frozen head {head}; taint file written; clear it out-of-band");
        }
        Cmd::Audit { op } => match op {
            Audit::Verify { log, pubkey, index } => {
                if let Some(idx) = index {
                    // Verify Merkle inclusion proof for specific event index
                    let (_n, _head) = if let Some(pkf) = pubkey {
                        let pk = parse_hex32(&std::fs::read_to_string(&pkf)?)?;
                        toolcage_audit::verify_with_pubkey(&log, Some(&pk))?
                    } else {
                        toolcage_audit::verify(&log)?
                    };
                    // Load the Merkle tree and verify inclusion proof against its root
                    let (proof, merkle_root) =
                        toolcage_audit::get_inclusion_proof_with_root(&log, idx)?;
                    if proof.verify(&merkle_root) {
                        println!("ok: inclusion proof verified for event {idx}");
                        println!("  leaf_index: {}", proof.leaf_index);
                        println!("  leaf_hash: {}", proof.leaf_hash);
                        println!("  root_hash: {merkle_root}");
                        println!("  siblings: {}", proof.siblings.len());
                    } else {
                        eprintln!("FAIL: inclusion proof verification failed for event {idx}");
                        std::process::exit(2);
                    }
                } else {
                    // Original verify behavior
                    if let Some(pkf) = pubkey {
                        // REVIEW: pinned-pubkey mode — chain + every sibling
                        // checkpoint must verify, or this fails (no silent skip).
                        let pk = parse_hex32(&std::fs::read_to_string(&pkf)?)?;
                        let (n, head) = toolcage_audit::verify_with_pubkey(&log, Some(&pk))?;
                        println!("ok: {n} events, head {head} (checkpoints verified)");
                    } else {
                        let (n, head) = toolcage_audit::verify(&log)?;
                        println!("ok: {n} events, head {head}");
                    }
                }
            }
            Audit::Checkpoint { log, key_hex } => {
                let sk = parse_hex32(&std::fs::read_to_string(&key_hex)?)?;
                let (n, head) = toolcage_audit::verify(&log)?;
                let t = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .to_string();
                let cp = toolcage_audit::sign_checkpoint(n, &head, &t, &sk)?;
                let checkpoint_name = format!("{}.checkpoint.{}", log.display(), n);
                let dest = std::path::Path::new(&checkpoint_name);
                // REVIEW: key file stays host-side; checkpoint (sig+pubkey) is
                // public. Never commit *-secret.hex.
                write_public(dest, serde_json::to_string_pretty(&cp)?.as_bytes())?;
                println!("checkpoint seq={n} -> {}", dest.display());
            }
            Audit::Keygen { out_prefix } => {
                // REVIEW fix: never fs::read() /dev/urandom (infinite stream —
                // it blocks forever and balloons RAM). Read exactly 32 bytes.
                use std::io::Read;
                let mut rnd = std::fs::File::open("/dev/urandom")?;
                let mut skb = [0u8; 32];
                rnd.read_exact(&mut skb)?;
                let sk_hex = hex_encode(&skb);
                let sk = skb;
                // REVIEW: pubkey derived locally; secret never leaves host.
                let cp = toolcage_audit::sign_checkpoint(0, "GENESIS", "0", &sk)?;
                // Append instead of with_extension: out/a.v1 and out/a.v2 must
                // get distinct key files, not both collapse to out/a.*.hex.
                let secret_name = format!("{}.secret.hex", out_prefix.display());
                let pubkey_name = format!("{}.pub.hex", out_prefix.display());
                let secret = std::path::Path::new(&secret_name);
                let pubkey = std::path::Path::new(&pubkey_name);
                write_secret(secret, sk_hex.as_bytes())?;
                write_public(pubkey, cp.pubkey_hex.as_bytes())?;
                println!("wrote {} + {}", secret.display(), pubkey.display());
            }
            Audit::Events {
                log,
                limit,
                session,
                action,
                decision,
            } => {
                use std::io::BufRead;
                let f = std::fs::File::open(&log)
                    .with_context(|| format!("read audit log {}", log.display()))?;
                let mut rows: Vec<toolcage_audit::Event> = Vec::new();
                for line in std::io::BufReader::new(f).lines() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let e: toolcage_audit::Event = match serde_json::from_str(&line) {
                        Ok(e) => e,
                        Err(_) => continue, // skip malformed lines
                    };
                    if let Some(s) = &session {
                        if e.session != *s {
                            continue;
                        }
                    }
                    if let Some(a) = &action {
                        if e.action != *a {
                            continue;
                        }
                    }
                    if let Some(d) = &decision {
                        if e.decision != *d {
                            continue;
                        }
                    }
                    rows.push(e);
                }
                // Newest first.
                rows.reverse();
                rows.truncate(limit);
                let header = format!(
                    "{:<6} {:<20} {:<16} {:<10} {:<10} {:<30} {}",
                    "SEQ", "TS_WALL", "SESSION", "DECISION", "ACTOR", "ACTION", "RESULT"
                );
                println!("{header}");
                for e in &rows {
                    println!(
                        "{:<6} {:<20} {:<16} {:<10} {:<10} {:<30} {}",
                        e.seq, e.ts_wall, e.session, e.decision, e.actor, e.action, e.result
                    );
                }
                if rows.is_empty() {
                    println!("(no events)");
                }
            }
            Audit::Export {
                log,
                out,
                format,
                session,
                action,
                decision,
            } => {
                use std::io::BufRead;
                let f = std::fs::File::open(&log)
                    .with_context(|| format!("read audit log {}", log.display()))?;
                let mut rows: Vec<toolcage_audit::Event> = Vec::new();
                for line in std::io::BufReader::new(f).lines() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let e: toolcage_audit::Event = match serde_json::from_str(&line) {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    if let Some(s) = &session {
                        if e.session != *s {
                            continue;
                        }
                    }
                    if let Some(a) = &action {
                        if e.action != *a {
                            continue;
                        }
                    }
                    if let Some(d) = &decision {
                        if e.decision != *d {
                            continue;
                        }
                    }
                    rows.push(e);
                }
                rows.reverse();
                match format.as_str() {
                    "json" => {
                        let json = serde_json::to_string_pretty(&rows)?;
                        std::fs::write(&out, json)?;
                        println!("exported {} events to {} (JSON)", rows.len(), out.display());
                    }
                    "csv" => {
                        use std::io::Write;
                        let mut w = std::fs::File::create(&out)?;
                        writeln!(w, "seq,ts_wall,session,decision,actor,action,result,rule_ids,request_hash,bytes")?;
                        for e in &rows {
                            writeln!(
                                w,
                                "{},{},{},{},{},{},{},{},{},{}",
                                e.seq,
                                e.ts_wall,
                                e.session,
                                e.decision,
                                e.actor,
                                e.action,
                                e.result,
                                e.rule_ids.join(";"),
                                e.request_hash,
                                e.bytes
                            )?;
                        }
                        println!("exported {} events to {} (CSV)", rows.len(), out.display());
                    }
                    _ => {
                        use std::io::Write;
                        let mut w = std::fs::File::create(&out)?;
                        for e in &rows {
                            writeln!(w, "{}", serde_json::to_string(e)?)?;
                        }
                        println!(
                            "exported {} events to {} (JSONL)",
                            rows.len(),
                            out.display()
                        );
                    }
                }
            }
            Audit::Stats { log } => {
                use std::io::BufRead;
                let f = std::fs::File::open(&log)
                    .with_context(|| format!("read audit log {}", log.display()))?;
                let mut total = 0usize;
                let mut by_decision = std::collections::HashMap::new();
                let mut by_action = std::collections::HashMap::new();
                let mut by_session = std::collections::HashMap::new();
                let mut total_bytes = 0u64;
                let mut first_ts = None;
                let mut last_ts = None;
                for line in std::io::BufReader::new(f).lines() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let e: toolcage_audit::Event = match serde_json::from_str(&line) {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    total += 1;
                    *by_decision.entry(e.decision.clone()).or_insert(0) += 1;
                    *by_action.entry(e.action.clone()).or_insert(0) += 1;
                    *by_session.entry(e.session.clone()).or_insert(0) += 1;
                    total_bytes += e.bytes;
                    if first_ts.is_none() || e.ts_wall < *first_ts.as_ref().unwrap() {
                        first_ts = Some(e.ts_wall.clone());
                    }
                    if last_ts.is_none() || e.ts_wall > *last_ts.as_ref().unwrap() {
                        last_ts = Some(e.ts_wall.clone());
                    }
                }
                println!("Audit log statistics for {}", log.display());
                println!("  Total events: {}", total);
                println!("  Total bytes recorded: {}", total_bytes);
                println!(
                    "  Time range: {} to {}",
                    first_ts.unwrap_or_default(),
                    last_ts.unwrap_or_default()
                );
                println!();
                println!("By decision:");
                for (k, v) in &by_decision {
                    println!("  {}: {}", k, v);
                }
                println!();
                println!("By action:");
                for (k, v) in &by_action {
                    println!("  {}: {}", k, v);
                }
                println!();
                println!("By session (top 10):");
                let mut sessions: Vec<_> = by_session.iter().collect();
                sessions.sort_by_key(|(_, v)| std::cmp::Reverse(*v));
                for (k, v) in sessions.iter().take(10) {
                    println!("  {}: {}", k, v);
                }
            }
            Audit::Tail {
                log,
                lines,
                follow,
                session,
                action,
                decision,
                since,
                until,
                color,
                raw,
            } => {
                use std::io::{BufRead, BufReader, Seek};

                // Raw mode: just output raw JSON lines without parsing/filtering
                if raw {
                    let f = std::fs::File::open(&log)
                        .with_context(|| format!("read audit log {}", log.display()))?;
                    let mut raw_lines: Vec<String> = Vec::new();
                    for line in BufReader::new(f).lines() {
                        let line = line?;
                        if line.trim().is_empty() {
                            continue;
                        }
                        raw_lines.push(line);
                    }
                    let start = raw_lines.len().saturating_sub(lines);
                    for line in &raw_lines[start..] {
                        println!("{}", line);
                    }
                    if follow {
                        let mut pos = std::fs::metadata(&log)?.len();
                        loop {
                            std::thread::sleep(std::time::Duration::from_millis(500));
                            let metadata = std::fs::metadata(&log)?;
                            if metadata.len() > pos {
                                let mut file = std::fs::File::open(&log)?;
                                file.seek(std::io::SeekFrom::Start(pos))?;
                                let mut reader = BufReader::new(file);
                                let mut line = String::new();
                                loop {
                                    line.clear();
                                    let n = reader.read_line(&mut line)?;
                                    if n == 0 {
                                        break;
                                    }
                                    pos += n as u64;
                                    let trimmed = line.trim_end();
                                    if !trimmed.is_empty() {
                                        println!("{}", trimmed);
                                    }
                                }
                            }
                        }
                    }
                    return Ok(());
                }

                // Colorize output based on decision
                let colorize = |line: &str, event: &toolcage_audit::Event| -> String {
                    if !color {
                        return line.to_string();
                    }
                    match event.decision.as_str() {
                        "allow" => format!("\x1b[32m{}\x1b[0m", line), // green
                        "deny" => format!("\x1b[31m{}\x1b[0m", line),  // red
                        "pause" => format!("\x1b[33m{}\x1b[0m", line), // yellow
                        "error" => format!("\x1b[35m{}\x1b[0m", line), // magenta
                        _ => line.to_string(),
                    }
                };

                // Parse timestamp filters
                fn parse_ts(s: &str) -> anyhow::Result<i64> {
                    // Try RFC3339 first
                    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
                        return Ok(dt.timestamp());
                    }
                    // Try UNIX epoch
                    if let Ok(ts) = s.parse::<i64>() {
                        return Ok(ts);
                    }
                    anyhow::bail!(
                        "invalid timestamp format (use RFC3339 or UNIX epoch): {}",
                        s
                    );
                }

                let since_ts = since.as_ref().map(|s| parse_ts(s)).transpose()?;
                let until_ts = until.as_ref().map(|s| parse_ts(s)).transpose()?;

                // Parse comma-separated filter values
                let sessions: Vec<String> = session
                    .as_ref()
                    .map(|s| s.split(',').map(|v| v.trim().to_string()).collect())
                    .unwrap_or_default();
                let actions: Vec<String> = action
                    .as_ref()
                    .map(|s| s.split(',').map(|v| v.trim().to_string()).collect())
                    .unwrap_or_default();
                let decisions: Vec<String> = decision
                    .as_ref()
                    .map(|s| s.split(',').map(|v| v.trim().to_string()).collect())
                    .unwrap_or_default();

                let f = std::fs::File::open(&log)
                    .with_context(|| format!("read audit log {}", log.display()))?;
                let mut lines_vec: Vec<String> = Vec::new();
                for line in BufReader::new(f).lines() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    lines_vec.push(line);
                }
                // Show last N lines (with timestamp filtering)
                let start = lines_vec.len().saturating_sub(lines);
                for line in lines_vec[start..].iter() {
                    let event_opt = serde_json::from_str::<toolcage_audit::Event>(line).ok();
                    if let Some(ref event) = event_opt {
                        let ts = parse_ts(&event.ts_wall).unwrap_or(0);
                        if since_ts.is_some_and(|s| ts < s) || until_ts.is_some_and(|u| ts > u) {
                            continue;
                        }
                        if !sessions.is_empty() && !sessions.contains(&event.session) {
                            continue;
                        }
                        if !actions.is_empty() && !actions.contains(&event.action) {
                            continue;
                        }
                        if !decisions.is_empty() && !decisions.contains(&event.decision) {
                            continue;
                        }
                    }
                    let colored = event_opt
                        .as_ref()
                        .map(|e| colorize(line, e))
                        .unwrap_or_else(|| line.to_string());
                    println!("{}", colored);
                }
                if follow {
                    // Follow the file as it grows (like tail -f)
                    let mut pos = std::fs::metadata(&log)?.len();
                    loop {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        let metadata = std::fs::metadata(&log)?;
                        if metadata.len() > pos {
                            let mut file = std::fs::File::open(&log)?;
                            file.seek(std::io::SeekFrom::Start(pos))?;
                            let mut reader = BufReader::new(file);
                            let mut line = String::new();
                            loop {
                                line.clear();
                                let n = reader.read_line(&mut line)?;
                                if n == 0 {
                                    break;
                                }
                                pos += n as u64;
                                let trimmed = line.trim_end();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                // Parse once for filtering
                                let e: Result<toolcage_audit::Event, _> =
                                    serde_json::from_str(trimmed);
                                let mut pass = true;
                                if let Ok(ref event) = e {
                                    if !sessions.is_empty() && !sessions.contains(&event.session) {
                                        pass = false;
                                    }
                                    if pass
                                        && !actions.is_empty()
                                        && !actions.contains(&event.action)
                                    {
                                        pass = false;
                                    }
                                    if pass
                                        && !decisions.is_empty()
                                        && !decisions.contains(&event.decision)
                                    {
                                        pass = false;
                                    }
                                    // Timestamp filtering
                                    if pass {
                                        let ts = parse_ts(&event.ts_wall).unwrap_or(0);
                                        if since_ts.is_some_and(|s| ts < s)
                                            || until_ts.is_some_and(|u| ts > u)
                                        {
                                            pass = false;
                                        }
                                    }
                                } else if !sessions.is_empty()
                                    || !actions.is_empty()
                                    || !decisions.is_empty()
                                    || since_ts.is_some()
                                    || until_ts.is_some()
                                {
                                    pass = false;
                                }
                                if pass {
                                    let colored = e
                                        .as_ref()
                                        .ok()
                                        .map(|ev| colorize(trimmed, ev))
                                        .unwrap_or_else(|| trimmed.to_string());
                                    println!("{}", colored);
                                }
                            }
                        }
                    }
                }
            }
        },
        Cmd::Completion { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "toolcage",
                &mut std::io::stdout(),
            );
        }
    }
    Ok(())
}
