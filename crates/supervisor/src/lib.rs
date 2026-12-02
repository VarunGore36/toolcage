//! Supervisor v0: policy check -> audit intent -> exec argv -> audit outcome.
//!
//! REVIEW:
//! - Order is the security property: check (policy AND token) -> append intent
//!   -> spawn -> append outcome. Reordering (spawn before intent log) breaks I4.
//! - env_clear: child gets PATH only. Any new .env() passthrough must be
//!   allowlisted and reviewed — secrets in parent env must never reach guest (I2).
//! - argv hashed (SHA256 with length prefixes), never logged raw: argv can
//!   carry secrets and prompt-injected strings. Length-prefix avoids
//!   concatenation ambiguity ("ab"+"c" vs "a"+"bc").
//! - Fail-closed exec: every tier runs through the wired backend. A missing
//!   backend is a DENIAL (rule `isolation:unavailable`), never a silent host
//!   spawn — Tier2 must not quietly degrade to zero isolation. The only
//!   unconfined path is the explicit `allow_unisolated` operator opt-in, and it
//!   is marked `isolation:unisolated` in the audit outcome so the log never
//!   shows an unconfined run as a sandboxed one.
//! - Output cap streaming + overrun kill: stdout/stderr use `Read::take(cap)`
//!   into a bounded buffer followed by a capped drain (`OVERRUN_KILL_BYTES`) that
//!   SIGKILLs the workload process group (`killpg`) on runaway flood overrun;
//!   truncation flag is logged in the audit outcome.
//! - Wall-clock timeout & process-group reap: exec enforces a wall-clock deadline
//!   and reaps the whole workload process group (`killpg`) on timeout or child exit,
//!   preventing background grandchildren from outliving the execution.
//! - fetch_via_proxy: token deny and approval pause are audited as their own
//!   events (token:deny / approval:required). approved=false + gated policy
//!   returns need_approval (CLI exit 3), never proceeds. Timeout = deny.
//! - panic_freeze: appends deny-all + writes .tainted sibling. Caller must stop
//!   sessions and close proxy first; taint clears only out-of-band.
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use toolcage_approval::{Queue, Verdict};
use toolcage_audit::{Event, Writer};
use toolcage_backend::{Backend, Tier};
use toolcage_policy::{Decision, Policy, Request};

#[cfg(feature = "cedar")]
use toolcage_policy::CedarEngine;

pub struct Supervisor {
    pub policy: Policy,
    pub audit_path: PathBuf,
    pub session: String,
    pub tier: Tier,
    pub backend: Option<Box<dyn Backend>>,
    /// Explicit operator opt-in to run unconfined (CLI `--unsafe-no-isolation`).
    /// The ONLY route to a host spawn: with `backend: None` and this flag false,
    /// `exec` denies (`isolation:unavailable`) instead of falling back.
    pub allow_unisolated: bool,
    /// Host key for capability-token tags (I3). Tokens presented without a
    /// verifiable key are denied — fail closed, never "unverified but allowed".
    pub cap_key: Option<toolcage_capability::Key>,
    /// The rev_id of the token in scope for this supervisor's exec events.
    /// Empty = no token presented. (SUP-2: exec events hardcoded "root" —
    /// a lie when the call carried a delegated token or nothing at all.)
    pub token_rev_id: String,
    /// Optional Cedar policy engine for fine-grained authorization.
    #[cfg(feature = "cedar")]
    pub cedar_engine: Option<CedarEngine>,
    /// Approval queue for out-of-band decisions on gated actions.
    pub approval_queue: Queue,
    /// Path to the approval queue persistence file.
    pub approval_queue_path: Option<PathBuf>,
    /// Optional path to the policy file for hot-reload support.
    pub policy_path: Option<PathBuf>,
    /// Whether to enable hot-reload of the policy file.
    pub hot_reload: bool,
    /// Background policy file watcher for hot-reload.
    #[cfg(feature = "hot-reload")]
    pub policy_watcher: Option<PolicyWatcher>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            audit_path: PathBuf::new(),
            session: String::new(),
            tier: Tier::Tier0,
            backend: None,
            allow_unisolated: false,
            cap_key: None,
            token_rev_id: String::default(),
            #[cfg(feature = "cedar")]
            cedar_engine: None,
            approval_queue: Queue::default(),
            approval_queue_path: None,
            policy_path: None,
            hot_reload: false,
            #[cfg(feature = "hot-reload")]
            policy_watcher: None,
        }
    }
}

/// Session teardown on every exit path (I7): early returns and `?` errors
/// used to skip the caller's explicit `destroy`, leaving session state behind.
impl Drop for Supervisor {
    fn drop(&mut self) {
        self.teardown();
    }
}

pub struct ExecOutcome {
    pub allowed: bool,
    pub rule_ids: Vec<String>,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn now_wall() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    format!("{t}")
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

fn hash_argv(argv: &[String]) -> String {
    let mut h = Sha256::new();
    for a in argv {
        // Length prefix as u64 (big-endian) so distinct argv can't collide by
        // wrapping mod 256 (the old as u8 did). The trailing NUL still
        // disambiguates for NUL-free args, and the prefix is the only
        // discriminator when args contain NUL.
        h.update((a.len() as u64).to_be_bytes());
        h.update(a.as_bytes());
        h.update([0u8]);
    }
    hex_encode(&h.finalize())
}

/// Upper-bound estimate of the HTTP request bytes we are about to send to the
/// upstream. Over-estimates on purpose (fail-closed): better to deny a valid
/// request than to let a credential-bearing request leave when over budget.
fn request_size_estimate(method: &str, path: &str, headers: &[(String, String)]) -> u64 {
    let mut n = method.len() + path.len() + 96; // request line + CRLFs + framing
    for (k, v) in headers {
        n += k.len() + 2 + v.len() + 2; // "k: v\r\n"
    }
    (n + 256) as u64 // safety margin
}

/// Maximum bytes drained past `cap` before a runaway writer is treated as an
/// unbounded flood (e.g. `yes`, `/dev/zero` fork-bomb) and its process group
/// is SIGKILLed immediately rather than spinning until `timeout_secs`.
const OVERRUN_KILL_BYTES: usize = 16 * 1024 * 1024;

/// Read `r` with `Read::take(cap)`, keeping at most `cap` bytes in memory,
/// then drain up to `OVERRUN_KILL_BYTES` before killing `pgid` on overrun.
///
/// Finite over-cap writers (below `OVERRUN_KILL_BYTES`) are drained to EOF so
/// dropping the reader early does not SIGPIPE them and corrupt their exit code;
/// runaway flooders are killed via `killpg(pgid, SIGKILL)` once they exceed the
/// drain ceiling. Read errors retry on `EINTR`.
fn read_capped_drain(mut r: impl std::io::Read, cap: usize, pgid: Option<i32>) -> (Vec<u8>, bool) {
    use std::io::Read;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut limited = r.by_ref().take(cap as u64);
    let mut tmp = [0u8; 8192];
    loop {
        match limited.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return (buf, false),
        }
    }
    if buf.len() < cap {
        return (buf, false);
    }
    let mut truncated = false;
    let mut drained: usize = 0;
    loop {
        match r.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                truncated = true;
                drained = drained.saturating_add(n);
                if drained >= OVERRUN_KILL_BYTES {
                    if let Some(pg) = pgid {
                        if pg > 0 {
                            unsafe { libc::killpg(pg, libc::SIGKILL) };
                        }
                    }
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

/// SIGKILL a workload's whole process group and reap the direct child.
///
/// The unconfined spawn is process_group(0)'d, so the child leads a group
/// that every process it forks shares: killing the group is what makes the
/// timeout a bound on the WORKLOAD, not just on the direct child (a forked
/// grandchild used to outlive the timeout and keep running on the host).
fn kill_process_group(child: &mut std::process::Child) {
    let pid = child.id() as i32;
    unsafe { libc::killpg(pid, libc::SIGKILL) };
    let _ = child.kill();
    let _ = child.wait();
}

impl Supervisor {
    /// Create a new Supervisor instance, optionally starting the policy watcher.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        policy: Policy,
        audit_path: PathBuf,
        session: String,
        tier: Tier,
        backend: Option<Box<dyn Backend>>,
        allow_unisolated: bool,
        cap_key: Option<toolcage_capability::Key>,
        token_rev_id: String,
        #[cfg(feature = "cedar")] cedar_engine: Option<CedarEngine>,
        approval_queue: Queue,
        approval_queue_path: Option<PathBuf>,
        policy_path: Option<PathBuf>,
        hot_reload: bool,
    ) -> anyhow::Result<Self> {
        #[cfg_attr(not(feature = "hot-reload"), allow(unused_mut))]
        let mut sup = Self {
            policy,
            audit_path,
            session,
            tier,
            backend,
            allow_unisolated,
            cap_key,
            token_rev_id,
            #[cfg(feature = "cedar")]
            cedar_engine,
            approval_queue,
            approval_queue_path,
            policy_path: policy_path.clone(),
            hot_reload,
            #[cfg(feature = "hot-reload")]
            policy_watcher: None,
        };

        // Start policy watcher if hot reload is enabled and policy path is provided
        #[cfg(feature = "hot-reload")]
        if hot_reload && policy_path.is_some() {
            let watcher = sup.start_policy_watcher()?;
            sup.policy_watcher = Some(watcher);
        }

        Ok(sup)
    }

    /// Destroy the backend session (I7). Idempotent: the backend is taken, so
    /// a second call (or the Drop below) is a no-op. Call it explicitly before
    /// `std::process::exit`, which skips destructors.
    pub fn teardown(&mut self) {
        if let Some(mut b) = self.backend.take() {
            let _ = b.destroy(&self.session);
        }
    }

    /// Save the approval queue to disk if a path is configured.
    pub fn save_approval_queue(&self) -> anyhow::Result<()> {
        if let Some(path) = &self.approval_queue_path {
            self.approval_queue.save(path)?;
        }
        Ok(())
    }

    /// Load the approval queue from disk if a path is configured.
    pub fn load_approval_queue(&mut self) -> anyhow::Result<()> {
        if let Some(path) = &self.approval_queue_path {
            self.approval_queue = Queue::load(path)?;
        }
        Ok(())
    }

    /// Sweep expired approval requests (timeout = deny).
    /// Returns the IDs of requests that were timed out.
    pub fn sweep_approval_queue(&mut self, timeout_secs: u64) -> Vec<String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let expired = self.approval_queue.sweep_expired(now, timeout_secs);
        // Save the queue after sweeping
        if let Some(path) = &self.approval_queue_path {
            let _ = self.approval_queue.save(path);
        }
        expired
    }

    /// Approve a pending approval request by ID.
    pub fn approve_request(&mut self, id: &str) -> bool {
        let result = self.approval_queue.decide(id, Verdict::Approve);
        if result {
            if let Some(path) = &self.approval_queue_path {
                let _ = self.approval_queue.save(path);
            }
        }
        result
    }

    /// Deny a pending approval request by ID.
    pub fn deny_request(&mut self, id: &str) -> bool {
        let result = self.approval_queue.decide(id, Verdict::Deny);
        if result {
            if let Some(path) = &self.approval_queue_path {
                let _ = self.approval_queue.save(path);
            }
        }
        result
    }

    /// List all pending approval requests.
    pub fn list_pending_approvals(&self) -> Vec<&toolcage_approval::Pending> {
        self.approval_queue.list_pending()
    }

    /// Reload the policy from disk if a policy path is configured.
    /// Returns true if the policy was reloaded, false otherwise.
    pub fn reload_policy(&mut self) -> anyhow::Result<bool> {
        if let Some(path) = &self.policy_path {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("read policy from {}", path.display()))?;
            let new_policy = toolcage_policy::load_yaml(&text)
                .context(format!("parse policy from {}", path.display()))?;
            self.policy = new_policy;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Start a background task that watches the policy file for changes and reloads it.
    /// Returns a handle that can be used to stop the watcher.
    #[cfg(feature = "hot-reload")]
    pub fn start_policy_watcher(&self) -> anyhow::Result<PolicyWatcher> {
        use notify::{EventKind, RecommendedWatcher, Watcher};
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let path = self
            .policy_path
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no policy path configured"))?;

        let (tx, rx) = channel();
        let mut watcher = RecommendedWatcher::new(
            move |res: Result<notify::Event, notify::Error>| {
                if let Ok(event) = res {
                    if matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                        let _ = tx.send(());
                    }
                }
            },
            notify::Config::default().with_poll_interval(Duration::from_secs(1)),
        )?;

        watcher.watch(&path, notify::RecursiveMode::NonRecursive)?;

        Ok(PolicyWatcher { watcher, rx })
    }

    pub fn check(&self, req: &Request) -> Decision {
        #[cfg(feature = "cedar")]
        {
            if let Some(cedar_engine) = &self.cedar_engine {
                if let Ok(cedar_decision) = cedar_engine.authorize(req) {
                    // If Cedar explicitly denies, deny
                    if !cedar_decision.allow {
                        return cedar_decision;
                    }
                    // If Cedar allows, still check the base policy
                    // (defense in depth: both must allow)
                }
            }
        }
        toolcage_policy::decide(&self.policy, req)
    }

    /// Egress byte bound for one destination bucket: the policy limit,
    /// narrowed by the presenting token's `budget_bytes`. 0 on either side
    /// means "no bound from this source" — deliberate (an unset policy
    /// section must not clamp every destination to zero), and covered by the
    /// OTHER axes: a request still needs a policy net allowlist match, a
    /// verifiable token when a key is armed, and the per-request check below.
    /// SUP-5: this is the contract, not an accident — a policy that wants a
    /// hard byte ceiling must state one; omitting `limits.egress_bytes`
    /// delegates the bound to the token budget axis alone.
    fn egress_byte_cap(&self, token: Option<&toolcage_capability::Token>) -> u64 {
        let policy_cap = match self.policy.limits.egress_bytes {
            0 => u64::MAX,
            n => n,
        };
        match token.map(|t| t.rights.budget_bytes).unwrap_or(0) {
            0 => policy_cap,
            tb => policy_cap.min(tb),
        }
    }

    /// Run argv array (no shell). Logs intent before spawn (I4) and outcome after.
    /// Streaming 1 MiB cap per stream + 30 s wall-clock kill (whole child).
    pub fn exec(&mut self, argv: &[String]) -> anyhow::Result<ExecOutcome> {
        self.exec_limits(argv, 30, 1024 * 1024)
    }

    /// Bounded exec: timeout_secs wall clock, cap_bytes per stream.
    /// Kill on timeout (fail-closed); truncation flagged in audit outcome.
    pub fn exec_limits(
        &mut self,
        argv: &[String],
        timeout_secs: u64,
        cap: usize,
    ) -> anyhow::Result<ExecOutcome> {
        // Check for policy reload if hot-reload is enabled
        #[cfg(feature = "hot-reload")]
        if self.policy_watcher.is_some() {
            let reloaded = {
                let mut watcher = self.policy_watcher.take().unwrap();
                let result = watcher.check_and_reload(self);
                self.policy_watcher = Some(watcher);
                result
            };
            let _ = reloaded;
        }

        anyhow::ensure!(!argv.is_empty(), "empty argv");
        let req = Request {
            action: "proc.exec".into(),
            host: None,
            method: None,
            path: None,
            fs_path: None,
            argv: Some(argv.to_vec()),
        };
        let d = self.check(&req);
        let mut w = Writer::open(&self.audit_path)?;
        let argv_hash = hash_argv(argv);
        // Write-ahead intent: store argv hash, never raw argv (secrets stay out of log).
        w.append(Event {
            seq: 0,
            ts_wall: now_wall(),
            session: self.session.clone(),
            actor: "agent".into(),
            action: "proc.exec".into(),
            request_hash: argv_hash.clone(),
            decision: if d.allow { "allow" } else { "deny" }.into(),
            rule_ids: d.rule_ids.clone(),
            token_rev_id: self.token_rev_id.clone(),
            result: "intent".into(),
            bytes: 0,
            claimed_by: "host".into(),
            prev_hash: String::default(),
            hash: String::default(),
        })?;
        if !d.allow {
            return Ok(ExecOutcome {
                allowed: false,
                rule_ids: d.rule_ids,
                exit_code: None,
                stdout: vec![],
                stderr: vec![],
            });
        }
        // Approval gate for proc.exec (if policy requires it)
        let needs_exec_approval = self.policy.needs_approval("proc.exec", None, None);
        if needs_exec_approval {
            let approval_id = self.approval_queue.request("proc.exec", None, None);

            if let Some(approved_result) = self.approval_queue.resolve(&approval_id) {
                if !approved_result {
                    // Previously denied
                    w.append(Event {
                        seq: 0,
                        ts_wall: now_wall(),
                        session: self.session.clone(),
                        actor: "supervisor".into(),
                        action: "proc.exec".into(),
                        request_hash: argv_hash.clone(),
                        decision: "deny".into(),
                        rule_ids: vec!["approval:denied".into()],
                        token_rev_id: self.token_rev_id.clone(),
                        result: "approval-denied".into(),
                        bytes: 0,
                        claimed_by: "host".into(),
                        prev_hash: String::default(),
                        hash: String::default(),
                    })?;
                    return Ok(ExecOutcome {
                        allowed: false,
                        rule_ids: vec!["approval:denied".into()],
                        exit_code: None,
                        stdout: vec![],
                        stderr: vec![],
                    });
                }
                // Previously approved - proceed
            } else {
                // Still waiting for approval
                w.append(Event {
                    seq: 0,
                    ts_wall: now_wall(),
                    session: self.session.clone(),
                    actor: "agent".into(),
                    action: "proc.exec".into(),
                    request_hash: argv_hash.clone(),
                    decision: "need_approval".into(),
                    rule_ids: vec!["approval:required".into()],
                    token_rev_id: self.token_rev_id.clone(),
                    result: "paused-for-approval".into(),
                    bytes: 0,
                    claimed_by: "host".into(),
                    prev_hash: String::default(),
                    hash: String::default(),
                })?;
                // Save the queue
                if let Some(path) = &self.approval_queue_path {
                    let _ = self.approval_queue.save(path);
                }
                return Ok(ExecOutcome {
                    allowed: false,
                    rule_ids: vec!["approval:required".into()],
                    exit_code: None,
                    stdout: vec![],
                    stderr: vec![],
                });
            }
        }
        // Isolation is mandatory (I1/I6): every tier runs through the wired
        // backend — Tier 0 = namespaces + Landlock + seccomp, Tier 1 = runsc
        // (gVisor), Tier 2 = Firecracker. No tier is special-cased here: Tier 2
        // must never quietly degrade to a host spawn.
        if let Some(backend) = self.backend.as_mut() {
            // The intent event above is already in the log: a backend error
            // must append its outcome before returning, or the log carries a
            // permanently open intent (an I4 pairing violation — verifiers
            // would read every backend failure as tampering).
            let cr = match backend.exec(&self.session, argv, timeout_secs, cap) {
                Ok(cr) => cr,
                Err(e) => {
                    w.append(Event {
                        seq: 0,
                        ts_wall: now_wall(),
                        session: self.session.clone(),
                        actor: "supervisor".into(),
                        action: "proc.exec".into(),
                        request_hash: argv_hash,
                        decision: "deny".into(),
                        rule_ids: d.rule_ids.clone(),
                        token_rev_id: self.token_rev_id.clone(),
                        result: format!("backend-error: {e:#}"),
                        bytes: 0,
                        claimed_by: "host".into(),
                        prev_hash: String::default(),
                        hash: String::default(),
                    })?;
                    return Err(e);
                }
            };
            w.append(Event {
                seq: 0,
                ts_wall: now_wall(),
                session: self.session.clone(),
                actor: "supervisor".into(),
                action: "proc.exec".into(),
                request_hash: argv_hash,
                decision: "allow".into(),
                rule_ids: d.rule_ids.clone(),
                token_rev_id: self.token_rev_id.clone(),
                result: format!("exit={:?} truncated={}", cr.exit_code, cr.truncated),
                bytes: (cr.stdout.len() + cr.stderr.len()) as u64,
                claimed_by: "host".into(),
                prev_hash: String::default(),
                hash: String::default(),
            })?;
            return Ok(ExecOutcome {
                allowed: true,
                rule_ids: d.rule_ids,
                exit_code: cr.exit_code,
                stdout: cr.stdout,
                stderr: cr.stderr,
            });
        }
        // No wired backend: fail closed and audit the denial. This is the whole
        // point of the change — a missing cage is a denial, not a fallback. The
        // `allow_unisolated` escape hatch is honored only for Tier0: Tier1/2
        // demand a real cage, and refusing beats downgrading.
        let refusal: Option<(&str, String)> = if !self.allow_unisolated {
            Some((
                "isolation:unavailable",
                "denied: no isolation backend".into(),
            ))
        } else if self.tier != Tier::Tier0 {
            Some((
                "isolation:downgrade-refused",
                format!("denied: {:?} never runs unisolated", self.tier),
            ))
        } else {
            None
        };
        if let Some((rule, why)) = refusal {
            w.append(Event {
                seq: 0,
                ts_wall: now_wall(),
                session: self.session.clone(),
                actor: "supervisor".into(),
                action: "proc.exec".into(),
                request_hash: argv_hash,
                decision: "deny".into(),
                rule_ids: vec![rule.into()],
                token_rev_id: self.token_rev_id.clone(),
                result: why,
                bytes: 0,
                claimed_by: "host".into(),
                prev_hash: String::default(),
                hash: String::default(),
            })?;
            return Ok(ExecOutcome {
                allowed: false,
                rule_ids: vec![rule.into()],
                exit_code: None,
                stdout: vec![],
                stderr: vec![],
            });
        }
        // Explicit --unsafe-no-isolation opt-in: unconfined host spawn. Marked in
        // rule_ids AND the audit outcome so the log never shows this as sandboxed.
        let mut rule_ids = d.rule_ids.clone();
        rule_ids.push("isolation:unisolated".to_string());
        // env_clear: child never inherits host secrets (I2). Keep only minimal PATH.
        // Streaming cap: keep at most `cap` bytes per stream but DRAIN to EOF,
        // so a fork-bomb writer cannot OOM the supervisor AND never sees a
        // closed pipe (an early close SIGPIPEs it and corrupts its exit code).
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;
        use std::sync::mpsc::channel;
        use std::time::Duration;
        let mut child = Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Its own process group: the timeout kill below must reach
            // everything the workload forks, not just the direct child.
            .process_group(0)
            .spawn()?;
        let child_pgid = child.id() as i32;
        let (tx_out, rx_out) = channel();
        let (tx_err, rx_err) = channel();
        let mut co = child.stdout.take();
        let mut ce = child.stderr.take();
        std::thread::spawn(move || {
            let out = match co.take() {
                Some(f) => read_capped_drain(f, cap, Some(child_pgid)),
                None => (Vec::new(), false),
            };
            let _ = tx_out.send(out);
        });
        std::thread::spawn(move || {
            let out = match ce.take() {
                Some(f) => read_capped_drain(f, cap, Some(child_pgid)),
                None => (Vec::new(), false),
            };
            let _ = tx_err.send(out);
        });
        // Wall-clock timeout: poll, kill the whole process group on expiry
        // (fail-closed). `child.kill()` alone SIGKILLs only the direct child —
        // everything it forked kept running on the host past the timeout.
        let mut timed_out = false;
        let code = {
            let mut waited = Duration::from_secs(0);
            let step = Duration::from_millis(50);
            let mut done = None;
            while waited.as_secs() < timeout_secs {
                match child.try_wait() {
                    Ok(Some(st)) => {
                        // The workload is the whole process group, not just
                        // the direct child: a background grandchild that
                        // inherited stdout/stderr would otherwise keep
                        // running on the host after the run "finished" (and
                        // hold the pipes open past the drain). While any
                        // member is alive the kernel will not hand its group
                        // id to a new process, so this targets only the
                        // workload; ESRCH (no members left) is the normal
                        // case and is ignored.
                        unsafe { libc::killpg(child.id() as i32, libc::SIGKILL) };
                        done = Some(st.code());
                        break;
                    }
                    Ok(None) => {
                        std::thread::sleep(step);
                        waited += step;
                    }
                    Err(e) => {
                        // Fail closed: a wait error must not return with the
                        // workload (and its process group) still running and
                        // nobody supervising it. `?` used to unwind here.
                        kill_process_group(&mut child);
                        return Err(e.into());
                    }
                }
            }
            match done {
                Some(c) => c,
                None => {
                    timed_out = true;
                    kill_process_group(&mut child);
                    None
                }
            }
        };
        // SUP-3: a drain that never completes (thread panicked, or a
        // grandchild survived the process-group kill and holds the pipe) is
        // OUTPUT LOSS, not empty output — it must be visible in the
        // truncation flag and the audit record, not swallowed by a default.
        let (stdout, out_trunc, out_lost) = match rx_out.recv_timeout(Duration::from_secs(5)) {
            Ok((o, t)) => (o, t, false),
            Err(_) => (Vec::new(), true, true),
        };
        let (stderr, err_trunc, err_lost) = match rx_err.recv_timeout(Duration::from_secs(5)) {
            Ok((e, t)) => (e, t, false),
            Err(_) => (Vec::new(), true, true),
        };
        let truncated = timed_out || out_trunc || err_trunc || out_lost || err_lost;
        w.append(Event {
            seq: 0,
            ts_wall: now_wall(),
            session: self.session.clone(),
            actor: "supervisor".into(),
            action: "proc.exec".into(),
            request_hash: argv_hash,
            decision: "allow".into(),
            rule_ids: rule_ids.clone(),
            token_rev_id: self.token_rev_id.clone(),
            result: format!(
                "exit={:?} truncated={} timeout={} drain_lost={}",
                code,
                truncated,
                timed_out,
                out_lost || err_lost
            ),
            bytes: (stdout.len() + stderr.len()) as u64,
            claimed_by: "host".into(),
            prev_hash: String::default(),
            hash: String::default(),
        })?;
        // Ensure caller stream flush ordering is deterministic.
        let _ = std::io::stdout().flush();
        Ok(ExecOutcome {
            allowed: true,
            rule_ids,
            exit_code: code,
            stdout,
            stderr,
        })
    }

    /// Fetch via egress proxy + broker (M2). Guest never dials or holds secrets.
    /// Dual-auth: policy AND token must allow. Approval gate pauses when required.
    /// Returns guest-safe (scrubbed) body — secret values never included.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_via_proxy(
        &mut self,
        broker: &toolcage_broker::Broker,
        budgets: &mut toolcage_proxy::Budgets,
        proxy: &mut toolcage_proxy::Proxy,
        alias_or_host: &str,
        method: &str,
        path: &str,
        token: Option<&toolcage_capability::Token>,
        revocation: &toolcage_capability::RevocationList,
        approved: bool,
    ) -> anyhow::Result<FetchOutcome> {
        // Check for policy reload if hot-reload is enabled
        #[cfg(feature = "hot-reload")]
        if self.policy_watcher.is_some() {
            let reloaded = {
                let mut watcher = self.policy_watcher.take().unwrap();
                let result = watcher.check_and_reload(self);
                self.policy_watcher = Some(watcher);
                result
            };
            let _ = reloaded;
        }

        let pd = toolcage_proxy::decide(&self.policy, alias_or_host, method, path);
        // Destination identity (not spelling) for everything below: policy
        // already resolved the guest's alias to the operator's name, and the
        // approval gate, the credential binding and the egress budgets must
        // all key on the same thing. Otherwise `github.internal` passes policy
        // as `github` while slipping past a gate or budget written for `github`.
        let dest = toolcage_proxy::policy_host(&self.policy, alias_or_host);
        let dest_names = toolcage_proxy::destination_names(&self.policy, alias_or_host);
        // Credential bound to this destination, computed up front so the token
        // gate can enforce the `cred_use` axis at the point it matters: the
        // broker attaches this credential upstream, so the token must be
        // allowed to use it. Passing `None` here (the old code) skipped the
        // axis entirely, making `cred_use` attenuation advisory.
        let bound_cred = self.policy.credentials.iter().find(|c| {
            dest_names
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&c.use_with))
        });
        let mut w = Writer::open(&self.audit_path)?;
        // Token check (I3): valid keyed tag, narrow rights, unexpired, not
        // revoked. Fail closed: with no host key the tag cannot be verified,
        // so a presented token is denied, never waved through.
        //
        // Capability gate (I3): dual auth — policy AND a valid token must
        // allow. When a capability key is armed the token is MANDATORY: a
        // caller must not be able to drop it and fall back to policy-only
        // rights, which would make attenuation purely advisory. With no key
        // armed there is no capability system to enforce (policy is the only
        // gate) and a presented token cannot be verified, so it is refused
        // (fail closed). Revocation is checked for every presented token.
        let deny_rule: Option<&str> = match token {
            None => {
                if self.cap_key.is_some() {
                    Some("token:missing")
                } else {
                    None
                }
            }
            Some(t) => {
                let authorized = self
                    .cap_key
                    .as_ref()
                    .map(|k| {
                        // Matched over every spelling of the destination,
                        // like the approval gate and credential binding: a
                        // token attenuated to `github` must authorize a
                        // request for its alias `github.internal`.
                        t.verify_tag(k)
                            && dest_names.iter().any(|n| {
                                t.allows(
                                    k,
                                    None,
                                    Some(n),
                                    Some(method),
                                    bound_cred.map(|c| c.name.as_str()),
                                )
                            })
                    })
                    .unwrap_or(false);
                if !authorized || revocation.is_revoked(t) {
                    Some("token:deny")
                } else {
                    None
                }
            }
        };
        if let Some(rule) = deny_rule {
            w.append(Event {
                seq: 0,
                ts_wall: now_wall(),
                session: self.session.clone(),
                actor: "agent".into(),
                action: format!("http.request {method} {alias_or_host}{path}"),
                request_hash: "net".into(),
                decision: "deny".into(),
                rule_ids: vec![rule.into()],
                token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                result: "token-denied".into(),
                bytes: 0,
                claimed_by: "host".into(),
                prev_hash: String::default(),
                hash: String::default(),
            })?;
            return Ok(FetchOutcome {
                allowed: false,
                need_approval: false,
                rule_ids: vec![rule.into()],
                body: String::default(),
            });
        }
        // Approval gate: pause for out-of-band decision, timeout = deny.
        // Matched over every spelling of the destination, so a request for
        // `github.internal` cannot dodge a gate written as `hosts: [github]`
        // (and vice versa) — policy already treats the two as one destination.
        //
        // The gate is consulted with KNOWN method/host (Some/Some, checked
        // above); the UNKNOWN-fires polarity of needs_approval is the
        // backstop for callers that cannot attribute a request — there,
        // "unknown" pauses rather than proceeds (see the approval/policy
        // gate matrices).
        // Approval gate: pause for out-of-band decision, timeout = deny.
        // Matched over every spelling of the destination, so a request for
        // `github.internal` cannot dodge a gate written as `hosts: [github]`
        // (and vice versa) — policy already treats the two as one destination.
        //
        // The gate is consulted with KNOWN method/host (Some/Some, checked
        // above); the UNKNOWN-fires polarity of needs_approval is the
        // backstop for callers that cannot attribute a request — there,
        // "unknown" pauses rather than proceeds (see the approval/policy
        // gate matrices).
        let needs_ok = dest_names.iter().any(|n| {
            self.policy
                .needs_approval("http.request", Some(method), Some(n))
        });
        if pd.allow && needs_ok && !approved {
            // Create or retrieve approval request
            let approval_id =
                self.approval_queue
                    .request("http.request", Some(alias_or_host), Some(method));

            // Check if already decided
            if let Some(approved_result) = self.approval_queue.resolve(&approval_id) {
                if !approved_result {
                    // Previously denied
                    w.append(Event {
                        seq: 0,
                        ts_wall: now_wall(),
                        session: self.session.clone(),
                        actor: "supervisor".into(),
                        action: format!("http.request {method} {alias_or_host}{path}"),
                        request_hash: "net".into(),
                        decision: "deny".into(),
                        rule_ids: vec!["approval:denied".into()],
                        token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                        result: "approval-denied".into(),
                        bytes: 0,
                        claimed_by: "host".into(),
                        prev_hash: String::default(),
                        hash: String::default(),
                    })?;
                    return Ok(FetchOutcome {
                        allowed: false,
                        need_approval: false,
                        rule_ids: vec!["approval:denied".into()],
                        body: String::default(),
                    });
                }
                // Previously approved - proceed
            } else {
                // Still waiting for approval
                w.append(Event {
                    seq: 0,
                    ts_wall: now_wall(),
                    session: self.session.clone(),
                    actor: "agent".into(),
                    action: format!("http.request {method} {alias_or_host}{path}"),
                    request_hash: "net".into(),
                    decision: "need_approval".into(),
                    rule_ids: vec!["approval:required".into()],
                    token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                    result: "paused-for-approval".into(),
                    bytes: 0,
                    claimed_by: "host".into(),
                    prev_hash: String::default(),
                    hash: String::default(),
                })?;
                // Save the queue
                if let Some(path) = &self.approval_queue_path {
                    let _ = self.approval_queue.save(path);
                }
                return Ok(FetchOutcome {
                    allowed: false,
                    need_approval: true,
                    rule_ids: vec!["approval:required".into()],
                    body: String::default(),
                });
            }
        }
        w.append(Event {
            seq: 0,
            ts_wall: now_wall(),
            session: self.session.clone(),
            actor: "agent".into(),
            action: format!("http.request {method} {alias_or_host}{path}"),
            request_hash: "net".into(),
            decision: if pd.allow { "allow" } else { "deny" }.into(),
            rule_ids: pd.rule_ids.clone(),
            token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
            result: "proxy-intent".into(),
            bytes: 0,
            claimed_by: "host".into(),
            prev_hash: String::default(),
            hash: String::default(),
        })?;
        if !pd.allow {
            return Ok(FetchOutcome {
                allowed: false,
                need_approval: false,
                rule_ids: pd.rule_ids,
                body: String::default(),
            });
        }
        // Broker attaches credential upstream (host-side only). Guest sees placeholder.
        //
        // Destination binding (README: "not attached to requests for any other
        // host"): `use_with` names a destination, so it is matched against
        // every spelling of the request's destination — `github` and
        // `github.internal` are one upstream and share the credential, while a
        // look-alike such as `github.evil.com` is a different destination and
        // gets nothing. The broker re-checks the binding exactly with the
        // credential's own use_with string (defence in depth).
        let upstream = pd.upstream.clone().unwrap_or_default();
        // Build auth header from broker-injected credential (never goes to guest).
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(c) = bound_cred {
            if let Some(secret) = broker.inject(&c.name, &c.use_with, method, path) {
                headers.push(("Authorization".to_string(), format!("Bearer {secret}")));
            }
        }
        // Egress damage bound (§8): reserve budget for the outgoing request BEFORE
        // dialing, so a credential-bearing request never leaves the supervisor when
        // over budget. Zero limit = unbounded (back-compat). A capability
        // token's attenuated `budget_bytes` (non-zero) narrows it further (I3):
        // `token attenuate --budget N` must actually bound the holder.
        let max_bytes = self.egress_byte_cap(token);
        let max_req = if self.policy.limits.egress_requests == 0 {
            u64::MAX
        } else {
            self.policy.limits.egress_requests
        };
        let req_est = request_size_estimate(method, path, &headers);
        // Budgets are keyed on the canonical destination so every spelling of
        // one upstream draws from one bucket (alias variants must not multiply
        // the damage bound).
        match budgets.check(&dest, req_est, max_bytes, max_req) {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                w.append(Event {
                    seq: 0,
                    ts_wall: now_wall(),
                    session: self.session.clone(),
                    actor: "proxy".into(),
                    action: format!("http.request {method} {alias_or_host}{path}"),
                    request_hash: "net".into(),
                    decision: "deny".into(),
                    rule_ids: vec!["budget:exceeded".into()],
                    token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                    result: "over-egress-budget(precharge)".into(),
                    bytes: req_est,
                    claimed_by: "host".into(),
                    prev_hash: String::default(),
                    hash: String::default(),
                })?;
                return Ok(FetchOutcome {
                    allowed: false,
                    need_approval: false,
                    rule_ids: vec!["budget:exceeded".into()],
                    body: String::default(),
                });
            }
        }
        // Real dial: proxy resolves DNS, connects (TLS if https), sends request.
        // The response is read under the REMAINING egress budget: the damage
        // bound must bite during the transfer, not be charged after it (the
        // old flow buffered the whole response and only then discovered it was
        // over budget).
        let resp_cap = max_bytes.saturating_sub(budgets.used_bytes(&dest));
        let resp = match proxy.fetch(&upstream, method, path, &headers, resp_cap) {
            Ok(r) => r,
            Err(toolcage_proxy::ProxyError::Budget(e)) => {
                // The read stopped at the cap: no more than resp_cap bytes
                // were ever buffered, and nothing extra is charged.
                w.append(Event {
                    seq: 0,
                    ts_wall: now_wall(),
                    session: self.session.clone(),
                    actor: "proxy".into(),
                    action: format!("http.request {method} {alias_or_host}{path}"),
                    request_hash: "net".into(),
                    decision: "deny".into(),
                    rule_ids: vec!["budget:exceeded".into()],
                    token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                    result: format!("over-egress-budget(response): {e}"),
                    bytes: budgets.used_bytes(&dest),
                    claimed_by: "host".into(),
                    prev_hash: String::default(),
                    hash: String::default(),
                })?;
                return Ok(FetchOutcome {
                    allowed: false,
                    need_approval: false,
                    rule_ids: vec!["budget:exceeded".into()],
                    body: String::default(),
                });
            }
            Err(e) => {
                w.append(Event {
                    seq: 0,
                    ts_wall: now_wall(),
                    session: self.session.clone(),
                    actor: "proxy".into(),
                    action: format!("http.request {method} {alias_or_host}{path}"),
                    request_hash: "net".into(),
                    decision: "deny".into(),
                    rule_ids: vec!["proxy-error".into()],
                    token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                    result: format!("proxy-error: {e}"),
                    bytes: 0,
                    claimed_by: "host".into(),
                    prev_hash: String::default(),
                    hash: String::default(),
                })?;
                return Ok(FetchOutcome {
                    allowed: false,
                    need_approval: false,
                    rule_ids: vec!["proxy-error".into()],
                    body: String::default(),
                });
            }
        };
        let safe_body = broker.scrub(&String::from_utf8_lossy(&resp.body));
        // Egress damage bound (§8): the request was pre-charged before dialing;
        // charge the response now too. Note this counts resp.body (the real
        // bytes on the wire), not the scrubbed view — scrubbing shrinks the
        // body (secrets become "[REDACTED]"), and the damage bound must count
        // real volume. The pre-charged request estimate is not refunded, so
        // the total is a deliberate over-count (fail-closed).
        let max_bytes = self.egress_byte_cap(token);
        if !budgets.charge_bytes(&dest, resp.body.len() as u64, max_bytes)? {
            w.append(Event {
                seq: 0,
                ts_wall: now_wall(),
                session: self.session.clone(),
                actor: "proxy".into(),
                action: format!("http.request {method} {alias_or_host}{path}"),
                request_hash: "net".into(),
                decision: "deny".into(),
                rule_ids: vec!["budget:exceeded".into()],
                token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
                result: "over-egress-budget(true-up)".into(),
                // What was charged (resp.body), not the scrubbed view the guest
                // sees — the audit must match the budget state.
                bytes: resp.body.len() as u64,
                claimed_by: "host".into(),
                prev_hash: String::default(),
                hash: String::default(),
            })?;
            return Ok(FetchOutcome {
                allowed: false,
                need_approval: false,
                rule_ids: vec!["budget:exceeded".into()],
                body: String::default(),
            });
        }
        w.append(Event {
            seq: 0,
            ts_wall: now_wall(),
            session: self.session.clone(),
            actor: "proxy".into(),
            action: format!("http.request {method} {alias_or_host}{path}"),
            request_hash: "net".into(),
            decision: "allow".into(),
            rule_ids: pd.rule_ids.clone(),
            token_rev_id: token.map(|t| t.rev_id.clone()).unwrap_or_default(),
            result: format!(
                "proxied upstream={upstream} status={} cred={}",
                resp.status,
                bound_cred
                    .map(|c| toolcage_broker::Broker::log_id(&c.name))
                    .unwrap_or_else(|| "none".into())
            ),
            // What was charged (resp.body), not the scrubbed view the guest
            // sees — the audit must match the budget state.
            bytes: resp.body.len() as u64,
            claimed_by: "host".into(),
            prev_hash: String::default(),
            hash: String::default(),
        })?;
        Ok(FetchOutcome {
            allowed: true,
            need_approval: false,
            rule_ids: pd.rule_ids,
            body: safe_body,
        })
    }
}

#[derive(Debug)]
pub struct FetchOutcome {
    pub allowed: bool,
    pub need_approval: bool,
    pub rule_ids: Vec<String>,
    pub body: String,
}

/// Panic path: freeze audit with final checkpoint event, mark host tainted.
/// Operator clears taint out-of-band. Sessions must be stopped by caller.
pub fn panic_freeze(audit_path: &std::path::Path, reason: &str) -> anyhow::Result<String> {
    // Order (SUP-4): open the writer, write the MARKER, then append the
    // deny-all event. The old order (append, then marker) had a window where
    // a crash left the freeze event in the log but no marker on disk — and
    // Writer::open refuses on the MARKER, so the log was not actually frozen.
    // With the marker between open and append: a crash after the marker
    // still freezes every later open (the operator taint stands even though
    // the deny-all event never landed); a crash before the marker leaves the
    // log untouched and unfrozen. Writing the marker after open is safe: the
    // open() marker check ran before we hold the writer, and no other writer
    // can open while we hold the flock.
    let mut w = Writer::open(audit_path)?;
    std::fs::write(
        toolcage_audit::tainted_marker(audit_path),
        format!("tainted at {} reason {}\n", now_wall(), reason),
    )?;
    let e = w.append_panic_freeze(Event {
        seq: 0,
        ts_wall: now_wall(),
        session: "supervisor".into(),
        actor: "operator".into(),
        action: "panic".into(),
        request_hash: "panic".into(),
        decision: "deny-all".into(),
        rule_ids: vec!["panic:freeze".into()],
        token_rev_id: String::default(),
        result: format!("frozen: {reason}"),
        bytes: 0,
        claimed_by: "host".into(),
        prev_hash: String::default(),
        hash: String::default(),
    })?;
    Ok(e.hash)
}

/// Policy file watcher for hot-reload support.
#[cfg(feature = "hot-reload")]
pub struct PolicyWatcher {
    #[allow(dead_code)]
    watcher: notify::RecommendedWatcher,
    rx: std::sync::mpsc::Receiver<()>,
}

#[cfg(feature = "hot-reload")]
impl PolicyWatcher {
    /// Check if a policy reload is needed and perform it.
    /// Returns true if the policy was reloaded.
    pub fn check_and_reload(&mut self, supervisor: &mut Supervisor) -> anyhow::Result<bool> {
        if self.rx.try_recv().is_ok() {
            supervisor.reload_policy()
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_argv_deterministic_and_disambiguates() {
        // Same argv -> same hash (deterministic).
        let a = hash_argv(&["/bin/echo".into(), "hello".into()]);
        assert_eq!(a, hash_argv(&["/bin/echo".into(), "hello".into()]));

        // The NUL length-prefix separator avoids concatenation ambiguity:
        // ["ab"] must not hash the same as ["a", "b"].
        assert_ne!(
            hash_argv(&["ab".into()]),
            hash_argv(&["a".into(), "b".into()]),
            "NUL separator must prevent argv concatenation ambiguity"
        );

        // Arguments longer than 255 bytes must be hashed fully: the old u8
        // length prefix wrapped mod 256 (300 and 44 both became 44). With u64
        // the full length is preserved, so distinct arguments stay distinct.
        let long = "A".repeat(300);
        let short = "A".repeat(44);
        assert_ne!(
            hash_argv(&[long]),
            hash_argv(&[short]),
            "arguments longer than 255 bytes must not collide on the u8 length prefix"
        );

        // An empty argument still hashes distinctly from a missing one.
        assert_ne!(
            hash_argv(&["".into()]),
            hash_argv(&[]),
            "empty argv must differ from no argv"
        );
    }
}
