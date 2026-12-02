//! Kill-mid-action tests for invariant I4: every decision and side effect is
//! recorded before the action completes.
//!
//! These tests verify the write-ahead intent/outcome pairing:
//!   - Intent is appended to the audit log BEFORE the action runs.
//!   - If the intent append fails, the action is denied (fail-closed).
//!   - Every intent has a paired outcome (allow/deny/backend-error).
//!   - Killing the supervisor mid-action leaves the intent in the log;
//!     the outcome records the interruption.
//!
//! Run: every commit (no KVM needed).

use toolcage_approval::Queue;
use toolcage_backend::{Backend, CommandResult, SessionSpec, Tier};
use toolcage_supervisor::Supervisor;

/// A backend that records whether exec was called and then fails mid-action,
/// simulating a supervisor kill between intent and outcome.
struct KillBackend {
    pub exec_called: std::sync::atomic::AtomicBool,
}

impl Default for KillBackend {
    fn default() -> Self {
        Self {
            exec_called: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Backend for KillBackend {
    fn tier(&self) -> Tier {
        Tier::Tier0
    }

    fn capabilities(&self) -> toolcage_backend::TierCaps {
        toolcage_backend::TierCaps {
            separate_kernel: false,
            syscall_filter: false,
            fs_mount_enforced: false,
            net_vsock_only: false,
            snapshot_pool: false,
        }
    }

    fn create(&mut self, _spec: &SessionSpec) -> anyhow::Result<()> {
        Ok(())
    }

    fn destroy(&mut self, _id: &str) -> anyhow::Result<()> {
        Ok(())
    }

    fn exec(
        &mut self,
        _id: &str,
        _argv: &[String],
        _timeout_secs: u64,
        _cap: usize,
    ) -> anyhow::Result<CommandResult> {
        self.exec_called
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Simulate the supervisor being killed mid-action: the backend
        // returns an error after the intent was already logged.
        anyhow::bail!("supervisor killed mid-action")
    }
}

fn sup_at(audit: &std::path::Path, backend: Option<Box<dyn Backend>>) -> Supervisor {
    Supervisor {
        policy: toolcage_policy::load_yaml(include_str!("../../../schemas/policy-v0.yaml"))
            .unwrap(),
        audit_path: audit.to_path_buf(),
        session: "kill-mid-action".into(),
        tier: toolcage_backend::Tier::Tier0,
        backend,
        allow_unisolated: true,
        token_rev_id: String::default(),
        cap_key: None,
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

/// I4: intent is recorded before the action runs. Even when the backend fails
/// mid-action (supervisor killed), the intent event is in the log and the
/// outcome records the failure. The chain still verifies.
#[test]
fn intent_recorded_before_backend_fails_mid_action() {
    let dir = std::env::temp_dir().join(format!("tc-kill-mid-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let audit = dir.join("a.jsonl");
    let _ = std::fs::remove_file(&audit);

    let mut sup = sup_at(&audit, Some(Box::new(KillBackend::default())));
    let result = sup.exec(&["/bin/sleep".into(), "10".into()]);

    // The exec must fail (backend returned an error).
    assert!(
        result.is_err(),
        "exec must fail when backend fails mid-action"
    );

    // The intent event must be in the log (written before the backend ran).
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(
        log.contains("proc.exec"),
        "audit must contain proc.exec intent even when action fails"
    );
    assert!(
        log.contains("backend-error") || log.contains("deny"),
        "audit must record the mid-action failure outcome"
    );

    // The chain must still verify — intent + outcome pairing holds.
    toolcage_audit::verify(&audit).expect("audit chain must verify after mid-action kill");

    let _ = std::fs::remove_dir_all(&dir);
}

/// I4: intent/outcome pairing — every intent has exactly one outcome.
#[test]
fn every_intent_has_paired_outcome() {
    let dir = std::env::temp_dir().join(format!("tc-kill-pair-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let audit = dir.join("a.jsonl");
    let _ = std::fs::remove_file(&audit);

    // allow_unisolated=false + no backend -> isolation:unavailable denial.
    // This produces a deny intent + deny outcome pair.
    let mut sup = sup_at(&audit, None);
    sup.allow_unisolated = false;
    let outcome = sup.exec(&["/bin/true".into()]).unwrap();
    assert!(!outcome.allowed, "exec should be denied without backend");

    let log = std::fs::read_to_string(&audit).unwrap();
    let exec_events: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("\"action\":\"proc.exec\""))
        .collect();
    // Two events: intent (allow/deny decision) + outcome (allow/deny/backend-error).
    assert_eq!(
        exec_events.len(),
        2,
        "every intent must have a paired outcome, got {} events: {log}",
        exec_events.len()
    );

    // One event has result "intent" (the write-ahead record), the other has
    // the actual outcome (decision "deny", result "denied: ...").
    let has_intent = exec_events
        .iter()
        .any(|l| l.contains("\"result\":\"intent\""));
    let has_outcome = exec_events
        .iter()
        .any(|l| l.contains("\"decision\":\"deny\""));
    assert!(has_intent, "intent event must be present");
    assert!(has_outcome, "outcome event must be present");

    toolcage_audit::verify(&audit).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// I4: if the audit intent append fails, the action is denied (fail-closed).
/// The audit directory is made unwritable so Writer::open fails.
#[test]
fn audit_write_failure_denies_action() {
    let dir = std::env::temp_dir().join(format!("tc-kill-auditfail-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Make the audit path a file (not a dir) so Writer::open fails.
    let audit_path = dir.join("audit.jsonl");
    std::fs::write(&audit_path, "not-a-dir").unwrap();

    let mut sup = sup_at(&audit_path, None);
    let result = sup.exec(&["/bin/true".into()]);
    assert!(
        result.is_err(),
        "exec must be denied when audit write fails"
    );

    let _ = std::fs::remove_file(&audit_path);
    let _ = std::fs::remove_dir_all(&dir);
}

/// I4: a successful exec records both intent and outcome, and the chain
/// verifies. This is the happy-path pairing that the kill-mid-action tests
/// protect against regressions.
#[test]
fn successful_exec_records_intent_and_outcome() {
    let dir = std::env::temp_dir().join(format!("tc-kill-ok-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let audit = dir.join("a.jsonl");
    let _ = std::fs::remove_file(&audit);

    let mut sup = sup_at(&audit, None); // allow_unisolated=true, tier0 -> runs
    let outcome = sup.exec(&["/bin/echo".into(), "hello".into()]).unwrap();
    assert!(outcome.allowed, "exec should succeed");

    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("proc.exec"), "audit must contain proc.exec");
    assert!(
        log.contains("\"result\":\"intent\""),
        "audit must contain intent"
    );
    assert!(
        log.contains("\"result\":\"exit="),
        "audit must contain outcome with exit code"
    );

    toolcage_audit::verify(&audit).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
