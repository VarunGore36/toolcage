//! Backend trait v0: one API, three tiers. Policy engine uses
//! capabilities() to refuse policies a tier cannot honor (fail-closed).
//!
//! REVIEW:
//! - honors() encodes the lattice Tier0 < Tier1 < Tier2: a backend honors its
//!   own tier and everything below, never above. A new tier must slot into
//!   this match explicitly; the wildcard `_ => false` keeps unknown pairs
//!   denied. Callers (CLI run --tier) must deny+exit(2) on false, never
//!   silently fall back to a weaker tier.
//! - Tier::parse accepts aliases ("ns", "gvisor", "microvm"); unknown strings
//!   bail. Do not add a lenient default — explicit tiers only.
//! - SessionSpec carries budgets (mem/workspace MB) but no enforcement here;
//!   enforcement belongs in each driver (cgroup/rate-limiter) + supervisor.
//!   capabilities() is advisory data for the policy engine, not a guarantee.
use serde::{Deserialize, Serialize};

/// The fixed PATH a guest environment carries, and the only set the
/// program-path search consults. A constant, not the supervisor's
/// environment: what the guest resolves must not depend on how the operator
/// invoked the CLI, and policy's `trusted_exec_path` treats a bare argv[0]
/// as trusted precisely because resolution is pinned to this set. Shared by
/// the Tier 0 driver (env + search) and the Tier 1 driver (OCI spec env).
pub const GUEST_PATH: &str = "/usr/bin:/bin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum Tier {
    Tier0,
    Tier1,
    Tier2,
}

impl Tier {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "tier0" | "ns" | "landlock" => Ok(Tier::Tier0),
            "tier1" | "gvisor" | "runsc" => Ok(Tier::Tier1),
            "tier2" | "firecracker" | "microvm" => Ok(Tier::Tier2),
            _ => anyhow::bail!("unknown tier {s}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TierCaps {
    pub separate_kernel: bool,
    pub syscall_filter: bool,
    pub fs_mount_enforced: bool,
    pub net_vsock_only: bool,
    pub snapshot_pool: bool,
}

#[derive(Debug, Clone)]
pub struct SessionSpec {
    pub id: String,
    pub tier: Tier,
    pub mem_mb: u64,
    pub cpu_millis: u64,
    pub workspace_mb: u64,
    /// Host path bind-mounted as `/workspace` inside Tier0 (enforced by policy).
    pub workspace: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_parse_accepts_aliases() {
        assert_eq!(Tier::parse("tier0").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("ns").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("landlock").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("tier1").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("gvisor").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("runsc").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("tier2").unwrap(), Tier::Tier2);
        assert_eq!(Tier::parse("firecracker").unwrap(), Tier::Tier2);
        assert_eq!(Tier::parse("microvm").unwrap(), Tier::Tier2);
    }

    #[test]
    fn tier_parse_rejects_unknown() {
        assert!(Tier::parse("tier3").is_err());
        assert!(Tier::parse("").is_err());
        assert!(Tier::parse("unknown").is_err());
    }

    #[test]
    fn tier_parse_is_case_insensitive() {
        assert_eq!(Tier::parse("TIER0").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("Ns").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("RUNSC").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("Firecracker").unwrap(), Tier::Tier2);
    }

    #[test]
    fn session_spec_default_fields() {
        let spec = SessionSpec {
            id: "test-session".into(),
            tier: Tier::Tier0,
            mem_mb: 256,
            cpu_millis: 500,
            workspace_mb: 0,
            workspace: "/tmp/test-workspace".into(),
        };
        assert_eq!(spec.id, "test-session");
        assert_eq!(spec.tier, Tier::Tier0);
        assert_eq!(spec.mem_mb, 256);
        assert_eq!(spec.cpu_millis, 500);
        assert_eq!(spec.workspace_mb, 0);
        assert_eq!(spec.workspace, "/tmp/test-workspace");
    }

    #[test]
    fn tier_parse_handles_whitespace() {
        // Tier::parse does not trim whitespace - exact match required
        assert!(Tier::parse(" tier0 ").is_err());
        assert!(Tier::parse("  TIER1  ").is_err());
        assert!(Tier::parse("\tTier2\t").is_err());
        // But trimmed versions work
        assert_eq!(Tier::parse("tier0").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("TIER1").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("Tier2").unwrap(), Tier::Tier2);
    }

    #[test]
    fn tier_caps_default_all_false() {
        let caps = TierCaps {
            separate_kernel: false,
            syscall_filter: false,
            fs_mount_enforced: false,
            net_vsock_only: false,
            snapshot_pool: false,
        };
        assert!(!caps.separate_kernel);
        assert!(!caps.syscall_filter);
        assert!(!caps.fs_mount_enforced);
        assert!(!caps.net_vsock_only);
        assert!(!caps.snapshot_pool);
    }

    #[test]
    fn tier_caps_all_true() {
        let caps = TierCaps {
            separate_kernel: true,
            syscall_filter: true,
            fs_mount_enforced: true,
            net_vsock_only: true,
            snapshot_pool: true,
        };
        assert!(caps.separate_kernel);
        assert!(caps.syscall_filter);
        assert!(caps.fs_mount_enforced);
        assert!(caps.net_vsock_only);
        assert!(caps.snapshot_pool);
    }

    #[test]
    fn session_spec_defaults() {
        let spec = SessionSpec {
            id: "test-session".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: "/workspace".into(),
        };
        assert_eq!(spec.id, "test-session");
        assert_eq!(spec.tier, Tier::Tier0);
        assert_eq!(spec.mem_mb, 0);
        assert_eq!(spec.cpu_millis, 0);
        assert_eq!(spec.workspace_mb, 0);
        assert_eq!(spec.workspace, "/workspace");
    }

    #[test]
    fn tier_equality_and_ordering() {
        assert_eq!(Tier::Tier0, Tier::Tier0);
        assert_ne!(Tier::Tier0, Tier::Tier1);
        assert_ne!(Tier::Tier1, Tier::Tier2);
        assert_ne!(Tier::Tier0, Tier::Tier2);
    }

    struct DummyBackend(Tier);

    impl Backend for DummyBackend {
        fn tier(&self) -> Tier {
            self.0
        }
        fn capabilities(&self) -> TierCaps {
            TierCaps {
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
    }

    #[test]
    fn honors_fails_closed_on_unknown_min_isolation() {
        for tier in [Tier::Tier0, Tier::Tier1, Tier::Tier2] {
            let b = DummyBackend(tier);
            for unknown in ["tier3", "", "confidential"] {
                assert!(
                    !b.honors(unknown),
                    "tier {tier:?} must reject unknown min_isolation {unknown:?}"
                );
            }
        }
    }

    #[test]
    fn honors_enforces_tier_lattice() {
        let t0 = DummyBackend(Tier::Tier0);
        let t1 = DummyBackend(Tier::Tier1);
        let t2 = DummyBackend(Tier::Tier2);

        assert!(t0.honors("tier0"));
        assert!(!t0.honors("tier1"));
        assert!(!t0.honors("tier2"));

        assert!(t1.honors("tier0"));
        assert!(t1.honors("tier1"));
        assert!(!t1.honors("tier2"));

        assert!(t2.honors("tier0"));
        assert!(t2.honors("tier1"));
        assert!(t2.honors("tier2"));
    }
}

#[derive(Debug, Clone)]
pub struct CommandResult {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
}

pub trait Backend {
    fn tier(&self) -> Tier;
    fn capabilities(&self) -> TierCaps;
    /// Returns true if this backend can honor the policy's min_isolation.
    fn honors(&self, min_isolation: &str) -> bool {
        let Ok(need) = Tier::parse(min_isolation) else {
            return false;
        };
        matches!(
            (need, self.tier()),
            (Tier::Tier0, _)
                | (Tier::Tier1, Tier::Tier1 | Tier::Tier2)
                | (Tier::Tier2, Tier::Tier2)
        )
    }
    fn create(&mut self, spec: &SessionSpec) -> anyhow::Result<()>;
    fn destroy(&mut self, id: &str) -> anyhow::Result<()>;
    /// Run argv inside an isolated session. Tier0 implements this with
    /// namespaces + Landlock + seccomp; other tiers return Err until wired.
    /// `timeout_secs` bounds wall-clock time; `cap` bounds each output stream.
    /// Kill on timeout (fail-closed); truncation flagged in audit outcome.
    fn exec(
        &mut self,
        _id: &str,
        _argv: &[String],
        _timeout_secs: u64,
        _cap: usize,
    ) -> anyhow::Result<CommandResult> {
        anyhow::bail!("backend exec not implemented for tier {:?}", self.tier())
    }
}
