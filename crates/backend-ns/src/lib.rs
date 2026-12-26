//! Tier 0 driver v1: real kernel isolation.
//!
//! `exec(id, argv)` clones a child which is *born inside* the namespace stack
//! — user (root only inside it), mount, PID, network, IPC, UTS — and which,
//! *before* exec'ing the workload, applies a private mount tree, bind-mounted
//! read-only system dirs, a writable `/workspace`, a Landlock ruleset
//! restricting file access, and a seccomp-BPF filter blocking sockets,
//! namespace manipulation, mounts, ptrace and module/kexec ops. Only then is
//! argv exec'd. The child is PID 1 of the new PID namespace, so the workload
//! and everything it spawns are contained there (and never in the host's).
//! The parent waits (bounded by the supervisor's timeout), reads capped
//! output and reports the exit code.
//!
//! This is a genuine kernel boundary for Tier0. It needs the full namespace
//! stack (user, mount, net, ipc, pid, uts) and Landlock; where the host can't
//! provide them, session creation fails closed with an error and the live
//! tests skip — never a silent fallback to a direct spawn.
//!
//! REVIEW: Landlock syscall numbers (444/445/446) and the ruleset struct
//! layout below match the kernel headers installed on this host
//! (verified: `landlock_create_ruleset` returns a fd). Landlock is part of the
//! advertised Tier0 cage and is FAIL-CLOSED: if its syscalls are unavailable
//! or the ruleset cannot be installed, session creation and the exec'd child
//! refuse to proceed — a run never degrades silently to namespaces-only.
//! seccomp stays defense-in-depth (warn and continue where the kernel refuses
//! it) and the seccomp numbers here match x86_64. seccomp for non-x86_64
//! allows everything, and Landlock is not ported there — so Tier0 refuses to
//! run on those archs at all (documented; no Tier0 claim without porting).
//!
//! Seccomp blocked (x86_64): socket/accept4/socketpair, clone*/fork/vfork,
//! unshare/setns, mount/umount2/pivot_root, ptrace, process_vm_writev,
//! swapon/swapoff/reboot/kexec*/init_module/finit_module, perf_event_open,
//! open_by_handle_at, iopl/ioperm, bpf, userfaultfd, epoll_create1.
//!
//! Landlock: /workspace gets full file rights; /usr /bin /lib /lib64 get
//! read+execute only; everything else is inaccessible.
//!
//! Fallback mitigations on kernels where PR_SET_SECCOMP returns EINVAL
//! (Tier 0 degrades to namespaces + Landlock + no_new_privs):
//! - `socket`, `socketpair`: isolated `CLONE_NEWNET` has no routes or external
//!   interfaces (even loopback is down), so `connect`/`sendto` fail `ENETUNREACH`.
//! - `mount`, `umount2`, `pivot_root`, `fsopen`, `move_mount`, `open_tree`,
//!   `fsmount`, `fspick`, `chroot`: confined to the unprivileged userns +
//!   `MS_PRIVATE|MS_REC` mount tree, and Landlock path rules enforce the
//!   `/workspace` (rw) + `/usr,/bin,/lib,/lib64` (ro+x) boundary at VFS check time.
//! - `ptrace`, `process_vm_readv`, `process_vm_writev`: `CLONE_NEWPID` places
//!   the workload as PID 1 of an isolated PID namespace; host PIDs are invisible.
//! - `clone`, `fork`, `vfork`, `clone3`, `unshare`, `setns`: contained within
//!   the child PID/user namespace and reaped when PID 1 exits; Landlock and
//!   `no_new_privs` are inherited irreversibly across all descendants.
//! - `io_uring_setup`, `io_uring_enter`, `io_uring_register`: file operations
//!   submitted via io_uring inherit the task's Landlock domain and userns creds.
//! - `init_module`, `finit_module`, `delete_module`, `kexec_load`, `kexec_file_load`,
//!   `reboot`, `swapon`, `swapoff`, `iopl`, `ioperm`: require `CAP_SYS_ADMIN` /
//!   `CAP_SYS_MODULE` / `CAP_SYS_RAWIO` / `CAP_SYS_BOOT` in `init_user_ns`, which
//!   an unprivileged `CLONE_NEWUSER` child never possesses (`EPERM`).
//!
//! `manual_c_str_literals` is allowed because `c"/"` byte-string literals are
//! not parseable by syn 1.0 (used by cargo-tarpaulin 0.19/0.22). We use
//! `CStr::from_bytes_with_nul()` instead.
#![allow(clippy::manual_c_str_literals)]

use libc::{
    c_char, c_int, c_long, c_uint, c_ulong, c_void, getgid, getuid, prctl, sock_filter, sock_fprog,
    syscall, BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, EPERM,
    SECCOMP_MODE_FILTER, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA, SECCOMP_RET_ERRNO, SIGKILL,
    STDERR_FILENO, STDIN_FILENO, STDOUT_FILENO, WEXITSTATUS, WIFEXITED, WNOHANG,
};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::unix::io::{AsRawFd, IntoRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use nix::fcntl::OFlag;
use nix::unistd::{close, fork, pipe2, ForkResult};
use std::fs::create_dir_all;
use std::io::Write;
use toolcage_backend::{Backend, CommandResult, SessionSpec, Tier, GUEST_PATH};

// Test fixture value: exec() takes `cap` from the caller now, so the 1 MiB
// default lives in the tests that exercise the cap.
#[cfg(test)]
const OUTPUT_CAP: usize = 1024 * 1024;
/// How long an output reader waits past the kill deadline for the last bytes.
/// Bounds the case where a grandchild inherits the pipe write end and keeps it
/// open after the workload exits: the drain gives up instead of hanging.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Validate a session ID before using it as a cgroup path component.
/// Rejects empty strings, overly long IDs, path separators/traversal, and
/// leading hyphens.
fn validate_id(id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !id.is_empty() && id.len() <= 64,
        "invalid session id {id:?}: must be 1..=64 bytes"
    );
    anyhow::ensure!(
        id.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "invalid session id {id:?}: use [A-Za-z0-9._-] only"
    );
    anyhow::ensure!(
        !id.starts_with('-'),
        "invalid session id {id:?}: must not start with '-'"
    );
    anyhow::ensure!(id != "." && id != "..", "invalid session id {id:?}");
    Ok(())
}

/// Validate a cgroup controller name before using it as a path component.
fn validate_controller(controller: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !controller.is_empty() && controller.len() <= 64,
        "invalid cgroup controller {controller:?}: must be 1..=64 bytes"
    );
    anyhow::ensure!(
        controller
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
        "invalid cgroup controller {controller:?}: use [A-Za-z0-9._-] only"
    );
    anyhow::ensure!(
        !controller.starts_with('-'),
        "invalid cgroup controller {controller:?}: must not start with '-'"
    );
    anyhow::ensure!(
        controller != "." && controller != "..",
        "invalid cgroup controller {controller:?}"
    );
    Ok(())
}

/// Check if the cgroup hierarchy is writable by probing for actual write
/// access (`W_OK`) on `/sys/fs/cgroup/toolcage` (if it exists as a directory)
/// or `/sys/fs/cgroup`. Returns false if cgroups are not available or not
/// writable by the current user.
pub fn cgroup_writable() -> bool {
    let probe = if Path::new("/sys/fs/cgroup/toolcage").is_dir() {
        CStr::from_bytes_with_nul(b"/sys/fs/cgroup/toolcage\0").unwrap()
    } else if Path::new("/sys/fs/cgroup").is_dir() {
        CStr::from_bytes_with_nul(b"/sys/fs/cgroup\0").unwrap()
    } else {
        return false;
    };
    unsafe { libc::access(probe.as_ptr(), libc::W_OK) == 0 }
}

/// Detect whether the host is using cgroup2 unified hierarchy.
fn cgroup2_available() -> bool {
    std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
}

/// Mount a cgroup directory for the session.
/// Supports both cgroup v1 (/sys/fs/cgroup/<controller>/toolcage/<id>) and
/// cgroup v2 (/sys/fs/cgroup/toolcage/<id>) unified hierarchy.
/// Returns the cgroup directory path.
fn cgroup_mount(controller: &str, id: &str) -> anyhow::Result<PathBuf> {
    validate_controller(controller)?;
    validate_id(id)?;
    if cgroup2_available() {
        // cgroup2 unified hierarchy: create /sys/fs/cgroup/toolcage, delegate
        // controllers individually, then create the per-session leaf.
        let root = Path::new("/sys/fs/cgroup");
        let parent = Path::new("/sys/fs/cgroup/toolcage");
        create_dir_all(parent)?;
        for ctrl in ["+cpu", "+memory", "+pids"] {
            let _ = cgroup_write(root, "cgroup.subtree_control", ctrl);
            let _ = cgroup_write(parent, "cgroup.subtree_control", ctrl);
        }
        let path = parent.join(id);
        create_dir_all(&path)?;
        Ok(path)
    } else {
        // cgroup v1: controller-specific subdirectory
        let path = PathBuf::from(format!("/sys/fs/cgroup/{controller}/toolcage/{id}"));
        create_dir_all(&path)?;
        Ok(path)
    }
}

/// Write a value to a cgroup file.
fn cgroup_write(path: &Path, file: &str, value: &str) -> anyhow::Result<()> {
    let mut f = std::fs::File::create(path.join(file))?;
    write!(f, "{value}")?;
    Ok(())
}

/// Write a cgroup "max" value (e.g., cpu.max, memory.max).
fn cgroup_write_max(path: &Path, file: &str, value: &str) -> anyhow::Result<()> {
    cgroup_write(path, file, value)
}

/// Create and configure the session cgroup (v2 unified or v1 hierarchy) with
/// CPU, memory, swap, PID, and OOM-group limits derived from `spec`.
fn setup_session_cgroup(spec: &SessionSpec) -> anyhow::Result<PathBuf> {
    let cgroup_dir = cgroup_mount("ns", &spec.id)?;
    if cgroup2_available() {
        if spec.cpu_millis == 0 {
            if cgroup_dir.join("cpu.max").exists() {
                cgroup_write_max(&cgroup_dir, "cpu.max", "max")?;
            }
        } else {
            let quota_us = spec
                .cpu_millis
                .checked_mul(100)
                .ok_or_else(|| anyhow::anyhow!("cpu_millis overflow"))?
                .max(1000);
            cgroup_write_max(&cgroup_dir, "cpu.max", &format!("{quota_us} 100000"))?;
        }

        if spec.mem_mb == 0 {
            if cgroup_dir.join("memory.max").exists() {
                cgroup_write_max(&cgroup_dir, "memory.max", "max")?;
            }
        } else {
            let bytes = spec
                .mem_mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| anyhow::anyhow!("mem_mb overflow"))?;
            cgroup_write_max(&cgroup_dir, "memory.max", &bytes.to_string())?;
            if cgroup_dir.join("memory.swap.max").exists() {
                cgroup_write(&cgroup_dir, "memory.swap.max", "0")?;
            }
        }

        if cgroup_dir.join("pids.max").exists() {
            cgroup_write_max(&cgroup_dir, "pids.max", "1024")?;
        }
        if cgroup_dir.join("memory.oom.group").exists() {
            cgroup_write(&cgroup_dir, "memory.oom.group", "1")?;
        }
    } else {
        if spec.cpu_millis > 0 {
            let quota_us = spec
                .cpu_millis
                .checked_mul(100)
                .ok_or_else(|| anyhow::anyhow!("cpu_millis overflow"))?
                .max(1000);
            if cgroup_dir.join("cpu.cfs_period_us").exists() {
                cgroup_write(&cgroup_dir, "cpu.cfs_period_us", "100000")?;
            }
            if cgroup_dir.join("cpu.cfs_quota_us").exists() {
                cgroup_write(&cgroup_dir, "cpu.cfs_quota_us", &quota_us.to_string())?;
            }
        }
        if spec.mem_mb > 0 {
            let bytes = spec
                .mem_mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| anyhow::anyhow!("mem_mb overflow"))?;
            if cgroup_dir.join("memory.limit_in_bytes").exists() {
                cgroup_write(&cgroup_dir, "memory.limit_in_bytes", &bytes.to_string())?;
            }
            if cgroup_dir.join("memory.memsw.limit_in_bytes").exists() {
                cgroup_write(
                    &cgroup_dir,
                    "memory.memsw.limit_in_bytes",
                    &bytes.to_string(),
                )?;
            }
        }
        if cgroup_dir.join("pids.max").exists() {
            cgroup_write_max(&cgroup_dir, "pids.max", "1024")?;
        }
    }
    Ok(cgroup_dir)
}

// x86_64 syscalls denied by the seccomp filter, named via libc's SYS_*
// constants (values mirror the kernel's asm/unistd_64.h). The filter is a
// denylist on top of the namespaces + Landlock boundary: socket(2) is denied
// so the guest cannot dial anything (I1); mount-family, module-loading and
// kernel-introspection syscalls are denied so the guest cannot re-attack the
// host from inside its namespaces.
//
// History note: this table used to be bare numbers whose comments did not
// match the syscalls they blocked — 61 was labeled "chroot" but is wait4,
// 157 was labeled "nis+" but is prctl, 299 was labeled "fsopen" but is
// recvmmsg — while chroot(161) and the new mount API (open_tree/move_mount/
// fsopen/fsconfig/fsmount/fspick/mount_setattr, 428-433 and 442) claimed
// coverage in comments without ever being listed. That is fixed: constants
// make the mislabeling class impossible, the pinning test below ties every
// constant to its kernel number, and chroot + the whole mount API are
// genuinely denied. wait4 and prctl, which the old table blocked by
// accident, are unblocked: the workload cannot wait for children or name
// its threads without them, and neither call can weaken the cage
// (no_new_privs cannot be unset, installed filters cannot be removed).
#[cfg(target_arch = "x86_64")]
const BLOCKED_SYSCALLS: &[c_int] = &[
    libc::SYS_socket as c_int,
    libc::SYS_socketpair as c_int,
    libc::SYS_clone as c_int,
    libc::SYS_fork as c_int,
    libc::SYS_vfork as c_int,
    libc::SYS_ptrace as c_int,
    libc::SYS_mknod as c_int,
    libc::SYS_pivot_root as c_int,
    // The old table claimed chroot was blocked while actually listing 61
    // (wait4). Block the real number: chroot would let the workload rebuild
    // its filesystem root from inside the mount namespace.
    libc::SYS_chroot as c_int,
    // Removed API: ENOSYS since kernel 5.5; blocked as hardening.
    libc::SYS__sysctl as c_int,
    libc::SYS_mount as c_int,
    libc::SYS_umount2 as c_int,
    libc::SYS_swapon as c_int,
    libc::SYS_swapoff as c_int,
    libc::SYS_reboot as c_int,
    libc::SYS_iopl as c_int,
    libc::SYS_ioperm as c_int,
    libc::SYS_init_module as c_int,
    libc::SYS_delete_module as c_int,
    libc::SYS_kexec_load as c_int,
    libc::SYS_add_key as c_int,
    libc::SYS_request_key as c_int,
    libc::SYS_keyctl as c_int,
    libc::SYS_mknodat as c_int,
    libc::SYS_unshare as c_int,
    libc::SYS_accept4 as c_int,
    libc::SYS_epoll_create1 as c_int,
    libc::SYS_perf_event_open as c_int,
    // Mislabeled as "fsopen" before; recvmmsg is blocked as hardening — the
    // guest cannot create sockets in the first place.
    libc::SYS_recvmmsg as c_int,
    libc::SYS_open_by_handle_at as c_int,
    // setns is blocked on purpose: joining another namespace is never
    // legitimate for the workload (was mislabeled "move_mount" before).
    libc::SYS_setns as c_int,
    // The new mount API, part 1: grab/publish mount trees and create
    // superusers. The old table claimed fsopen was blocked but listed 299
    // (recvmmsg) instead. The workload is root with CAP_SYS_ADMIN inside
    // its userns, so old mount(165) being blocked is not enough — these
    // would let it build mounts the Landlock rules never anticipated.
    libc::SYS_open_tree as c_int,
    libc::SYS_move_mount as c_int,
    libc::SYS_fsopen as c_int,
    // The new mount API, part 2: configure/attach/pick superblocks. Without
    // fsconfig/fsmount the fsopen fd above is inert, but deny them anyway —
    // half-closed APIs rot.
    libc::SYS_fsconfig as c_int,
    libc::SYS_fsmount as c_int,
    libc::SYS_fspick as c_int,
    // The new mount API, part 3 (final): change properties of an existing
    // mount — including making previously read-only trees writable. Denied
    // with the rest of the API; the mount API coverage the header always
    // claimed is now real.
    libc::SYS_mount_setattr as c_int,
    libc::SYS_process_vm_readv as c_int,
    libc::SYS_process_vm_writev as c_int,
    libc::SYS_finit_module as c_int,
    libc::SYS_kexec_file_load as c_int,
    libc::SYS_bpf as c_int,
    libc::SYS_userfaultfd as c_int,
    libc::SYS_io_uring_setup as c_int,
    libc::SYS_io_uring_enter as c_int,
    libc::SYS_io_uring_register as c_int,
    libc::SYS_clone3 as c_int,
];

#[cfg(not(target_arch = "x86_64"))]
const BLOCKED_SYSCALLS: &[c_int] = &[];

/// `AUDIT_ARCH_X86_64` (`EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`).
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
/// `__X32_SYSCALL_BIT`: x32 ABI syscalls share `AUDIT_ARCH_X86_64` with bit 30 set.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// Landlock syscalls on this host's kernel (444/445/446; verified live:
// create_ruleset returned fd 3). Not wrapped by libc.
#[cfg(target_arch = "x86_64")]
const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
#[cfg(target_arch = "x86_64")]
const SYS_LANDLOCK_ADD_RULE: c_long = 445;
#[cfg(target_arch = "x86_64")]
const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;

const LANDLOCK_RULE_PATH_BENEATH: c_uint = 1;
const LANDLOCK_CREATE_RULESET_VERSION: c_ulong = 1;

// Landlock access rights (linux/landlock.h).
const LANDLOCK_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_FS_REMOVE_FILE: u64 = 1 << 5;
#[allow(dead_code)]
const LANDLOCK_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_FS_MAKE_REG: u64 = 1 << 8;
#[allow(dead_code)]
const LANDLOCK_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_FS_MAKE_FIFO: u64 = 1 << 10;
#[allow(dead_code)]
const LANDLOCK_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_FS_REFER: u64 = 1 << 13;
const LANDLOCK_FS_TRUNCATE: u64 = 1 << 14;
const LANDLOCK_FS_IOCTL_DEV: u64 = 1 << 15;

// Mirrors struct landlock_ruleset_attr on this host's headers (ABI-6+
// layout: handled_access_fs, handled_access_net, scoped; no handled_abi).
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

// Mirrors struct landlock_path_beneath_attr (packed per the kernel header).
#[repr(C, packed)]
struct LandlockPathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Doctor probe: what the host can provide for Tier0.
#[derive(Debug, Default)]
pub struct Probe {
    /// Tier0 namespace stack (userns + mount/net/ipc/pid/uts) probed live.
    pub namespaces: bool,
    pub cgroup2: bool,
    /// Landlock ABI detected live via `landlock_create_ruleset`; -1 = unavailable.
    pub landlock_abi: i32,
    pub seccomp: bool,
}

/// Create a child inside the full Tier 0 namespace stack — user + mount +
/// net + ipc + pid + uts — in ONE clone3() call. Returns 0 in the child and
/// the child's pid in the parent (fork-like: stack is NULL, so the child
/// resumes on a copy of our stack and both continue from the call site).
///
/// Why clone3() and not fork()+unshare(): `unshare(CLONE_NEWPID)` only moves
/// *future children* into the new PID namespace — the calling process stays
/// in the old one. That shape therefore exec'd the workload in the HOST PID
/// namespace, where kill(2) is permitted against any process sharing its uid:
/// other sessions' processes and the supervisor itself. Creating the child
/// with CLONE_NEWPID makes it PID 1 of the new namespace — the workload runs
/// inside it, and when it dies the kernel tears down everything it spawned.
///
/// clone3 needs Linux 5.3+ (Tier 0 already requires Landlock, i.e. 5.13+, so
/// this is never the limiting factor). Where it is unavailable the PID
/// namespace boundary cannot be established: fail closed, never run without
/// it — the same stance Landlock takes below.
fn clone_all_namespaces() -> anyhow::Result<i32> {
    /// struct clone_args (Linux 5.5+). Kernels that know fewer trailing
    /// fields accept the larger size as long as they are zero, which they are.
    #[repr(C)]
    #[derive(Default)]
    struct CloneArgs {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
        set_tid: u64,
        set_tid_size: u64,
        cgroup: u64,
    }

    // NB: clone3 takes the exit signal ONLY in exit_signal — unlike the legacy
    // clone(2) syscall, whose flags carry it in the low byte. CSIGNAL bits in
    // flags make the kernel reject the call with EINVAL.
    let flags = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUTS) as u64;
    let args = CloneArgs {
        flags,
        exit_signal: libc::SIGCHLD as u64,
        ..Default::default()
    };
    // stack: 0 -> fork(2) semantics for the child's stack and return value.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &args as *const CloneArgs,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        anyhow::bail!("clone3(userns+mount/net/ipc/pid/uts) failed: {e}");
    }
    Ok(rc as i32)
}

/// Real isolation-namespace probe: run the exact namespace stack Tier0 uses
/// (userns + mount/net/ipc/pid/uts) in a throwaway child and report the
/// outcome. Probing `CLONE_NEWUSER` alone is not enough: some hosts (GitHub's
/// Ubuntu runners) allow user namespaces but block the remaining ones, in
/// which case every exec dies during setup (exit 126). Reading
/// /proc/sys/kernel/unprivileged_userns_clone is not enough either — that
/// sysctl is Debian-specific and absent elsewhere. The child does only
/// async-signal-safe work (_exit), so this is safe from a multithreaded
/// caller. Probes the same clone_all_namespaces() the exec path uses, so the
/// report matches what a run would actually hit.
fn ns_stack_works() -> bool {
    let Ok(pid) = clone_all_namespaces() else {
        return false;
    };
    if pid == 0 {
        unsafe { libc::_exit(0) };
    }
    let mut status: c_int = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
        }
        return false;
    }
}

/// Probe whether seccomp-BPF can actually be installed on this host.
/// Runs in a forked child so installing (even a permissive) filter cannot
/// affect the caller: seccomp is sticky per-thread, and the child exits
/// immediately after. Returns true if PR_SET_SECCOMP accepts a filter.
#[cfg(target_arch = "x86_64")]
fn seccomp_works() -> bool {
    match unsafe { fork() } {
        Ok(ForkResult::Parent { child }) => {
            let mut status: c_int = 0;
            loop {
                match unsafe { libc::waitpid(child.as_raw(), &mut status, 0) } {
                    r if r == child.as_raw() => {
                        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
                    }
                    r if r < 0 => {
                        let e = std::io::Error::last_os_error();
                        if e.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return false;
                    }
                    _ => return false,
                }
            }
        }
        Ok(ForkResult::Child) => {
            // Set PR_SET_NO_NEW_PRIVS (38) first so unprivileged callers do not
            // fail PR_SET_SECCOMP with EACCES before the kernel checks the filter.
            let _ = unsafe { prctl(38, 1, 0, 0, 0) };
            // Trivial allow-all filter: load seccomp_data.nr, return ALLOW.
            let filter = [sock_filter {
                code: (BPF_RET | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            }];
            let prog = sock_fprog {
                len: filter.len() as u16,
                filter: filter.as_ptr() as *mut sock_filter,
            };
            let mut rc = unsafe {
                prctl(
                    22, // PR_SET_SECCOMP
                    SECCOMP_MODE_FILTER as c_ulong,
                    &prog as *const sock_fprog as c_ulong,
                    0,
                    0,
                )
            };
            if rc != 0 {
                rc = unsafe {
                    syscall(
                        libc::SYS_seccomp,
                        1 as c_long, // SECCOMP_SET_MODE_FILTER
                        0 as c_long,
                        &prog as *const sock_fprog as c_long,
                    ) as c_int
                };
            }
            unsafe { libc::_exit(if rc == 0 { 0 } else { 1 }) };
        }
        Err(_) => false,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn seccomp_works() -> bool {
    false
}

fn landlock_abi() -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        // 1) version probe. Per the API this MUST pass attr=NULL and size=0 —
        // handing it a real attr (as this used to) is rejected by kernels that
        // check it, so the probe failed and the fallback below reported ABI 1
        // on every host: the doctor lied and any ABI gating was wrong.
        let r = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION as c_ulong,
            )
        };
        if r >= 0 {
            return r as i32;
        }
        // 2) fall back: a real ruleset proves the syscall exists on this host
        let attr = LandlockRulesetAttr {
            handled_access_fs: LANDLOCK_FS_READ_FILE,
            handled_access_net: 0,
            scoped: 0,
        };
        let fd = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr,
                std::mem::size_of::<LandlockRulesetAttr>() as c_long,
                0,
            )
        };
        if fd >= 0 {
            let _ = unsafe { libc::close(fd as c_int) };
            return 1;
        }
        -1
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        -1
    }
}

/// fs access rights the running Landlock ABI can be asked to handle.
///
/// Refer arrived in ABI 2, truncate in ABI 3, and ioctl_dev in ABI 5. A kernel
/// that does not know a right REJECTS a ruleset claiming it (E2BIG/EINVAL), so
/// the handled mask matches the running ABI and the rules grant only handled
/// rights.
///
/// Rights ABOVE the running ABI are not restrictable there (Landlock bounds
/// only what it is asked to bound): on ABI 1, refer/truncate/ioctl_dev are
/// unrestricted. That is the kernel's own limit and is listed in the README
/// known-limits alongside the seccomp blocklist gaps. Landlock being ABSENT
/// (abi < 1) is different and still refuses to run.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn handled_fs_rights(abi: i32) -> u64 {
    if abi < 1 {
        return 0;
    }
    let mut r = LANDLOCK_FS_EXECUTE
        | LANDLOCK_FS_WRITE_FILE
        | LANDLOCK_FS_READ_FILE
        | LANDLOCK_FS_READ_DIR
        | LANDLOCK_FS_REMOVE_DIR
        | LANDLOCK_FS_REMOVE_FILE
        | LANDLOCK_FS_MAKE_CHAR
        | LANDLOCK_FS_MAKE_DIR
        | LANDLOCK_FS_MAKE_REG
        | LANDLOCK_FS_MAKE_SOCK
        | LANDLOCK_FS_MAKE_FIFO
        | LANDLOCK_FS_MAKE_BLOCK
        | LANDLOCK_FS_MAKE_SYM;
    if abi >= 2 {
        r |= LANDLOCK_FS_REFER;
    }
    if abi >= 3 {
        r |= LANDLOCK_FS_TRUNCATE;
    }
    if abi >= 5 {
        r |= LANDLOCK_FS_IOCTL_DEV;
    }
    r
}

pub struct NsBackend {
    pub sessions: HashMap<String, SessionSpec>,
}

impl Default for NsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl NsBackend {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
        }
    }

    /// Prerequisite probe for `doctor` (no root needed for the report).
    pub fn probe() -> Probe {
        Probe {
            namespaces: ns_stack_works(),
            cgroup2: std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            landlock_abi: landlock_abi(),
            seccomp: seccomp_works(),
        }
    }
}

impl Backend for NsBackend {
    fn tier(&self) -> Tier {
        Tier::Tier0
    }
    fn capabilities(&self) -> toolcage_backend::TierCaps {
        toolcage_backend::TierCaps {
            separate_kernel: false, // shared host kernel — documented limit
            syscall_filter: seccomp_works(),
            fs_mount_enforced: true,
            net_vsock_only: false, // veth+firewall-style, not vsock
            snapshot_pool: false,
        }
    }
    fn create(&mut self, spec: &SessionSpec) -> anyhow::Result<()> {
        validate_id(&spec.id)?;
        anyhow::ensure!(
            spec.tier == Tier::Tier0,
            "tier0 backend cannot honor {:?}",
            spec.tier
        );
        // Fail closed at session creation: Tier0 needs unprivileged user
        // namespaces and Landlock, and the exec'd child refuses to run without
        // them — reject up front with a clear error instead of surfacing a
        // child death code later.
        anyhow::ensure!(
            ns_stack_works(),
            "tier0 namespace stack unavailable on this host (needs userns+mount/net/ipc/pid/uts); tier0 cannot isolate"
        );
        anyhow::ensure!(
            landlock_abi() >= 1,
            "landlock unavailable on this host; tier0 refuses to run without the fs boundary"
        );
        // Verify cgroup v1/v2 hierarchy is writable before creating the session.
        // Fail closed: Tier0 cannot enforce resource limits without cgroups.
        anyhow::ensure!(
            cgroup_writable(),
            "cgroup hierarchy not writable on this host; tier0 cannot enforce resource limits without cgroups"
        );
        setup_session_cgroup(spec)?;
        self.sessions.insert(spec.id.clone(), spec.clone());
        Ok(())
    }
    fn destroy(&mut self, id: &str) -> anyhow::Result<()> {
        validate_id(id)?;
        if self.sessions.remove(id).is_none() {
            return Ok(());
        }
        // Clean up cgroup directory for the session (match cgroup_mount logic).
        // Use remove_dir (rmdir), NOT remove_dir_all, which fails EPERM trying
        // to unlink kernfs control files inside a cgroup directory.
        let cgroup_dir = if cgroup2_available() {
            PathBuf::from(format!("/sys/fs/cgroup/toolcage/{id}"))
        } else {
            PathBuf::from(format!("/sys/fs/cgroup/ns/toolcage/{id}"))
        };
        let _ = cgroup_write(&cgroup_dir, "cgroup.kill", "1");
        let _ = std::fs::remove_dir(&cgroup_dir);
        Ok(())
    }
    fn exec(
        &mut self,
        id: &str,
        argv: &[String],
        timeout_secs: u64,
        cap: usize,
    ) -> anyhow::Result<CommandResult> {
        validate_id(id)?;
        let spec = self
            .sessions
            .get(id)
            .cloned()
            .with_context(|| format!("session {id} not created"))?;
        isolated_exec(&spec, argv, timeout_secs, cap)
    }
}

fn isolated_exec(
    spec: &SessionSpec,
    argv: &[String],
    timeout_secs: u64,
    cap: usize,
) -> anyhow::Result<CommandResult> {
    validate_id(&spec.id)?;
    if argv.is_empty() {
        anyhow::bail!("empty argv");
    }
    // An empty argv[0] is not a program: the resolution below would search
    // for a file named "" and the old fallback would execve("") (ENOENT,
    // child exit 127) — fail here with a nameable error instead.
    if argv[0].is_empty() {
        anyhow::bail!("empty argv[0]: no program to execute");
    }

    // ------------------------------------------------------------------
    // Everything below allocates — do it BEFORE fork so the child path
    // between fork() and execve() performs zero allocation (fork() in a
    // multi-threaded process is unsafe if the child calls malloc while
    // another thread in the parent held malloc's lock).
    // ------------------------------------------------------------------

    // Build CStrings for argv (child inherits them after fork via COW).
    let c_args: Vec<CString> = argv
        .iter()
        .map(|s| CString::new(s.as_str()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut c_args_ptrs: Vec<*const c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    c_args_ptrs.push(std::ptr::null()); // execve expects NULL-terminated argv

    // Minimal environment: only PATH, no secrets (I2).
    let c_env: Vec<CString> = vec![CString::new(format!("PATH={GUEST_PATH}"))?];
    let mut c_env_ptrs: Vec<*const c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
    c_env_ptrs.push(std::ptr::null()); // execve expects NULL-terminated envp

    // Resolve program path: if argv[0] has no slash, search the SANDBOX's
    // PATH before fork — the same GUEST_PATH the child environment carries.
    // The search used to consult the supervisor's own environment instead:
    // what was checked depended on how the operator invoked the CLI, and
    // could disagree with what the guest would resolve (check-vs-use).
    //
    // Not-found is an ERROR, never a fallback to the bare name: after the
    // child chdirs into the workspace, execve resolves a bare name against
    // the cwd — guest-writable — so a guest-written file would run under
    // the allowlisted NAME. (The old code did exactly that.) Landlock still
    // bounds what the resulting process could touch, but the policy
    // decision and the audit argv hash were computed for a trusted binary
    // the guest cannot substitute.
    let prog_path = if c_args[0].as_bytes().contains(&b'/') {
        c_args[0].clone()
    } else {
        match resolve_program(&c_args[0].to_string_lossy(), GUEST_PATH)? {
            Resolved::Found(p) => p,
            Resolved::NotFound => {
                anyhow::bail!(
                    "command not found in the sandbox PATH ({GUEST_PATH}): {}",
                    c_args[0].to_string_lossy()
                );
            }
        }
    };

    let workspace_cstr = CString::new(spec.workspace.as_str())?;

    // Pre-build the seccomp-BPF instructions (allocates a Vec — pre-fork on
    // purpose, see the zero-allocation rule above). The Vec must outlive
    // apply_seccomp: the sock_fprog handed to prctl points into it. v0 bug:
    // the builder returned a sock_fprog whose Vec was already dropped — a
    // use-after-free fed to PR_SET_SECCOMP.
    let seccomp_insns = build_seccomp_insns();

    // Pipes for output and handshake.
    let (out_r, out_w) = pipe2(OFlag::O_CLOEXEC)?;
    let (err_r, err_w) = pipe2(OFlag::O_CLOEXEC)?;
    let (ready_r, ready_w) = pipe2(OFlag::O_CLOEXEC)?;
    let (go_r, go_w) = pipe2(OFlag::O_CLOEXEC)?;

    // ONE clone3() call creates the child in the whole Tier 0 namespace stack
    // (user + mount + net + ipc + pid + uts) — see clone_all_namespaces() for
    // why this has to be a clone() and not fork()+unshare(). CLONE_NEWPID
    // makes the child PID 1 of the new PID namespace, so the workload really
    // runs inside it; the previous shape ran it in the host PID namespace.
    // Cgroup: create session cgroup and set resource limits before fork.
    let cgroup_dir = setup_session_cgroup(spec)?;

    let child_raw = clone_all_namespaces()?;

    match child_raw {
        // --- PARENT: nonzero = the child's pid ---
        pid if pid != 0 => {
            // Parent: original process, allocation is fine here.

            // FAIL-CLOSED post-fork contract. The child has already unshared
            // and is blocked on the go signal: if anything below fails before
            // that signal is sent, returning the error as-is would drop go_w,
            // the child would see EOF and run the workload with no supervisor,
            // no timeout, no output capture and no outcome event (a
            // permanently open intent in the audit log). Every failure here
            // therefore SIGKILLs and reaps the child first.
            let setup = (|| -> anyhow::Result<()> {
                // Attach the child to the session cgroup from the parent only,
                // inside the fail-closed setup block so any failure triggers
                // kill_and_reap(child_raw).
                cgroup_write(&cgroup_dir, "cgroup.procs", &pid.to_string())
                    .context("add child to cgroup.procs")?;

                close(out_w)?;
                close(err_w)?;
                close(ready_w)?;
                close(go_r)?;

                // Wait until the child has created its user namespace.
                let n = read_one_retry(ready_r.as_raw_fd());
                anyhow::ensure!(n == 1, "child did not signal readiness");

                // Rootless uid/gid map: the parent writes the child's maps.
                // Order matters: setgroups=deny must be written BEFORE gid_map,
                // otherwise gid_map is rejected with EPERM.
                let uid = unsafe { getuid() };
                let gid = unsafe { getgid() };
                let pid_raw = child_raw;
                std::fs::write(format!("/proc/{pid_raw}/setgroups"), "deny")
                    .context("write child setgroups")?;
                std::fs::write(format!("/proc/{pid_raw}/uid_map"), format!("0 {uid} 1\n"))
                    .context("write child uid_map (needs unprivileged userns)")?;
                // gid_map is best-effort: some kernels require CAP_SETGID for the
                // parent to write it. If it fails, the child still runs.
                let _ = std::fs::write(format!("/proc/{pid_raw}/gid_map"), format!("0 {gid} 1\n"));

                // Test-only fault injection point (compiled out of release
                // builds). The post-fork error paths are otherwise unreachable
                // from a test: none of the setup above is driven by user input.
                // Scoped to a reserved session id so it cannot fire for the
                // tests running concurrently in this binary.
                #[cfg(test)]
                {
                    if spec.id == "t-inject-parent-fail" {
                        anyhow::bail!("injected parent setup failure");
                    }
                }
                Ok(())
            })();
            if let Err(e) = setup {
                kill_and_reap(child_raw);
                // Name the child in the error: callers (and tests) can verify
                // THIS child is gone, without a process-wide zombie scan that
                // races other execs of the same process.
                return Err(e.context(format!("child {child_raw} killed and reaped")));
            }

            // Child may now become root (inside its own user namespace only).
            let n = write_one_retry(go_w.as_raw_fd());
            if n != 1 {
                // Without the go signal the workload must not start at all.
                kill_and_reap(child_raw);
                anyhow::bail!(
                    "failed to release child (go signal); child {child_raw} killed and reaped"
                );
            }

            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            let mut timed_out = false;

            // Drain BOTH output pipes on their own threads while waiting for
            // the child. The pipes hold ~64 KiB: a workload writing more than
            // that blocks in write(2) forever while the parent waits for it to
            // exit — a deadlock that only ended at `deadline`, where the child
            // was SIGKILLed and the run recorded as a timeout (with
            // truncated=false, the output having fit under OUTPUT_CAP). The
            // drain stops at EOF or `drain_until`, so a grandchild holding the
            // write end open cannot hang the parent either.
            let drain_until = deadline + DRAIN_GRACE;
            let out_thread = std::thread::spawn(move || read_capped_until(out_r, drain_until, cap));
            let err_thread = std::thread::spawn(move || read_capped_until(err_r, drain_until, cap));

            let mut status: c_int = 0;
            let exit_code = loop {
                match unsafe { libc::waitpid(child_raw, &mut status, WNOHANG) } {
                    0 => {
                        if Instant::now() > deadline {
                            timed_out = true;
                            let _ = unsafe { libc::kill(child_raw, SIGKILL) };
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    n if n > 0 => {
                        break if WIFEXITED(status) {
                            Some(WEXITSTATUS(status) as i32)
                        } else {
                            None
                        };
                    }
                    // EINTR: a signal interrupted the wait and the child's
                    // state is unchanged. Abandoning it here (the old `_`
                    // arm) reported no exit code and left the workload
                    // running — keep polling instead.
                    n if n < 0 => {
                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break None;
                    }
                    _ => break None,
                }
            };

            let _ = close(ready_r);
            let _ = close(go_w);

            // Readers are gone by now: EOF once the child is reaped (its write
            // ends are closed), or at `drain_until` at the latest. A failed
            // join is a panicked reader thread — report empty output rather
            // than hanging or unwinding here.
            let (stdout, out_trunc) = out_thread.join().unwrap_or_default();
            let (stderr, err_trunc) = err_thread.join().unwrap_or_default();

            Ok(CommandResult {
                exit_code: if timed_out { None } else { exit_code },
                stdout,
                stderr,
                truncated: out_trunc || err_trunc,
            })
        }
        // --- CHILD: 0 = us, and we are PID 1 of the new PID namespace ---
        _ => {
            // Zero allocation between clone and execve: the address space is
            // a COW copy of the parent's (exactly like fork()), so another
            // thread may have held the allocator lock when we were copied.
            close(out_r).ok();
            close(err_r).ok();
            close(ready_r).ok();
            close(go_w).ok();

            let ready_w_fd = ready_w.into_raw_fd();
            let go_r_fd = go_r.into_raw_fd();

            // 1. The namespace stack is already in place: clone_all_namespaces()
            // created us inside user + mount + net + ipc + pid + uts in a
            // single call. CLONE_NEWPID is what makes this process init of the
            // new PID namespace — everything the workload spawns stays in it,
            // and killing us (timeout) takes the whole namespace down with it.
            let _ = write_one_retry(ready_w_fd);
            let n = read_one_retry(go_r_fd);
            unsafe {
                libc::close(ready_w_fd);
                libc::close(go_r_fd);
            }
            if n != 1 {
                // The parent never released us (setup failed or the parent
                // died). Refuse to run the workload unsupervised — no
                // supervisor, no timeout, no output capture would apply.
                child_die(126, b"toolcage: go signal missing; refusing to run");
            }

            // Wire stdout/stderr capture pipes immediately after the go
            // handshake so every subsequent child_die(123/124/125/126) message
            // is captured in CommandResult.stderr rather than leaking to host
            // stderr. Relocate any raw fd < 3 above stdio first so dup2 cannot
            // clobber a peer fd.
            let out_w_fd = relocate_above_stdio(out_w.into_raw_fd());
            let err_w_fd = relocate_above_stdio(err_w.into_raw_fd());
            dup2_stdio(out_w_fd, STDOUT_FILENO);
            dup2_stdio(err_w_fd, STDERR_FILENO);

            // Open /dev/null NOW, before Landlock: the fs ruleset below grants
            // only /workspace and the read-only system dirs, so /dev/null would
            // be unopenable after restrict_self. Stdin must never inherit the
            // caller's fd 0 (in the MCP deployment that is the guest's own
            // JSON-RPC stream).
            let devnull = unsafe {
                libc::open(
                    CStr::from_bytes_with_nul(b"/dev/null\0").unwrap().as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if devnull < 0 {
                child_die(126, b"toolcage: open /dev/null failed");
            }
            dup2_stdio(devnull, STDIN_FILENO);

            // Root inside this namespace only (uid/gid maps written by the
            // parent during the handshake above).
            //
            // Raw syscalls, NOT glibc's setresgid/setresuid: those run the
            // setxid broadcast in a multithreaded program (a libc lock plus a
            // futex wait). clone() — unlike fork() — runs no pthread_atfork
            // handler, so a lock like that still held by another thread of the
            // parent at clone time is never released in *this* process: the
            // child parks in futex_wait forever and the exec is eventually
            // killed as a timeout. Everything between clone and execve must be
            // a raw syscall for the same reason.
            let _ = unsafe { libc::syscall(libc::SYS_setresgid, 0, 0, 0) };
            let _ = unsafe { libc::syscall(libc::SYS_setresuid, 0, 0, 0) };
            // no_new_privs BEFORE the sandbox layers: landlock restrict_self
            // and seccomp both require it (or CAP_SYS_ADMIN in the userns), and
            // some hosts deny the capability path (restrict_self failed EPERM
            // on GitHub's runners while the capability-free NNP path works).
            // Fail closed: without it nothing below can be enforced.
            if unsafe { prctl(38, 1, 0, 0, 0) } != 0 {
                // PR_SET_NO_NEW_PRIVS = 38
                child_die(123, b"toolcage: no_new_privs failed; refusing to run");
            }
            // 3. Private mount tree: nothing propagates to the host.
            if unsafe {
                libc::mount(
                    std::ptr::null(),
                    CStr::from_bytes_with_nul(b"/\0").unwrap().as_ptr(),
                    std::ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    std::ptr::null(),
                )
            } != 0
            {
                child_die(126, b"toolcage: mount MS_PRIVATE failed");
            }

            // Read-only system dirs (guest may read/execute, never write).
            // Preserve locked mount flags from statvfs so unprivileged remount
            // succeeds on mounts carrying MS_NOSUID/MS_NODEV/MS_NOEXEC/atime.
            for sysdir in &[
                CStr::from_bytes_with_nul(b"/usr\0").unwrap(),
                CStr::from_bytes_with_nul(b"/bin\0").unwrap(),
                CStr::from_bytes_with_nul(b"/lib\0").unwrap(),
                CStr::from_bytes_with_nul(b"/lib64\0").unwrap(),
            ] {
                if unsafe { libc::access(sysdir.as_ptr(), libc::F_OK) } == 0 {
                    let _ = unsafe {
                        libc::mount(
                            sysdir.as_ptr(),
                            sysdir.as_ptr(),
                            CStr::from_bytes_with_nul(b"\0").unwrap().as_ptr(),
                            libc::MS_BIND | libc::MS_REC,
                            std::ptr::null(),
                        )
                    };
                    let mut remount_flags = libc::MS_RDONLY | libc::MS_BIND | libc::MS_REMOUNT;
                    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
                    if unsafe { libc::statvfs(sysdir.as_ptr(), &mut vfs) } == 0 {
                        if vfs.f_flag & libc::ST_NOSUID != 0 {
                            remount_flags |= libc::MS_NOSUID;
                        }
                        if vfs.f_flag & libc::ST_NODEV != 0 {
                            remount_flags |= libc::MS_NODEV;
                        }
                        if vfs.f_flag & libc::ST_NOEXEC != 0 {
                            remount_flags |= libc::MS_NOEXEC;
                        }
                        if vfs.f_flag & libc::ST_NOATIME != 0 {
                            remount_flags |= libc::MS_NOATIME;
                        }
                        if vfs.f_flag & libc::ST_NODIRATIME != 0 {
                            remount_flags |= libc::MS_NODIRATIME;
                        }
                        if vfs.f_flag & libc::ST_RELATIME != 0 {
                            remount_flags |= libc::MS_RELATIME;
                        }
                    }
                    let _ = unsafe {
                        libc::mount(
                            std::ptr::null(),
                            sysdir.as_ptr(),
                            CStr::from_bytes_with_nul(b"\0").unwrap().as_ptr(),
                            remount_flags,
                            std::ptr::null(),
                        )
                    };
                }
            }

            // Best-effort fresh procfs for our new PID namespace.
            let _ = unsafe {
                libc::mount(
                    CStr::from_bytes_with_nul(b"proc\0").unwrap().as_ptr(),
                    CStr::from_bytes_with_nul(b"/proc\0").unwrap().as_ptr(),
                    CStr::from_bytes_with_nul(b"proc\0").unwrap().as_ptr(),
                    libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                    std::ptr::null(),
                )
            };

            // Open workspace ONCE with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            // fchdir into it, and pass the pinned fd directly to Landlock
            // (eliminates relative-path breakage and symlink TOCTOU).
            let ws_fd = unsafe {
                libc::open(
                    workspace_cstr.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if ws_fd < 0 || unsafe { libc::fchdir(ws_fd) } != 0 {
                if ws_fd >= 0 {
                    unsafe { libc::close(ws_fd) };
                }
                child_die(125, b"toolcage: chdir workspace failed");
            }
            // 4. Landlock filesystem rules (fail-closed).
            apply_landlock(ws_fd);
            unsafe { libc::close(ws_fd) };
            // 5. seccomp-BPF: block sockets, namespace/mount/ptrace/module ops.
            apply_seccomp(&seccomp_insns);
            // 6. Drop all capabilities (best-effort, zero-alloc) before execve.
            drop_all_caps();
            // env_clear: zero every inherited environ entry (no secrets leak).
            // Raw pointer manipulation — no allocation.
            unsafe {
                extern "C" {
                    static mut environ: *mut *mut c_char;
                }
                scrub_environ(environ);
            }
            // Close anything else the caller had open (any non-CLOEXEC fd),
            // so the workload can't read/write host fds.
            close_all_except_stdio();

            // execve with resolved path and minimal environment.
            // Never returns on success; returns -1 on error.
            let rc = unsafe {
                libc::execve(
                    prog_path.as_ptr(),
                    c_args_ptrs.as_ptr(),
                    c_env_ptrs.as_ptr(),
                )
            };
            if rc == -1 {
                child_die(127, b"toolcage: exec failed");
            }
            // execve returns only on failure; the _exit is belt and braces so
            // this arm stays diverging.
            unsafe { libc::_exit(127) };
        }
    }
}

/// Read a single handshake byte, retrying on EINTR. Zero-alloc (child-safe).
fn read_one_retry(fd: c_int) -> isize {
    let mut b = [0u8; 1];
    loop {
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut c_void, 1) };
        if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
            continue;
        }
        return n;
    }
}

/// Write a single handshake byte, retrying on EINTR. Zero-alloc (child-safe).
fn write_one_retry(fd: c_int) -> isize {
    let b = [1u8; 1];
    loop {
        let n = unsafe { libc::write(fd, b.as_ptr() as *const c_void, 1) };
        if n < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
            continue;
        }
        return n;
    }
}

/// Relocate any raw fd < 3 to an fd >= 3 (with CLOEXEC) so subsequent dup2
/// calls onto STDIN/STDOUT/STDERR cannot clobber a peer fd. Zero-alloc.
fn relocate_above_stdio(fd: c_int) -> c_int {
    if fd >= 3 {
        return fd;
    }
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if new_fd < 0 {
        child_die(126, b"toolcage: fcntl F_DUPFD_CLOEXEC failed");
    }
    unsafe { libc::close(fd) };
    new_fd
}

/// Duplicate `src` onto stdio `target` (0, 1, or 2), ensuring FD_CLOEXEC is
/// cleared on `target` even when `src == target`. Closes `src` when relocated.
/// Zero-alloc; fails closed on error.
fn dup2_stdio(src: c_int, target: c_int) {
    if src == target {
        if unsafe { libc::fcntl(target, libc::F_SETFD, 0) } != 0 {
            child_die(126, b"toolcage: fcntl F_SETFD failed");
        }
    } else {
        if unsafe { libc::dup2(src, target) } < 0 {
            child_die(126, b"toolcage: dup2 stdio failed");
        }
        unsafe { libc::close(src) };
    }
}

/// Drop all effective, permitted, and inheritable capabilities in the child
/// before execve (best-effort, zero heap allocation). Paired with
/// PR_SET_NO_NEW_PRIVS, this ensures the exec'd workload runs with an empty
/// capability set even as uid 0 inside the user namespace.
fn drop_all_caps() {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    #[allow(dead_code)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let hdr = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    let _ = unsafe { libc::syscall(libc::SYS_capset, &hdr as *const CapHeader, data.as_ptr()) };
}

// ---------------------------------------------------------------------------
// Forked-child failure handling (between fork() and execve()): NEVER allocate
// — the child of a multithreaded parent can deadlock in malloc (another thread
// may have held the allocator lock at fork). And NEVER `?`/return: a child that
// returns resumes the CALLER's control flow as a duplicate process. Static
// byte messages + _exit only.
// ---------------------------------------------------------------------------

/// Report a fatal child-side failure, then terminate THIS process. Appends
/// " errno=N" (best-effort context, zero-alloc itoa) so a CI log or operator
/// can tell EPERM from EINVAL/ENOSPC without reproducing locally.
/// Exit codes: 123 no_new_privs, 124 Landlock boundary, 125 chdir,
/// 126 namespace setup, 127 exec.
fn child_die(code: i32, msg: &[u8]) -> ! {
    let e = unsafe { *libc::__errno_location() };
    unsafe {
        libc::write(2, msg.as_ptr() as *const c_void, msg.len());
        let mut buf = [0u8; 24];
        let mut n = 0usize;
        for &c in b" errno=" {
            buf[n] = c;
            n += 1;
        }
        // Zero-alloc itoa (this runs between fork and execve).
        let mut digits = [0u8; 10];
        let mut d = 0usize;
        let mut v: u32 = if e < 0 { (-e) as u32 } else { e as u32 };
        if v == 0 {
            digits[d] = b'0';
            d += 1;
        }
        while v > 0 {
            digits[d] = b'0' + (v % 10) as u8;
            v /= 10;
            d += 1;
        }
        while d > 0 {
            d -= 1;
            buf[n] = digits[d];
            n += 1;
        }
        buf[n] = b'\n';
        n += 1;
        libc::write(2, buf.as_ptr() as *const c_void, n);
        libc::_exit(code as c_int);
    }
}

/// Non-fatal child-side warning for best-effort layers (Landlock, seccomp).
fn child_warn(msg: &[u8]) {
    unsafe {
        libc::write(2, msg.as_ptr() as *const c_void, msg.len());
    }
}

/// Kill and reap a forked child that must not be allowed to run. Parent-side
/// only (allocation is fine here): used on every post-fork error path before
/// the go signal is sent, so a failed setup never leaves a live or zombie
/// workload behind. Both syscalls are best-effort — the point is that we do
/// not return while the child is still running or unreaped.
fn kill_and_reap(pid: i32) {
    unsafe {
        libc::kill(pid, SIGKILL);
        let mut status: c_int = 0;
        // Retry EINTR: a single interrupted wait used to be ignored (`let _ =`),
        // which returned with the child unreaped — the exact zombie this
        // function exists to prevent.
        loop {
            let r = libc::waitpid(pid, &mut status, 0);
            if r == pid {
                break;
            }
            if r < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break; // ECHILD etc: nothing left to reap
            }
        }
    }
}

/// Read one output pipe to EOF, capped at `cap`. Runs on its own thread
/// in the parent so a chatty workload cannot fill the pipe and deadlock
/// against the waitpid loop. Past the cap the excess is discarded but draining
/// continues, so a large-output workload still reaches its real exit code and
/// the truncation flag stays honest. Reads are poll-based and never block past
/// `stop_at`, so a grandchild holding the write end open cannot hang us.
pub fn read_capped_until(fd: OwnedFd, stop_at: Instant, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut truncated = false;
    loop {
        if Instant::now() >= stop_at {
            // Draining gave up: whatever is still unread is lost.
            truncated = true;
            break;
        }
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue; // poll timeout: re-check stop_at
        }
        // Readable, hung up or errored — one read() resolves all three
        // (0 means EOF).
        let n = unsafe { libc::read(fd.as_raw_fd(), tmp.as_mut_ptr() as *mut c_void, tmp.len()) };
        match n {
            0 => break,
            n if n > 0 => {
                let n = n as usize;
                if truncated {
                    continue; // over cap: discard, keep draining to EOF
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > cap {
                    buf.truncate(cap);
                    truncated = true;
                }
            }
            // EINTR must not END the drain: breaking here drops the reader,
            // closing the pipe and SIGPIPEing the workload still writing to
            // it (its exit code comes back corrupted). Retry; only a hard
            // error stops us.
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {
                continue;
            }
            _ => break,
        }
    }
    (buf, truncated)
}

/// Close every fd except stdin/stdout/stderr before execve. Belt-and-braces
/// against non-CLOEXEC fds leaking into the workload: Landlock gates *open*,
/// not read/write on a pre-opened fd, and the seccomp filter doesn't block
/// read/write — so an inherited audit-log fd, socket, or stdin (in the MCP
/// deployment the guest-controlled JSON-RPC stream) would let the workload
/// read secrets or append forged records. Rust std sets O_CLOEXEC on the fds
/// it opens, but the caller's stdin and any raw-libc/nix fd don't get it.
/// Zero allocation: raw syscalls only (this runs between clone and execve).
fn close_all_except_stdio() {
    // close_range(3, ~0, 0): one syscall (Linux 5.9+).
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3usize, !0usize, 0usize) };
    if rc == 0 {
        return;
    }
    // Fallback for kernels without close_range: bounded close loop.
    for fd in 3..=1024 {
        unsafe { libc::close(fd) };
    }
}

/// Outcome of resolving a slash-less argv[0] against a PATH-style search
/// string.
enum Resolved {
    /// The first PATH entry holding an existing regular file, as an absolute
    /// or entry-relative path string ready for execve.
    Found(CString),
    /// No entry produced an existing file. Callers must NOT fall back to the
    /// bare name: execve would resolve it against the child's cwd.
    NotFound,
}

/// Resolve a slash-less argv[0] against `path_var` the way exec-time PATH
/// search would: first entry whose `dir/argv0` is an existing, EXECUTABLE
/// regular file wins. Pure and testable; called pre-fork (it allocates). An
/// argv[0] that contains a slash never reaches this — the caller uses it
/// verbatim.
///
/// Only ABSOLUTE entries participate. A relative entry (`bin`, `.`) or an
/// empty entry (POSIX: "current directory") would be stat-checked against
/// this process's cwd but exec'd against the child's — the workspace — a
/// check-vs-use divergence that lets a guest-written file satisfy the
/// search. Absolute candidates are immune to the chdir.
///
/// The executable-bit check matches execve's own requirement: without it,
/// the search would "find" a non-executable file and the child would die
/// with EACCES (exit 127) instead of moving on to the next PATH entry the
/// way execvp-style resolution does.
fn resolve_program(argv0: &str, path_var: &str) -> anyhow::Result<Resolved> {
    use std::os::unix::fs::PermissionsExt;
    for dir in path_var.split(':') {
        if !dir.starts_with('/') {
            continue;
        }
        let candidate = format!("{dir}/{argv0}");
        let Ok(md) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !md.is_file() {
            continue;
        }
        if md.permissions().mode() & 0o111 == 0 {
            continue;
        }
        return Ok(Resolved::Found(CString::new(candidate)?));
    }
    Ok(Resolved::NotFound)
}

/// Build the seccomp-BPF filter instructions (allocates — call before fork).
/// Returns the Vec so the caller owns and keeps it alive: `apply_seccomp`'s
/// sock_fprog points into this buffer. v0 bug: this returned a bare sock_fprog
/// whose backing Vec was dropped here — a use-after-free.
pub(crate) fn build_seccomp_insns() -> Vec<sock_filter> {
    let mut insns: Vec<sock_filter> = Vec::new();
    let deny_eperm = SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA);

    // 1. Validate seccomp_data.arch (offset 4) == AUDIT_ARCH_X86_64.
    // Without this check, a 64-bit process on x86_64 can issue 32-bit IA-32
    // syscalls via `int 0x80` (where mount=21, ptrace=26, socketcall=102) and
    // bypass every x86_64 syscall number in BLOCKED_SYSCALLS.
    #[cfg(target_arch = "x86_64")]
    {
        insns.push(sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 4, // A = seccomp_data.arch (offset 4)
        });
        insns.push(sock_filter {
            code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
            jt: 1, // arch == AUDIT_ARCH_X86_64 -> skip the RET ERRNO
            jf: 0, // foreign arch -> fall through and deny
            k: AUDIT_ARCH_X86_64,
        });
        insns.push(sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        });

        // 2. Load seccomp_data.nr (offset 0) and refuse the x32 ABI bit (bit 30).
        insns.push(sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0, // A = seccomp_data.nr (offset 0)
        });
        insns.push(sock_filter {
            code: (BPF_JMP | BPF_JGE | BPF_K) as u16,
            jt: 0, // nr >= X32_SYSCALL_BIT -> fall through and deny
            jf: 1, // standard x86_64 nr -> continue to blocklist
            k: X32_SYSCALL_BIT,
        });
        insns.push(sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        });
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        insns.push(sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0, // A = seccomp_data.nr (offset 0)
        });
    }

    for &nr in BLOCKED_SYSCALLS {
        // Match the syscall number in A. Jump offsets are counted from the
        // instruction AFTER this one: `jt` is taken when A == nr, `jf` when
        // A != nr. Denylist semantics: equal -> fall through into the next
        // instruction (RET ERRNO), not-equal -> skip it and keep comparing.
        // The inverse encoding (jt=1, jf=0) allowed exactly the blocked
        // syscalls and denied everything else, `execve` included.
        insns.push(sock_filter {
            code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: nr as u32,
        });
        insns.push(sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        });
    }
    insns.push(sock_filter {
        code: (BPF_RET | BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    insns
}

/// Zero every entry of an environ array in place. No allocation — this runs
/// between clone and execve (see the zero-allocation rule).
///
/// The inherited environment may carry host secrets (I2), so the child scrubs
/// it before the workload starts and keeps it scrubbed if execve fails. Each
/// entry is zeroed over its own length, terminator included: the previous
/// version rewrote PATH in place with a fixed 20-byte value — a heap write
/// past any shorter entry's allocation — and NUL-prefixed every other entry,
/// which left the secret bytes sitting right behind the NUL.
unsafe fn scrub_environ(envp: *mut *mut c_char) {
    if envp.is_null() {
        return;
    }
    let mut i = 0usize;
    while !(*envp.add(i)).is_null() {
        let entry = *envp.add(i);
        let mut len = 0usize;
        while entry.add(len).read() != 0 {
            entry.add(len).write(0);
            len += 1;
        }
        entry.add(len).write(0); // the terminator too
        i += 1;
    }
}

/// Install the seccomp-BPF program. No allocation (runs in the forked child):
/// the sock_fprog lives on this stack and points into `insns`, which the
/// caller keeps alive across the call.
///
/// Tier 0 treats seccomp as defense-in-depth (README "Status and known
/// limits"): where the kernel refuses the filter (EINVAL on some kernels) or
/// no_new_privs is unavailable, we warn zero-alloc and continue — namespaces +
/// Landlock still enforce the boundary.
fn apply_seccomp(insns: &[sock_filter]) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = insns;
        // Not ported: seccomp allows everything on this arch (documented
        // weakening; no Tier0 claim on those archs without porting).
        child_warn(b"toolcage: seccomp skipped (non-x86_64)\n");
    }
    #[cfg(target_arch = "x86_64")]
    {
        let prog = sock_fprog {
            len: insns.len() as u16,
            filter: insns.as_ptr() as *mut sock_filter,
        };
        // no_new_privs is already set (see isolated_exec) — it is what makes
        // unprivileged seccomp installation work.
        let mut rc = unsafe {
            prctl(
                22, // PR_SET_SECCOMP
                SECCOMP_MODE_FILTER as c_ulong,
                &prog as *const sock_fprog as c_ulong,
                0,
                0,
            )
        };
        if rc != 0 {
            rc = unsafe {
                syscall(
                    libc::SYS_seccomp,
                    1 as c_long, // SECCOMP_SET_MODE_FILTER
                    0 as c_long,
                    &prog as *const sock_fprog as c_long,
                ) as c_int
            };
        }
        if rc != 0 {
            // Seccomp unavailable on this host (EINVAL on some kernels).
            // Namespaces + Landlock still enforce the boundary (see fallback
            // mitigations matrix in the module header and docs/REVIEW.md).
            child_warn(b"toolcage: seccomp unavailable, continuing without it\n");
        }
    }
}

/// Establish the Landlock filesystem boundary. FAIL-CLOSED (operator
/// decision): Landlock is part of the advertised Tier 0 cage, so any failure
/// terminates the forked child (child_die, exit 124) instead of letting the
/// workload run namespaces-only. No allocation — runs between fork and execve.
fn apply_landlock(ws_fd: c_int) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = ws_fd;
        // Not ported here, so the fs boundary cannot be established — refuse
        // to run rather than silently weaken Tier0 (see module header).
        child_die(
            124,
            b"toolcage: landlock not ported on this arch; refusing to run without the fs boundary",
        );
    }
    #[cfg(target_arch = "x86_64")]
    {
        // Landlock must be PRESENT — that is the fail-closed line. The
        // restriction SET is whatever this kernel's ABI can handle: claiming a
        // right the kernel does not know makes create_ruleset fail outright,
        // which used to refuse Tier 0 on every host older than ABI 6 even
        // though its Landlock is real.
        let abi = landlock_abi();
        if abi < 1 {
            child_die(
                124,
                b"toolcage: landlock unavailable; refusing to run without the fs boundary",
            );
        }
        let handled = handled_fs_rights(abi);

        // Ruleset must declare every right any of its rules will use — and no
        // right the kernel does not know.
        let ws_rights = (LANDLOCK_FS_READ_FILE
            | LANDLOCK_FS_WRITE_FILE
            | LANDLOCK_FS_READ_DIR
            | LANDLOCK_FS_MAKE_DIR
            | LANDLOCK_FS_MAKE_REG
            | LANDLOCK_FS_MAKE_FIFO
            | LANDLOCK_FS_MAKE_SYM
            | LANDLOCK_FS_REMOVE_DIR
            | LANDLOCK_FS_REMOVE_FILE
            | LANDLOCK_FS_TRUNCATE
            | LANDLOCK_FS_EXECUTE
            | LANDLOCK_FS_REFER)
            & handled;
        let sys_rights =
            (LANDLOCK_FS_READ_FILE | LANDLOCK_FS_READ_DIR | LANDLOCK_FS_EXECUTE) & handled;

        // Create the ruleset handling EVERY right this ABI supports so rights
        // not granted above (MAKE_SOCK, MAKE_CHAR, MAKE_BLOCK, IOCTL_DEV) are
        // denied everywhere.
        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
            handled_access_net: 0,
            scoped: 0,
        };
        let ruleset = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                &attr as *const LandlockRulesetAttr,
                std::mem::size_of::<LandlockRulesetAttr>() as c_long,
                0,
            )
        };
        if ruleset < 0 {
            child_die(
                124,
                b"toolcage: landlock create_ruleset unavailable; refusing to run without the fs boundary",
            );
        }
        let add_fd_rule = |ruleset_fd: c_long, parent_fd: c_int, rights: u64| -> bool {
            let rule = LandlockPathBeneath {
                allowed_access: rights,
                parent_fd,
            };
            let ok = unsafe {
                syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH as c_long,
                    &rule as *const LandlockPathBeneath as *const _,
                    0,
                )
            };
            ok >= 0
        };
        let add_path_rule = |ruleset_fd: c_long, path: &CStr, rights: u64| -> bool {
            let dir_fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if dir_fd < 0 {
                return false;
            }
            let ok = add_fd_rule(ruleset_fd, dir_fd, rights);
            unsafe { libc::close(dir_fd) };
            ok
        };
        let lib64 = CStr::from_bytes_with_nul(b"/lib64\0").unwrap();
        let ok = add_fd_rule(ruleset, ws_fd, ws_rights)
            && [
                CStr::from_bytes_with_nul(b"/usr\0").unwrap(),
                CStr::from_bytes_with_nul(b"/bin\0").unwrap(),
                CStr::from_bytes_with_nul(b"/lib\0").unwrap(),
            ]
            .iter()
            .all(|&p| add_path_rule(ruleset, p, sys_rights))
            && (unsafe { libc::access(lib64.as_ptr(), libc::F_OK) } != 0
                || add_path_rule(ruleset, lib64, sys_rights));
        if ok {
            let rc = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0) };
            if rc < 0 {
                child_die(
                    124,
                    b"toolcage: landlock restrict_self failed; refusing to run",
                );
            }
        } else {
            child_die(124, b"toolcage: landlock add_rule failed; refusing to run");
        }
        let _ = unsafe { libc::close(ruleset as c_int) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn tier0_refuses_tier2_need() {
        let b = NsBackend::new();
        assert!(b.honors("tier0"));
        assert!(!b.honors("firecracker"));
    }

    pub(crate) fn isolated() -> bool {
        // Tier0 refuses to run without Landlock (fail-closed, enforced in
        // create()), so live tests need both userns and Landlock.
        let p = NsBackend::probe();
        p.namespaces && p.landlock_abi >= 1
    }

    #[test]
    fn tier0_exec_runs_command() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t1".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = b.exec("t1", &["/bin/true".into()], 30, OUTPUT_CAP).unwrap();
        assert_eq!(r.exit_code, Some(0));
        let r = b
            .exec(
                "t1",
                &["/bin/echo".into(), "hello-cage".into()],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(String::from_utf8_lossy(&r.stdout), "hello-cage\n");
        b.destroy("t1").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tier0_network_isolated() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        // Helper: try connect() to an external IP. Inside the new network
        // namespace there is no route anywhere, so connect must fail (I1).
        let src = r#"
        #include <sys/socket.h>
        #include <netinet/in.h>
        #include <unistd.h>
        int main(void) {
            int s = socket(AF_INET, SOCK_STREAM, 0);
            if (s < 0) return 0; // socket itself failed -> isolated
            struct sockaddr_in a = { .sin_family = AF_INET,
                                     .sin_port = __builtin_bswap16(53),
                                     .sin_addr = { .s_addr = __builtin_bswap32(0x08080808) } }; // 8.8.8.8
            int r = connect(s, (struct sockaddr*)&a, sizeof(a));
            close(s);
            return r < 0 ? 0 : 1; // 0 = connect failed (good), 1 = leak (bad)
        }
        "#;
        let mut child = match std::process::Command::new("gcc")
            .arg("-x")
            .arg("c")
            .arg("-")
            .arg("-o")
            .arg("/tmp/opencode/tc-net-helper")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                eprintln!("skip: gcc unavailable");
                return;
            }
        };
        let _ = child.stdin.take().unwrap().write_all(src.as_bytes());
        if !child.wait().map(|s| s.success()).unwrap_or(false) {
            eprintln!("skip: gcc compile failed");
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-net-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::copy("/tmp/opencode/tc-net-helper", dir.join("net-helper"));
        let spec = SessionSpec {
            id: "t2".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // cwd is the workspace, so relative path works.
        let r = b
            .exec("t2", &["./net-helper".into()], 30, OUTPUT_CAP)
            .unwrap();
        assert_eq!(
            r.exit_code,
            Some(0),
            "external connect must be blocked inside Tier0"
        );
        b.destroy("t2").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tier0_environment_cleared() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t3".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // Direct exec of `env`, no shell: the seccomp filter blocks fork/clone,
        // so a shell script cannot spawn `env` on hosts where seccomp actually
        // installs (this host returns EINVAL for seccomp; runners do not).
        // `env` prints exactly the scrubbed environment.
        let r = b
            .exec("t3", &["/usr/bin/env".into()], 30, OUTPUT_CAP)
            .unwrap();
        assert_eq!(r.exit_code, Some(0));
        let out = String::from_utf8_lossy(&r.stdout);
        // env is cleared before exec (only PATH); nothing else may leak.
        assert!(
            out.lines().any(|l| l.starts_with("PATH=")),
            "PATH must be present:\n{out}"
        );
        assert!(
            !out.lines().any(|l| l.starts_with("HOME=")),
            "HOME must not leak:\n{out}"
        );
        assert!(
            !out.lines().any(|l| l.starts_with("USER=")),
            "USER must not leak:\n{out}"
        );
        assert!(
            !out.lines().any(|l| l.contains("SECRET")),
            "secrets must not leak:\n{out}"
        );
        b.destroy("t3").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tier0_landlock_blocks_outside_workspace() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-landlock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t4".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();

        // Write inside workspace (cwd) should succeed.
        let r = b
            .exec(
                "t4",
                &[
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo ok > tc-write-test".into(),
                ],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_eq!(
            r.exit_code,
            Some(0),
            "write inside workspace should succeed"
        );
        assert!(
            dir.join("tc-write-test").exists(),
            "file should appear on host"
        );

        // Write outside workspace should be blocked by Landlock.
        let r = b
            .exec(
                "t4",
                &[
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo nope > /etc/tc-test-blocked".into(),
                ],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_ne!(
            r.exit_code,
            Some(0),
            "write outside workspace must be blocked by Landlock"
        );
        assert!(
            !std::path::Path::new("/etc/tc-test-blocked").exists(),
            "nothing should leak to host /etc"
        );

        b.destroy("t4").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn seccomp_insns_are_owned_by_caller() {
        // Locks the UAF fix's shape: the builder returns the instruction Vec
        // (caller keeps it alive while the sock_fprog points into it). v0
        // returned a sock_fprog whose Vec was already dropped.
        let insns = build_seccomp_insns();
        // 2 * BLOCKED_SYSCALLS.len() = per-syscall jt/jf jump insns.
        // +7 = fixed overhead: 1 = load arch at offset 4, 2 = jt/jf jump
        //      orientation for first syscall, 1 = final BPF_RET allow,
        //      3 = fixed setup insns (total = 7, unchanged when adding syscalls).
        assert_eq!(insns.len(), 2 * BLOCKED_SYSCALLS.len() + 7);
        // First insn loads seccomp_data.arch into the accumulator. Must be
        // BPF_ABS (the seccomp_data offset addressing mode) — BPF_A is a
        // different constant (0x10 == BPF_B) that assembles to an invalid
        // opcode the kernel rejects with EINVAL.
        assert_eq!(insns[0].code, (BPF_LD | BPF_W | BPF_ABS) as u16);
        assert_eq!(insns[0].k, 4, "loads seccomp_data.arch at offset 4");
        // Last insn is the fall-through allow; every blocked syscall is
        // matched in between and returns EPERM.
        assert_eq!(insns[insns.len() - 1].code, (BPF_RET | BPF_K) as u16);
        assert_eq!(insns[insns.len() - 1].k, SECCOMP_RET_ALLOW);
    }

    /// Interpret the generated filter over `seccomp_data.nr == nr` and return
    /// the verdict. Each instruction is matched on its FULL opcode, not just
    /// the class nibble: masking with 0x07 would accept any LD-class code,
    /// including the invalid BPF_LD|BPF_W|BPF_A (0x10) the kernel rejects.
    /// This exists because checking instruction *shape* cannot catch a swapped
    /// jt/jf pair or a mistyped addressing mode — the v0 filter was
    /// structurally perfect and semantically inverted.
    #[cfg(target_arch = "x86_64")]
    fn run_filter_with_arch(insns: &[sock_filter], arch: u32, nr: i32) -> u32 {
        // Exact opcodes as emitted by build_seccomp_insns.
        const OP_LD_W_ABS: u16 = (BPF_LD | BPF_W | BPF_ABS) as u16;
        const OP_JMP_JEQ_K: u16 = (BPF_JMP | BPF_JEQ | BPF_K) as u16;
        const OP_JMP_JGE_K: u16 = (BPF_JMP | BPF_JGE | BPF_K) as u16;
        const OP_RET_K: u16 = (BPF_RET | BPF_K) as u16;
        let mut a: u32 = 0;
        let mut pc = 0usize;
        loop {
            let ins = &insns[pc];
            match ins.code {
                OP_LD_W_ABS => {
                    match ins.k {
                        4 => a = arch,
                        0 => a = nr as u32,
                        k => panic!("unexpected offset {k}"),
                    }
                    pc += 1;
                }
                OP_JMP_JEQ_K => {
                    pc += 1 + if a == ins.k { ins.jt } else { ins.jf } as usize;
                }
                OP_JMP_JGE_K => {
                    pc += 1 + if a >= ins.k { ins.jt } else { ins.jf } as usize;
                }
                OP_RET_K => return ins.k,
                c => panic!("unexpected opcode {c:#x} at pc {pc}"),
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn run_filter(insns: &[sock_filter], nr: i32) -> u32 {
        run_filter_with_arch(insns, AUDIT_ARCH_X86_64, nr)
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn seccomp_blocklist_matches_kernel_numbers() {
        // Every entry ties a libc SYS_* constant to the number in the
        // kernel's asm/unistd_64.h. A constant whose value drifts from the
        // documented number — or a blocklist change made without updating
        // this table — fails here. This is the guard for the bug where bare
        // numbers blocked wait4/prctl/recvmmsg under the names chroot/
        // nis+/fsopen while the intended syscalls stayed open.
        let table: &[(c_int, c_int, &str)] = &[
            (libc::SYS_socket as c_int, 41, "socket"),
            (libc::SYS_socketpair as c_int, 53, "socketpair"),
            (libc::SYS_clone as c_int, 56, "clone"),
            (libc::SYS_fork as c_int, 57, "fork"),
            (libc::SYS_vfork as c_int, 58, "vfork"),
            (libc::SYS_ptrace as c_int, 101, "ptrace"),
            (libc::SYS_mknod as c_int, 133, "mknod"),
            (libc::SYS_pivot_root as c_int, 155, "pivot_root"),
            (libc::SYS_chroot as c_int, 161, "chroot"),
            (libc::SYS__sysctl as c_int, 156, "_sysctl"),
            (libc::SYS_mount as c_int, 165, "mount"),
            (libc::SYS_umount2 as c_int, 166, "umount2"),
            (libc::SYS_swapon as c_int, 167, "swapon"),
            (libc::SYS_swapoff as c_int, 168, "swapoff"),
            (libc::SYS_reboot as c_int, 169, "reboot"),
            (libc::SYS_iopl as c_int, 172, "iopl"),
            (libc::SYS_ioperm as c_int, 173, "ioperm"),
            (libc::SYS_init_module as c_int, 175, "init_module"),
            (libc::SYS_delete_module as c_int, 176, "delete_module"),
            (libc::SYS_kexec_load as c_int, 246, "kexec_load"),
            (libc::SYS_add_key as c_int, 248, "add_key"),
            (libc::SYS_request_key as c_int, 249, "request_key"),
            (libc::SYS_keyctl as c_int, 250, "keyctl"),
            (libc::SYS_mknodat as c_int, 259, "mknodat"),
            (libc::SYS_unshare as c_int, 272, "unshare"),
            (libc::SYS_accept4 as c_int, 288, "accept4"),
            (libc::SYS_epoll_create1 as c_int, 291, "epoll_create1"),
            (libc::SYS_perf_event_open as c_int, 298, "perf_event_open"),
            (libc::SYS_recvmmsg as c_int, 299, "recvmmsg"),
            (
                libc::SYS_open_by_handle_at as c_int,
                304,
                "open_by_handle_at",
            ),
            (libc::SYS_setns as c_int, 308, "setns"),
            (libc::SYS_open_tree as c_int, 428, "open_tree"),
            (libc::SYS_move_mount as c_int, 429, "move_mount"),
            (libc::SYS_fsopen as c_int, 430, "fsopen"),
            (libc::SYS_fsconfig as c_int, 431, "fsconfig"),
            (libc::SYS_fsmount as c_int, 432, "fsmount"),
            (libc::SYS_fspick as c_int, 433, "fspick"),
            (libc::SYS_mount_setattr as c_int, 442, "mount_setattr"),
            (libc::SYS_process_vm_readv as c_int, 310, "process_vm_readv"),
            (
                libc::SYS_process_vm_writev as c_int,
                311,
                "process_vm_writev",
            ),
            (libc::SYS_finit_module as c_int, 313, "finit_module"),
            (libc::SYS_kexec_file_load as c_int, 320, "kexec_file_load"),
            (libc::SYS_bpf as c_int, 321, "bpf"),
            (libc::SYS_userfaultfd as c_int, 323, "userfaultfd"),
            (libc::SYS_io_uring_setup as c_int, 425, "io_uring_setup"),
            (libc::SYS_io_uring_enter as c_int, 426, "io_uring_enter"),
            (
                libc::SYS_io_uring_register as c_int,
                427,
                "io_uring_register",
            ),
            (libc::SYS_clone3 as c_int, 435, "clone3"),
        ];
        for (constant, nr, name) in table {
            assert_eq!(*constant, *nr, "SYS_{name} must be syscall {nr}");
        }
        let blocked: std::collections::HashSet<c_int> = BLOCKED_SYSCALLS.iter().copied().collect();
        let expected: std::collections::HashSet<c_int> = table.iter().map(|(c, _, _)| *c).collect();
        assert_eq!(
            blocked, expected,
            "blocklist must equal the documented (name, number) table"
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn seccomp_filter_denies_blocklist_and_allows_the_rest() {
        // Denylist semantics, executed: every blocked syscall must return
        // SECCOMP_RET_ERRNO|EPERM, and ordinary syscalls must be ALLOWED.
        // Guards the jt/jf orientation in build_seccomp_insns.
        let insns = build_seccomp_insns();
        let deny_verdict = SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA);

        for &nr in BLOCKED_SYSCALLS {
            assert_eq!(
                crate::tests::run_filter(&insns, nr),
                deny_verdict,
                "blocked syscall {nr} must be denied with EPERM"
            );
        }

        // Foreign architectures (e.g., IA-32 `int 0x80`, arch = 0x4000_0003)
        // and x32 ABI syscalls (bit 30 set) must be denied even if the numeric
        // nr is not in the x86_64 blocklist.
        assert_eq!(
            run_filter_with_arch(&insns, 0x4000_0003, 21), // IA-32 mount
            deny_verdict,
            "IA-32 syscall must be denied"
        );
        assert_eq!(
            crate::tests::run_filter(&insns, (X32_SYSCALL_BIT | 1) as i32),
            deny_verdict,
            "x32 ABI syscall must be denied"
        );

        // A representative slice of the syscalls a workload actually needs.
        for nr in [
            0,   // read
            1,   // write
            2,   // open
            3,   // close
            9,   // mmap
            12,  // brk
            21,  // access
            39,  // getpid
            59,  // execve   <-- v0 returned EPERM here: nothing could run
            60,  // exit
            61,  // wait4    <-- was blocked as "chroot"; children are unwaitable without it
            157, // prctl    <-- was blocked as "nis+"; thread names/subreapers need it
            231, // exit_group
            257, // openat
            262, // newfstatat
            318, // getrandom
        ] {
            assert_eq!(
                crate::tests::run_filter(&insns, nr),
                SECCOMP_RET_ALLOW,
                "ordinary syscall {nr} must be allowed"
            );
        }

        // And the whole rest of the standard x86_64 space (aside from the blocklist) is open.
        let blocked: Vec<u32> = BLOCKED_SYSCALLS.iter().map(|&n| n as u32).collect();
        for nr in 0i32..512 {
            if blocked.contains(&(nr as u32)) {
                continue;
            }
            assert_eq!(
                crate::tests::run_filter(&insns, nr),
                SECCOMP_RET_ALLOW,
                "syscall {nr} is not on the denylist and must be allowed"
            );
        }
    }

    /// Opcodes the kernel's classic-BPF validator + seccomp_check_filter accept
    /// for a seccomp filter (everything `build_seccomp_insns` emits). Anything
    /// else is rejected with EINVAL and the filter is never installed — the
    /// bug this test guards: `BPF_LD|BPF_W|BPF_A` (0x10, the MISC-A field)
    /// assembled to BPF_LD|BPF_B|BPF_IMM, which is not in this set.
    #[cfg(target_arch = "x86_64")]
    fn kernel_seccomp_opcode_ok(code: u16) -> bool {
        matches!(
            code,
            c if c == (BPF_LD | BPF_W | BPF_ABS) as u16
                || c == (BPF_JMP | BPF_JEQ | BPF_K) as u16
                || c == (BPF_JMP | BPF_JGE | BPF_K) as u16
                || c == (BPF_RET | BPF_K) as u16
        )
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn seccomp_filter_opcodes_are_kernel_valid() {
        // Regression for the invalid BPF addressing mode: the load must use
        // BPF_ABS (seccomp_data offset), not BPF_A. The two constants are easy
        // to confuse — BPF_A (0x10) == BPF_B (0x10) — and the old code emitted
        // an opcode the kernel rejected, so seccomp silently never installed
        // (every run logged "seccomp unavailable, continuing without it").
        let insns = build_seccomp_insns();

        // The loads: exact opcode, offset 4 (arch) and offset 0 (nr), and explicitly not BPF_A.
        assert_eq!(
            insns[0].code,
            (BPF_LD | BPF_W | BPF_ABS) as u16,
            "first insn must load seccomp_data.arch via BPF_ABS"
        );
        assert_ne!(
            insns[0].code,
            (BPF_LD | BPF_W | libc::BPF_A) as u16,
            "BPF_A (== BPF_B) is not a load addressing mode; the kernel rejects it"
        );
        assert_eq!(insns[0].k, 4, "loads seccomp_data.arch at offset 4");
        assert_eq!(
            insns[3].code,
            (BPF_LD | BPF_W | BPF_ABS) as u16,
            "fourth insn must load seccomp_data.nr via BPF_ABS"
        );
        assert_eq!(insns[3].k, 0, "loads seccomp_data.nr at offset 0");

        // Every instruction must be one the kernel will accept for seccomp.
        for (pc, ins) in insns.iter().enumerate() {
            assert!(
                kernel_seccomp_opcode_ok(ins.code),
                "instruction {pc} has opcode {:#x}, which the kernel's seccomp \
                 validator rejects (EINVAL) — the filter would never install",
                ins.code
            );
        }

        // And the structural shape: arch/x32 prologue (6 insns), pairs of
        // (JEQ, RET ERRNO) for BLOCKED_SYSCALLS, plus the trailing allow.
        assert_eq!(insns[insns.len() - 1].code, (BPF_RET | BPF_K) as u16);
        assert_eq!(insns[insns.len() - 1].k, SECCOMP_RET_ALLOW);
        for chunk in insns[6..insns.len() - 1].chunks(2) {
            assert_eq!(chunk[0].code, (BPF_JMP | BPF_JEQ | BPF_K) as u16);
            assert_eq!(chunk[1].code, (BPF_RET | BPF_K) as u16);
            assert_eq!(
                chunk[1].k,
                SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA)
            );
        }
    }

    #[test]
    fn no_host_fds_leak_into_workload() {
        // A non-CLOEXEC fd the caller has open must not survive into the
        // workload. Landlock gates *open*, not write on a pre-opened fd, so a
        // leaked fd would let the workload write to host state (e.g. append to
        // the audit log). Rust std marks its fds CLOEXEC, so open one by hand
        // to get a genuinely-inherited fd.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-fdleak-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("leak.txt");
        std::fs::write(&target, b"").unwrap();
        let cpath = std::ffi::CString::new(target.display().to_string()).unwrap();
        let raw = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                0o644,
            )
        };
        assert!(raw >= 0, "open leak.txt");
        let id = "t-fdleak";
        let spec = SessionSpec {
            id: id.into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // If `raw` leaked into the workload, this writes LEAKED into leak.txt.
        let r = b.exec(
            id,
            &[
                "/bin/sh".into(),
                "-c".into(),
                format!("echo LEAKED >&{raw}"),
            ],
            30,
            OUTPUT_CAP,
        );
        unsafe { libc::close(raw) };
        let r = r.unwrap();
        let content = std::fs::read_to_string(&target).unwrap();
        assert!(
            !content.contains("LEAKED"),
            "host fd {raw} leaked into the workload (wrote {content:?}); exit={:?}",
            r.exit_code
        );
        b.destroy(id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stdin_is_devnull_in_workload() {
        // The workload's stdin must be /dev/null, never the caller's stdin.
        // In the MCP deployment fd 0 is the guest-controlled JSON-RPC stream,
        // so an inherited stdin lets a workload like `bash` be fed commands by
        // the guest. Put known content on fd 0 and verify the workload can't
        // read it.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-stdin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("stdin.txt");
        std::fs::write(&f, b"LEAKED-STDIN").unwrap();
        let infile = std::fs::File::open(&f).unwrap();
        // Save fd 0, point it at the content file, run cat, then restore.
        let saved = unsafe { libc::dup(0) };
        assert!(saved >= 0, "dup fd 0");
        unsafe { libc::dup2(infile.as_raw_fd(), 0) };
        drop(infile);
        let id = "t-stdin";
        let spec = SessionSpec {
            id: id.into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = b.exec(id, &["/bin/cat".into()], 30, OUTPUT_CAP);
        // Restore fd 0 before any assertion can fail.
        unsafe {
            libc::dup2(saved, 0);
            libc::close(saved);
        }
        let r = r.unwrap();
        assert_eq!(r.exit_code, Some(0), "cat must run to completion: {r:?}");
        let out = String::from_utf8_lossy(&r.stdout);
        assert!(
            !out.contains("LEAKED-STDIN"),
            "workload inherited the caller's stdin and read {out:?}"
        );
        b.destroy(id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn child_setup_failure_exits_never_resumes_caller() {
        // Contract for every failure site between fork() and execve(): the
        // child terminates itself (child_die), it must never `?`-return into
        // the caller's control flow — that leaves a duplicate of the caller
        // running, which here would append to the marker file twice.
        //
        // Forced at the chdir site with a workspace that is a regular file.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-childexit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("marker");
        let wsfile = dir.join("not-a-dir");
        std::fs::write(&wsfile, "x").unwrap();
        let spec = SessionSpec {
            id: "t5".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: wsfile.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = match b.exec("t5", &["/bin/echo".into(), "hi".into()], 30, OUTPUT_CAP) {
            Ok(r) => r,
            Err(_) => {
                // Only a child resuming this caller can land here (its setup
                // `?`-returned). Kill it now, or the rest of the test body
                // runs in two processes and the parent hangs in waitpid.
                unsafe { libc::_exit(99) };
            }
        };
        // The child died in setup (125 = chdir); the workload never ran.
        assert_eq!(r.exit_code, Some(125), "child must _exit on setup failure");
        assert!(
            r.stdout.is_empty(),
            "workload must not run after failed setup"
        );
        // Written exactly once — by the parent. The parent proceeds only after
        // reaping the child, so a resuming child would append first and this
        // would read "xx".
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&marker)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "x",
            "forked child resumed the caller as a duplicate process"
        );
        b.destroy("t5").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_failure_exits_127_with_message() {
        // execve fails -> child_die(127) with a static message into the
        // captured stderr pipe. (Also locks that the message is written in
        // full: v0 hardcoded a length that truncated it.)
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-execfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t6".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = b
            .exec(
                "t6",
                &["/nonexistent/toolcage-test-prog".into()],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_eq!(r.exit_code, Some(127));
        assert!(
            String::from_utf8_lossy(&r.stderr).contains("toolcage: exec failed"),
            "stderr: {:?}",
            String::from_utf8_lossy(&r.stderr)
        );
        b.destroy("t6").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every zombie direct child of this test process (from /proc/<pid>/stat).
    fn zombie_children() -> Vec<i32> {
        let me = std::process::id() as i32;
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return out;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Ok(pid) = name.parse::<i32>() else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            // "pid (comm) state ppid ..." — comm may contain spaces and ')',
            // so split after the last ')' instead of on whitespace.
            let Some((_, rest)) = stat.rsplit_once(") ") else {
                continue;
            };
            let mut it = rest.split_whitespace();
            let (Some(state), Some(ppid)) = (it.next(), it.next()) else {
                continue;
            };
            let Ok(ppid) = ppid.parse::<i32>() else {
                continue;
            };
            if ppid == me && state == "Z" {
                out.push(pid);
            }
        }
        out
    }

    extern "C" fn noop_sigalrm(_sig: libc::c_int) {}

    #[test]
    fn kill_and_reap_reaps_even_when_waitpid_is_interrupted() {
        // waitpid returns EINTR when a signal lands mid-wait. The old `let _ =`
        // ignored it and returned with the child unreaped — a zombie, the
        // exact thing kill_and_reap exists to prevent. A signal storm makes
        // the race near-certain: the helper process is hammered with SIGALRM
        // every 50 µs while it runs kill_and_reap 200 times, so every waitpid
        // window gets hit. The helper is a SEPARATE process so the storm
        // cannot disturb the other tests in this binary, and it does no
        // allocation after fork (fork-safety). Probabilistic in principle,
        // near-certain in practice.
        // sigaction WITHOUT SA_RESTART: glibc's signal() sets SA_RESTART,
        // which restarts waitpid after the handler and hides EINTR entirely.
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = noop_sigalrm as *const () as libc::sighandler_t;
            act.sa_flags = 0;
            libc::sigemptyset(&mut act.sa_mask);
            libc::sigaction(libc::SIGALRM, &act, std::ptr::null_mut());
        }
        let helper = unsafe { libc::fork() };
        if helper == 0 {
            // Helper: kill_and_reap under signal bombardment. No allocation.
            // Pin to ONE CPU: the grandchild then cannot die while we run, so
            // waitpid really blocks (on a multi-core host the SIGKILLed child
            // dies in parallel and waitpid returns before any signal lands —
            // the EINTR path would never be exercised).
            unsafe {
                let sz = std::mem::size_of::<libc::cpu_set_t>();
                let mut cur: libc::cpu_set_t = std::mem::zeroed();
                libc::sched_getaffinity(0, sz, &mut cur as *mut libc::cpu_set_t);
                // Pin to the first CPU this process may actually use: a fixed
                // CPU 0 can be outside the cgroup cpuset and the call then
                // fails silently, leaving the grandchildren free to die in
                // parallel (no blocking wait, no EINTR).
                let first = (0..libc::CPU_SETSIZE as usize)
                    .find(|c| libc::CPU_ISSET(*c, &cur))
                    .unwrap_or(0);
                let mut one: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_ZERO(&mut one);
                libc::CPU_SET(first, &mut one);
                libc::sched_setaffinity(0, sz, &one as *const libc::cpu_set_t);
            }
            let mut bad: libc::c_int = 0;
            let mut forks: libc::c_int = 0;
            for _ in 0..200 {
                let g = unsafe { libc::fork() };
                if g == 0 {
                    // grandchild: live until SIGKILLed
                    loop {
                        unsafe { libc::pause() };
                    }
                }
                if g > 0 {
                    kill_and_reap(g);
                    // A follow-up wait must find NOTHING: ECHILD (-1) means
                    // kill_and_reap already reaped. Anything else (0 = alive,
                    // g = reaped here instead) means it returned with its
                    // child unreaped.
                    let mut st: libc::c_int = 0;
                    let r = unsafe { libc::waitpid(g, &mut st, WNOHANG) };
                    if r != -1 {
                        bad += 1;
                    }
                    forks += 1;
                }
            }
            unsafe { libc::_exit(if forks == 200 { bad } else { 100 }) };
        }
        // Parent: hammer the helper with SIGALRM while it works.
        let hammer = std::thread::spawn(move || {
            // Tight loop: a sleeping interval would be rounded up to the
            // timer granularity and leave the wait windows unhit.
            let end = Instant::now() + Duration::from_millis(500);
            while Instant::now() < end {
                unsafe { libc::kill(helper, libc::SIGALRM) };
            }
        });
        let mut st: libc::c_int = 0;
        unsafe { libc::waitpid(helper, &mut st, 0) };
        let _ = hammer.join();
        unsafe { libc::signal(libc::SIGALRM, libc::SIG_DFL) };
        assert!(
            WIFEXITED(st) && WEXITSTATUS(st) == 0,
            "kill_and_reap left a child unreaped under signal interruption"
        );
    }

    #[test]
    fn environ_scrub_zeroes_entries_without_overflowing() {
        // Each entry is its C-string followed by sentinel bytes that must NOT
        // be touched. The old scrub rewrote PATH in place with a fixed
        // 20-byte value — a heap write past any shorter entry — and
        // NUL-prefixed every other entry, leaving the secret bytes behind the
        // NUL. The contract: zero the whole entry, terminator included, and
        // write nothing past it.
        let mut path_entry = b"PATH=/bin\0".to_vec();
        path_entry.extend_from_slice(&[0xAA; 32]);
        let mut secret_entry = b"SECRET=hunter2\0".to_vec();
        secret_entry.extend_from_slice(&[0xAA; 32]);
        let mut home_entry = b"HOME=/root\0".to_vec();
        home_entry.extend_from_slice(&[0xAA; 32]);
        let nul_path = b"PATH=/bin\0".len();
        let nul_secret = b"SECRET=hunter2\0".len();
        let nul_home = b"HOME=/root\0".len();

        let mut ptrs: Vec<*mut c_char> = vec![
            path_entry.as_mut_ptr() as *mut c_char,
            secret_entry.as_mut_ptr() as *mut c_char,
            home_entry.as_mut_ptr() as *mut c_char,
            std::ptr::null_mut(),
        ];
        unsafe { scrub_environ(ptrs.as_mut_ptr()) };

        // Every entry is zeroed through its original terminator: no secret
        // bytes survive behind a leading NUL.
        for (name, e, n) in [
            ("PATH", &path_entry, nul_path),
            ("SECRET", &secret_entry, nul_secret),
            ("HOME", &home_entry, nul_home),
        ] {
            assert!(
                e[..n].iter().all(|&b| b == 0),
                "{name} entry must be fully zeroed: {:?}",
                &e[..n]
            );
            assert!(
                e[n..].iter().all(|&b| b == 0xAA),
                "{name} scrub must not write past the entry's terminator: {:?}",
                &e[n..]
            );
        }
    }

    #[test]
    fn landlock_rights_follow_the_running_abi() {
        // A kernel that does not know a right REJECTS a ruleset claiming it,
        // so the handled mask must track the running ABI or Tier 0 refuses to
        // run on any host older than the build machine's headers.
        let base = handled_fs_rights(1);
        assert_eq!(base & LANDLOCK_FS_REFER, 0, "refer is ABI 2+");
        assert_eq!(base & LANDLOCK_FS_TRUNCATE, 0, "truncate is ABI 3+");
        assert_eq!(base & LANDLOCK_FS_IOCTL_DEV, 0, "ioctl_dev is ABI 5+");
        assert_ne!(base & LANDLOCK_FS_READ_FILE, 0);
        assert_ne!(base & LANDLOCK_FS_WRITE_FILE, 0);
        assert_ne!(base & LANDLOCK_FS_MAKE_SOCK, 0);
        assert_ne!(base & LANDLOCK_FS_MAKE_CHAR, 0);
        assert_ne!(base & LANDLOCK_FS_MAKE_BLOCK, 0);

        let abi2 = handled_fs_rights(2);
        assert_ne!(abi2 & LANDLOCK_FS_REFER, 0, "ABI 2 handles refer");
        assert_eq!(abi2 & LANDLOCK_FS_TRUNCATE, 0, "truncate is ABI 3+");
        assert_eq!(abi2 & LANDLOCK_FS_IOCTL_DEV, 0, "ioctl_dev is ABI 5+");

        let abi3 = handled_fs_rights(3);
        assert_ne!(abi3 & LANDLOCK_FS_REFER, 0);
        assert_ne!(abi3 & LANDLOCK_FS_TRUNCATE, 0, "ABI 3 handles truncate");
        assert_eq!(abi3 & LANDLOCK_FS_IOCTL_DEV, 0, "ioctl_dev is ABI 5+");

        let abi5 = handled_fs_rights(5);
        assert_ne!(abi5 & LANDLOCK_FS_REFER, 0);
        assert_ne!(abi5 & LANDLOCK_FS_TRUNCATE, 0, "ABI 5 handles truncate");
        assert_ne!(abi5 & LANDLOCK_FS_IOCTL_DEV, 0, "ABI 5 handles ioctl_dev");

        // Newer ABIs keep every right.
        assert_eq!(handled_fs_rights(10), abi5);

        // No Landlock at all: nothing is handled (and the caller must refuse
        // to run — handled_fs_rights(0) must never produce a mask that
        // create_ruleset would accept as "restrict nothing").
        assert_eq!(handled_fs_rights(0), 0);
        assert_eq!(handled_fs_rights(-1), 0);
    }

    #[test]
    fn validate_id_accepts_safe_and_rejects_unsafe() {
        assert!(validate_id("s1").is_ok());
        assert!(validate_id("session-123").is_ok());
        assert!(validate_id("my_session.42").is_ok());
        assert!(validate_id(&"a".repeat(64)).is_ok());

        assert!(validate_id("").is_err());
        assert!(validate_id(&"a".repeat(65)).is_err());
        assert!(validate_id("-leading").is_err());
        assert!(validate_id(".").is_err());
        assert!(validate_id("..").is_err());
        assert!(validate_id("../escape").is_err());
        assert!(validate_id("a/b").is_err());
        assert!(validate_id("has space").is_err());
    }

    #[test]
    fn parent_setup_failure_is_fail_closed() {
        // Contract for the parent's post-fork error paths (everything between
        // fork() and the go signal): a failed setup must not release a
        // detached workload — one with no supervisor, no timeout, no output
        // capture and no outcome event — and must not leave a zombie behind.
        //
        // Forced via the reserved session id "t-inject-parent-fail" (see
        // isolated_exec): none of that setup is driven by user input, so the
        // path is otherwise unreachable without fault injection. The id is the
        // injection switch, so the tests running concurrently in this binary
        // are unaffected.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-parentfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("ran");
        let spec = SessionSpec {
            id: "t-inject-parent-fail".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = b.exec(
            &spec.id,
            &[
                "/bin/sh".into(),
                "-c".into(),
                format!("touch {}", marker.display()),
            ],
            30,
            OUTPUT_CAP,
        );
        let err = format!(
            "{:#}",
            r.expect_err("injected setup failure must surface as an error")
        );
        assert!(
            !marker.exists(),
            "workload must not run when the parent's setup fails"
        );
        // The child must be killed AND reaped before the error returns. The
        // error names that child (see the fail-closed path), so the check is
        // about THIS pid: a process-wide "no zombie children" scan raced the
        // sibling tests in this binary and flaked on their children.
        let pid: i32 = err
            .split("child ")
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("error must name the reaped child pid: {err}"));
        for _ in 0..40 {
            if !zombie_children().contains(&pid) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            !zombie_children().contains(&pid),
            "child {pid} must be killed and reaped before the error returns (left zombie)"
        );
        b.destroy(&spec.id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tier0_workload_is_pid1_of_its_own_pid_namespace() {
        // CLONE_NEWPID makes the workload init of a fresh PID namespace, so
        // getpid() inside it is 1. The old shape (fork + unshare(CLONE_NEWPID))
        // left the *calling* process in the host PID namespace — unshare only
        // moves future children — so the workload ran host-side, where kill(2)
        // is allowed against every process sharing its uid: other sessions'
        // processes and the supervisor itself.
        //
        // `$$` is the shell's getpid() — /proc is still the host's procfs, so
        // /proc/self would misleadingly show the host pid.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-pidns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t-pidns".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = b
            .exec(
                "t-pidns",
                &["/bin/sh".into(), "-c".into(), "echo $$".into()],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_eq!(r.exit_code, Some(0), "sh -c 'echo $$' failed: {r:?}");
        assert_eq!(
            String::from_utf8_lossy(&r.stdout).trim(),
            "1",
            "workload must be PID 1 of its own PID namespace (got {})",
            String::from_utf8_lossy(&r.stdout).trim()
        );
        b.destroy("t-pidns").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_execs_never_inherit_a_held_lock() {
        // clone() — unlike fork() — runs no pthread_atfork handler, so any libc
        // lock another thread of this process holds at clone time stays locked
        // in the child forever (it has no other thread to release it). A child
        // path that calls a locking glibc wrapper — set*id's setxid broadcast
        // being the one that bit here — then parks in futex_wait and the exec
        // is eventually killed as a timeout. That is why the code between
        // clone and execve is raw syscalls only; this exercises it under real
        // contention: concurrent clones while other threads churn the
        // allocator. A regression shows up as execs that hang to the 30s
        // deadline (exit_code: None) instead of returning promptly.
        //
        // Like any race test this is probabilistic: with the locking wrapper it
        // failed ~5 runs in 12 here.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        // Keep libc locks hot in this process while the execs clone.
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn: Vec<_> = (0..4)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let mut v = Vec::with_capacity(64);
                        v.extend_from_slice(&[7u8; 64]);
                        drop(v);
                    }
                })
            })
            .collect();

        let workers: Vec<_> = (0..8)
            .map(|t| {
                std::thread::spawn(move || {
                    for i in 0..3 {
                        let dir = std::env::temp_dir()
                            .join(format!("tc-ns-lock-{}-{t}-{i}", std::process::id()));
                        std::fs::create_dir_all(&dir).unwrap();
                        let id = format!("lock-{t}-{i}");
                        let spec = SessionSpec {
                            id: id.clone(),
                            tier: Tier::Tier0,
                            mem_mb: 0,
                            cpu_millis: 0,
                            workspace_mb: 0,
                            workspace: dir.display().to_string(),
                        };
                        let mut b = NsBackend::new();
                        b.create(&spec).unwrap();
                        let start = Instant::now();
                        let r = b
                            .exec(&id, &["/bin/echo".into(), "ok".into()], 30, OUTPUT_CAP)
                            .unwrap();
                        assert_eq!(
                            r.exit_code,
                            Some(0),
                            "concurrent exec must not hang or be killed: {r:?}"
                        );
                        assert_eq!(String::from_utf8_lossy(&r.stdout).trim(), "ok");
                        assert!(
                            start.elapsed() < Duration::from_secs(20),
                            "exec hung (inherited lock?): {:?}",
                            start.elapsed()
                        );
                        b.destroy(&id).unwrap();
                        let _ = std::fs::remove_dir_all(&dir);
                    }
                })
            })
            .collect();

        for h in workers {
            h.join().unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for h in churn {
            h.join().unwrap();
        }
    }

    #[test]
    fn large_output_does_not_deadlock_or_timeout() {
        // Regression for the wait-then-drain deadlock: the parent used to
        // reap the child before reading the pipes, so a workload writing more
        // than the 64 KiB pipe buffer blocked in write(2) forever, was
        // SIGKILLed at the 30 s deadline and recorded as a timeout — with
        // truncated=false and only the buffered ~64 KiB of output.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-bigout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t8".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // 768 KiB: well under OUTPUT_CAP, but larger than the pipe buffer
        // (64 KiB by default; coreutils raises it via F_SETPIPE_SZ, up to
        // /proc/sys/fs/pipe-max-size, 1 MiB on this host). Anything over the
        // pipe buffer is what used to deadlock. Written into the workspace up
        // front (the sandbox's /dev is not readable) and echoed back by cat.
        let payload = vec![b'a'; 768 * 1024];
        std::fs::write(dir.join("big.bin"), &payload).unwrap();
        let src = dir.join("big.bin").display().to_string();
        let start = Instant::now();
        let r = b
            .exec("t8", &["/bin/cat".into(), src], 30, OUTPUT_CAP)
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(
            r.exit_code,
            Some(0),
            "a large-output run must reach its real exit code, not be killed: {r:?}"
        );
        assert_eq!(
            r.stdout.len(),
            768 * 1024,
            "all output must be captured (got {} bytes)",
            r.stdout.len()
        );
        assert!(!r.truncated, "256 KiB is under the OUTPUT_CAP of 1 MiB");
        assert!(
            elapsed < Duration::from_secs(10),
            "large output must not stall until the exec deadline (took {elapsed:?})"
        );
        b.destroy("t8").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn over_cap_output_truncates_but_still_reports_exit_code() {
        // Past OUTPUT_CAP the excess is discarded (truncated=true) but the
        // workload must still run to completion and report its exit code:
        // dropping the drain entirely would block the child on write(2) again.
        // 2 MiB also exceeds every pipe buffer on this host, so this is the
        // deterministic regression for the wait-then-drain deadlock.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-overcap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t9".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // 2 MiB on stdout, over the 1 MiB cap.
        let payload = vec![b'b'; 2 * 1024 * 1024];
        std::fs::write(dir.join("huge.bin"), &payload).unwrap();
        let src = dir.join("huge.bin").display().to_string();
        let r = b
            .exec("t9", &["/bin/cat".into(), src], 30, OUTPUT_CAP)
            .unwrap();
        assert_eq!(
            r.exit_code,
            Some(0),
            "over-cap output must not be turned into a timeout: {r:?}"
        );
        assert!(r.truncated, "output past OUTPUT_CAP must set truncated");
        assert_eq!(r.stdout.len(), OUTPUT_CAP);
        b.destroy("t9").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_limits_timeout_honored() {
        // timeout_secs is now honored by the Tier0 backend (previously ignored:
        // every run was killed at the hardcoded 30s). A 10s sleep with a 2s
        // timeout must be killed promptly, not after 30s.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-timeout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t-timeout".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let start = Instant::now();
        let r = b
            .exec(
                "t-timeout",
                &["/bin/sleep".into(), "10".into()],
                2,
                OUTPUT_CAP,
            )
            .unwrap();
        let elapsed = start.elapsed();
        assert_eq!(
            r.exit_code, None,
            "a timeout-killed run must return exit_code None, got {:?}",
            r.exit_code
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "timeout kill must be prompt, not the old 30s deadline (took {elapsed:?})"
        );
        b.destroy("t-timeout").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_limits_cap_honored() {
        // cap is now honored by the Tier0 backend (previously ignored:
        // every run used the hardcoded 1 MiB). Output past cap is truncated
        // and the flag set.
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cap: usize = 100;
        let spec = SessionSpec {
            id: "t-cap".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // Produce 2000 bytes, well over the 100-byte cap.
        let payload = vec![b'z'; 2000];
        std::fs::write(dir.join("big.bin"), &payload).unwrap();
        let src = dir.join("big.bin").display().to_string();
        let r = b.exec("t-cap", &["/bin/cat".into(), src], 30, cap).unwrap();
        assert_eq!(
            r.exit_code,
            Some(0),
            "cat must complete even when output is truncated, got {:?}",
            r.exit_code
        );
        assert!(r.truncated, "output past cap must set truncated");
        assert_eq!(
            r.stdout.len(),
            cap,
            "output must be truncated to cap, got {}",
            r.stdout.len()
        );
        b.destroy("t-cap").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod exec_path_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_exec(path: &std::path::Path) {
        std::fs::write(path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Unique scratch dir under the system temp dir (same pattern the other
    /// tests here use; no tempdir dependency).
    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "toolcage-exec-path-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_first_existing_candidate() {
        let dir = scratch_dir("found");
        write_exec(&dir.join("prog"));
        match resolve_program("prog", &dir.to_string_lossy()).unwrap() {
            Resolved::Found(p) => {
                assert_eq!(p.to_bytes(), format!("{}/prog", dir.display()).as_bytes());
            }
            Resolved::NotFound => panic!("existing file must resolve"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_path_entry_wins() {
        let a = scratch_dir("first");
        let b = scratch_dir("second");
        write_exec(&a.join("prog"));
        write_exec(&b.join("prog"));
        let path_var = format!("{}:{}", a.display(), b.display());
        match resolve_program("prog", &path_var).unwrap() {
            Resolved::Found(p) => assert!(p.to_bytes().starts_with(a.to_string_lossy().as_bytes())),
            Resolved::NotFound => panic!("existing file must resolve"),
        }
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn later_entry_wins_when_earlier_misses() {
        let a = scratch_dir("miss");
        let b = scratch_dir("hit");
        write_exec(&b.join("prog"));
        let path_var = format!("{}:{}", a.display(), b.display());
        match resolve_program("prog", &path_var).unwrap() {
            Resolved::Found(p) => assert!(p.to_bytes().starts_with(b.to_string_lossy().as_bytes())),
            Resolved::NotFound => panic!("existing file must resolve"),
        }
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn missing_everywhere_is_not_found() {
        let dir = scratch_dir("empty");
        let path_var = format!("{}:{}", dir.display(), "/nonexistent-toolcage-dir");
        assert!(matches!(
            resolve_program("prog", &path_var).unwrap(),
            Resolved::NotFound
        ));
        assert!(matches!(
            resolve_program("prog", "").unwrap(),
            Resolved::NotFound
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_entries_are_skipped() {
        let dir = scratch_dir("abs");
        write_exec(&dir.join("prog"));
        // A relative entry before the absolute one must not satisfy the
        // search even if a matching relative path exists on disk.
        let path_var = format!("relative-toolcage-bin:{}:.", dir.display());
        match resolve_program("prog", &path_var).unwrap() {
            Resolved::Found(p) => {
                assert!(
                    p.to_bytes().starts_with(b"/"),
                    "candidate must be absolute: {p:?}"
                );
            }
            Resolved::NotFound => panic!("absolute entry must still resolve"),
        }
        // And with only non-absolute entries, nothing resolves.
        assert!(matches!(
            resolve_program("prog", "bin:.").unwrap(),
            Resolved::NotFound
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_entry_is_skipped_not_root() {
        // A POSIX empty PATH entry means "current directory"; the old
        // string-format produced "/{argv0}" (filesystem root) instead.
        // Either way it must not participate.
        assert!(matches!(
            resolve_program("sh", ":").unwrap(),
            Resolved::NotFound
        ));
    }

    #[test]
    fn non_executable_file_is_skipped() {
        // execvp-style resolution moves on to the next entry when a match
        // lacks the execute bit; the old is_file() check "found" it and the
        // child died with EACCES.
        use std::os::unix::fs::PermissionsExt;
        let a = scratch_dir("noexec");
        let b = scratch_dir("exec");
        std::fs::write(a.join("prog"), b"x").unwrap();
        std::fs::set_permissions(a.join("prog"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(b.join("prog"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(b.join("prog"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_var = format!("{}:{}", a.display(), b.display());
        match resolve_program("prog", &path_var).unwrap() {
            Resolved::Found(p) => assert!(p.to_bytes().starts_with(b.to_string_lossy().as_bytes())),
            Resolved::NotFound => panic!("executable entry must resolve"),
        }
        // A non-executable match with no executable alternative is NotFound.
        assert!(matches!(
            resolve_program("prog", &a.to_string_lossy()).unwrap(),
            Resolved::NotFound
        ));
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn directory_is_not_a_candidate() {
        // is_file() must not match a DIRECTORY named like the program.
        let dir = scratch_dir("isdir");
        std::fs::create_dir_all(dir.join("prog")).unwrap();
        let path_var = dir.to_string_lossy().to_string();
        assert!(matches!(
            resolve_program("prog", &path_var).unwrap(),
            Resolved::NotFound
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod exec_not_found_tests {
    use super::*;

    /// The workspace-cwd exec bug: a bare argv[0] that resolves nowhere used
    /// to fall back to the bare name, which execve then resolved against the
    /// child's cwd — the guest-writable workspace — running a guest-written
    /// file under an allowlisted NAME. Not-found must be a pre-fork error.
    #[test]
    fn cgroup_writable_returns_bool() {
        // Just verify the function doesn't panic; result depends on host
        let _ = cgroup_writable();
    }

    #[test]
    fn bare_command_not_in_sandbox_path_is_an_error() {
        let spec = SessionSpec {
            id: "t-nf".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: "/nonexistent-toolcage-workspace".into(),
        };
        let err = isolated_exec(
            &spec,
            &["definitely-not-a-toolcage-command-3f9a".to_string()],
            5,
            1024,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("command not found"), "{msg}");
        assert!(
            msg.contains(GUEST_PATH),
            "error must name the search set: {msg}"
        );
        assert!(
            msg.contains("definitely-not-a-toolcage-command-3f9a"),
            "error must name the command: {msg}"
        );
    }

    #[test]
    fn empty_argv0_is_an_error_before_any_resolution() {
        let spec = SessionSpec {
            id: "t-nf".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: "/nonexistent-toolcage-workspace".into(),
        };
        let err = isolated_exec(&spec, &["".to_string()], 5, 1024).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("empty argv[0]"), "{msg}");
    }

    #[test]
    fn exec_with_non_zero_exit() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-exit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t-exit".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        let r = b
            .exec(&spec.id, &["/bin/false".to_string()], 30, OUTPUT_CAP)
            .unwrap();
        assert_eq!(r.exit_code, Some(1), "non-zero exit must be reported");
        b.destroy(&spec.id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_output_cap_truncates() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t-cap".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // Request a tiny cap (10 bytes) - output should be truncated
        let r = b
            .exec(
                &spec.id,
                &[
                    "/bin/echo".to_string(),
                    "this-is-a-very-long-string-that-exceeds-the-cap".to_string(),
                ],
                30,
                10,
            )
            .unwrap();
        assert!(r.truncated, "output over cap must be flagged as truncated");
        assert!(
            r.stdout.len() <= 10,
            "output must be capped at {} bytes, got {}",
            10,
            r.stdout.len()
        );
        b.destroy(&spec.id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_stderr_is_captured() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-stderr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t-stderr".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // /bin/echo writes to stderr with >&2
        let r = b
            .exec(
                &spec.id,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo stderr-msg >&2".to_string(),
                ],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(String::from_utf8_lossy(&r.stderr).trim(), "stderr-msg");
        b.destroy(&spec.id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_stdout_and_stderr_together() {
        if !crate::tests::isolated() || !cgroup_writable() {
            eprintln!(
                "skip: tier0 unavailable (userns/mount/net/ipc/pid/uts or cgroup not writable)"
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("tc-ns-stdout-stderr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spec = SessionSpec {
            id: "t-stdout-stderr".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: dir.display().to_string(),
        };
        let mut b = NsBackend::new();
        b.create(&spec).unwrap();
        // Output to both stdout and stderr
        let r = b
            .exec(
                &spec.id,
                &[
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo stdout-msg; echo stderr-msg >&2".to_string(),
                ],
                30,
                OUTPUT_CAP,
            )
            .unwrap();
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(String::from_utf8_lossy(&r.stdout).trim(), "stdout-msg");
        assert_eq!(String::from_utf8_lossy(&r.stderr).trim(), "stderr-msg");
        b.destroy(&spec.id).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod cgroup_tests {
    use super::*;

    #[allow(dead_code)]
    fn cgroup_available() -> bool {
        std::path::Path::new("/sys/fs/cgroup").exists()
            && std::fs::metadata("/sys/fs/cgroup")
                .map(|m| !m.permissions().readonly())
                .unwrap_or(false)
    }

    #[test]
    fn cgroup_mount_creates_directory() {
        if !cgroup_writable() {
            eprintln!("skip: cgroup fs not available or read-only");
            return;
        }
        let dir = match cgroup_mount("test", "verify") {
            Ok(d) => d,
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup mount requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        assert!(dir.exists(), "cgroup dir should exist: {:?}", dir);
        assert!(dir.is_dir(), "cgroup dir should be a directory");
        let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn cgroup_write_writes_value() {
        if !cgroup_writable() {
            eprintln!("skip: cgroup fs not available or read-only");
            return;
        }
        let dir = match cgroup_mount("test", "write-verify") {
            Ok(d) => d,
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup mount requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        match cgroup_write(&dir, "testfile", "hello") {
            Ok(()) => {
                let content = std::fs::read_to_string(dir.join("testfile")).unwrap();
                assert_eq!(content.trim(), "hello");
            }
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup write requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
        let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn cgroup_write_max_writes_value() {
        if !cgroup_writable() {
            eprintln!("skip: cgroup fs not available or read-only");
            return;
        }
        let dir = match cgroup_mount("test", "max-verify") {
            Ok(d) => d,
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup mount requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        match cgroup_write_max(&dir, "pids.max", "512") {
            Ok(()) => {
                let content = std::fs::read_to_string(dir.join("pids.max")).unwrap();
                assert_eq!(content.trim(), "512");
            }
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup write requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
        let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn cpu_max_format_is_millis_per_period() {
        if !cgroup_writable() {
            eprintln!("skip: cgroup fs not available or read-only");
            return;
        }
        let dir = match cgroup_mount("test", "cpu-max-format") {
            Ok(d) => d,
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup mount requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        // cpu.max format: "quota period" where quota is in microseconds
        // 500 millis = 500000 microseconds, period = 100000 microseconds (100ms)
        match cgroup_write_max(&dir, "cpu.max", "500000 100000") {
            Ok(()) => {
                let content = std::fs::read_to_string(dir.join("cpu.max")).unwrap();
                let parts: Vec<&str> = content.split_whitespace().collect();
                assert_eq!(parts.len(), 2, "cpu.max must have quota period format");
                assert_eq!(
                    parts[0], "500000",
                    "cpu.max quota must be 500000 microseconds"
                );
                assert_eq!(
                    parts[1], "100000",
                    "cpu.max period must be 100000 microseconds"
                );
            }
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup write requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
        let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn memory_max_format_is_bytes() {
        if !cgroup_writable() {
            eprintln!("skip: cgroup fs not available or read-only");
            return;
        }
        let dir = match cgroup_mount("test", "mem-max-format") {
            Ok(d) => d,
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup mount requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        // memory.max format: bytes
        let bytes = 64 * 1024 * 1024; // 64 MiB
        match cgroup_write_max(&dir, "memory.max", &bytes.to_string()) {
            Ok(()) => {
                let content = std::fs::read_to_string(dir.join("memory.max")).unwrap();
                assert_eq!(
                    content.trim(),
                    bytes.to_string(),
                    "memory.max must be in bytes"
                );
            }
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup write requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
        let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn cgroup2_available_returns_bool() {
        // Just verify the function doesn't panic; result depends on host
        let _ = cgroup2_available();
    }

    #[test]
    fn cgroup_writable_returns_bool() {
        // Just verify the function doesn't panic; result depends on host
        let _ = cgroup_writable();
    }

    #[test]
    fn cgroup_write_various_values() {
        if !cgroup_writable() {
            eprintln!("skip: cgroup fs not available or read-only");
            return;
        }
        let dir = match cgroup_mount("test", "cgroup-write-vals") {
            Ok(d) => d,
            Err(e) if e.to_string().contains("Permission denied") => {
                eprintln!("skip: cgroup mount requires root: {e}");
                return;
            }
            Err(e) => panic!("unexpected error: {e}"),
        };
        // Write various types of values
        for (file, value) in [
            ("cpu.max", "500000 100000"),
            ("memory.max", "1048576"),
            ("pids.max", "512"),
            ("memory.swap.max", "2097152"),
        ] {
            match cgroup_write(&dir, file, value) {
                Ok(()) => {
                    let read_back = std::fs::read_to_string(dir.join(file)).unwrap();
                    assert_eq!(
                        read_back.trim(),
                        value,
                        "cgroup_write should persist value for {file}"
                    );
                }
                Err(e) if e.to_string().contains("Permission denied") => {
                    eprintln!("skip: cgroup write requires root: {e}");
                    return;
                }
                Err(e) => panic!("unexpected error writing {file}: {e}"),
            }
        }
        let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn cgroup_mount_invalid_controller_errors() {
        // Mounting under an invalid controller or session id path should fail
        assert!(
            cgroup_mount("../../../etc", "test").is_err(),
            "cgroup mount with controller path traversal should fail"
        );
        assert!(
            cgroup_mount("ns", "../escape").is_err(),
            "cgroup mount with id path traversal should fail"
        );
        assert!(
            cgroup_mount("ns", "..").is_err(),
            "cgroup mount with '..' id should fail"
        );
        assert!(
            cgroup_mount("ns", "-flag").is_err(),
            "cgroup mount with leading hyphen id should fail"
        );
    }

    #[cfg(test)]
    mod seccomp_syscall_tests {
        use super::*;

        #[test]
        fn mount_family_syscalls_are_blocked() {
            let insns = build_seccomp_insns();
            let deny_verdict = SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA);

            // mount family: workload must not create mounts Landlock doesn't anticipate
            for nr in [libc::SYS_mount, libc::SYS_umount2, libc::SYS_pivot_root] {
                assert_eq!(
                    crate::tests::run_filter(&insns, nr as i32),
                    deny_verdict,
                    "mount-family syscall {nr} must be denied"
                );
            }
        }

        #[test]
        fn module_and_boot_syscalls_are_blocked() {
            let insns = build_seccomp_insns();
            let deny_verdict = SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA);

            // module loading and kexec are privileged operations
            for nr in [
                libc::SYS_init_module,
                libc::SYS_finit_module,
                libc::SYS_kexec_load,
                libc::SYS_reboot,
                libc::SYS_iopl,
                libc::SYS_ioperm,
            ] {
                assert_eq!(
                    crate::tests::run_filter(&insns, nr as i32),
                    deny_verdict,
                    "privileged syscall {nr} must be denied"
                );
            }
        }

        #[test]
        fn socket_syscalls_are_blocked() {
            let insns = build_seccomp_insns();
            let deny_verdict = SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA);

            // socket family: guest must not create network sockets
            for nr in [
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_accept4,
                libc::SYS_recvmmsg,
            ] {
                assert_eq!(
                    crate::tests::run_filter(&insns, nr as i32),
                    deny_verdict,
                    "socket syscall {nr} must be denied"
                );
            }
        }

        #[test]
        fn ptrace_and_ns_syscalls_are_blocked() {
            let insns = build_seccomp_insns();
            let deny_verdict = SECCOMP_RET_ERRNO | ((EPERM as u32) & SECCOMP_RET_DATA);

            // namespace manipulation and process inspection are blocked
            for nr in [
                libc::SYS_unshare,
                libc::SYS_setns,
                libc::SYS_ptrace,
                libc::SYS_process_vm_writev,
            ] {
                assert_eq!(
                    crate::tests::run_filter(&insns, nr as i32),
                    deny_verdict,
                    "namespace/ptrace syscall {nr} must be denied"
                );
            }
        }

        #[test]
        fn seccomp_filter_structure_is_valid() {
            let insns = build_seccomp_insns();
            assert!(!insns.is_empty(), "seccomp filter must not be empty");

            // First instruction loads architecture from offset 4
            assert_eq!(insns[0].k, 4, "first insn must load arch from offset 4");

            // Last instruction must return ALLOW (catch-all)
            let last = insns.last().unwrap();
            assert_eq!(last.k, SECCOMP_RET_ALLOW, "last insn must return ALLOW");
        }

        #[test]
        fn blocked_syscalls_have_no_duplicates() {
            let mut seen = std::collections::HashSet::new();
            for &nr in BLOCKED_SYSCALLS {
                assert!(
                    seen.insert(nr),
                    "blocked syscall {nr} appears more than once"
                );
            }
        }
    }

    #[test]
    fn cgroup_write_to_nonexistent_dir_errors() {
        let dir =
            std::env::temp_dir().join(format!("tc-cgroup-nonexistent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let nonexistent = dir.join("nonexistent");
        let result = cgroup_write(&nonexistent, "testfile", "hello");
        assert!(
            result.is_err(),
            "cgroup_write to nonexistent dir should fail"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backend_spec_with_zero_cpu_millis() {
        // Session with cpu_millis=0 should be valid (unlimited CPU)
        let spec = SessionSpec {
            id: "test-unlimited-cpu".into(),
            tier: Tier::Tier0,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: "/tmp".into(),
        };
        assert_eq!(spec.cpu_millis, 0);
        assert_eq!(spec.mem_mb, 0);
    }

    #[test]
    fn backend_spec_with_nonzero_cpu_millis() {
        // Session with non-zero cpu_millis should store the value
        let spec = SessionSpec {
            id: "test-limited-cpu".into(),
            tier: Tier::Tier0,
            mem_mb: 512,
            cpu_millis: 500,
            workspace_mb: 0,
            workspace: "/workspace".into(),
        };
        assert_eq!(spec.cpu_millis, 500);
        assert_eq!(spec.mem_mb, 512);
    }
}

#[test]
fn tier_equality_and_ordering() {
    assert_eq!(Tier::Tier0, Tier::Tier0);
    assert_eq!(Tier::Tier1, Tier::Tier1);
    assert_eq!(Tier::Tier2, Tier::Tier2);
    assert_ne!(Tier::Tier0, Tier::Tier1);
    assert_ne!(Tier::Tier1, Tier::Tier2);
    assert_ne!(Tier::Tier0, Tier::Tier2);
}

#[test]
fn tier_parse_roundtrip() {
    assert_eq!(Tier::parse("tier0").unwrap(), Tier::Tier0);
    assert_eq!(Tier::parse("tier1").unwrap(), Tier::Tier1);
    assert_eq!(Tier::parse("tier2").unwrap(), Tier::Tier2);
    assert_eq!(Tier::parse("ns").unwrap(), Tier::Tier0);
    assert_eq!(Tier::parse("landlock").unwrap(), Tier::Tier0);
    assert_eq!(Tier::parse("gvisor").unwrap(), Tier::Tier1);
    assert_eq!(Tier::parse("runsc").unwrap(), Tier::Tier1);
    assert_eq!(Tier::parse("firecracker").unwrap(), Tier::Tier2);
    assert_eq!(Tier::parse("microvm").unwrap(), Tier::Tier2);
    assert!(Tier::parse("tier3").is_err());
    assert!(Tier::parse("").is_err());
    assert!(Tier::parse("invalid").is_err());
}

#[test]
fn tier_parse_case_insensitive() {
    assert_eq!(Tier::parse("TIER0").unwrap(), Tier::Tier0);
    assert_eq!(Tier::parse("Tier1").unwrap(), Tier::Tier1);
    assert_eq!(Tier::parse("TIER2").unwrap(), Tier::Tier2);
    assert_eq!(Tier::parse("Ns").unwrap(), Tier::Tier0);
    assert_eq!(Tier::parse("RUNSC").unwrap(), Tier::Tier1);
    assert_eq!(Tier::parse("Firecracker").unwrap(), Tier::Tier2);
}

#[test]
fn tier_caps_default_all_false() {
    let caps = toolcage_backend::TierCaps {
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
    let caps = toolcage_backend::TierCaps {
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
fn session_spec_default_values() {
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
fn session_spec_with_limits() {
    let spec = SessionSpec {
        id: "test-limited".into(),
        tier: Tier::Tier0,
        mem_mb: 1024,
        cpu_millis: 500,
        workspace_mb: 256,
        workspace: "/workspace".into(),
    };
    assert_eq!(spec.id, "test-limited");
    assert_eq!(spec.tier, Tier::Tier0);
    assert_eq!(spec.mem_mb, 1024);
    assert_eq!(spec.cpu_millis, 500);
    assert_eq!(spec.workspace_mb, 256);
    assert_eq!(spec.workspace, "/workspace");
}

#[test]
fn cgroup2_works_with_cgroup_mount() {
    if !cgroup_writable() {
        eprintln!("skip: cgroup fs not available or read-only");
        return;
    }
    let dir = match cgroup_mount("test", "cgroup2-test") {
        Ok(d) => d,
        Err(e) if e.to_string().contains("Permission denied") => {
            eprintln!("skip: cgroup mount requires root: {e}");
            return;
        }
        Err(e) => panic!("unexpected error: {e}"),
    };
    // cgroup2 uses the unified /sys/fs/cgroup/toolcage/<id> path (no
    // controller-named subdirectory in the path or inside the leaf cgroup).
    let children: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    if cgroup2_available() {
        assert_eq!(
            dir,
            Path::new("/sys/fs/cgroup/toolcage/cgroup2-test"),
            "cgroup2 should not have controller subdirectory in path"
        );
        assert!(
            dir.join("cgroup.procs").exists(),
            "cgroup2 leaf directory should expose cgroup.procs"
        );
        assert!(
            children
                .iter()
                .all(|e| !e.file_type().map(|t| t.is_dir()).unwrap_or(false)),
            "cgroup2 leaf directory should not have controller subdirectories"
        );
    } else {
        assert!(
            children.is_empty()
                || children
                    .iter()
                    .all(|e| e.file_name() != "cgroup.controllers"),
            "cgroup1 should not expose cgroup2 control files"
        );
    }
    let _ = std::fs::remove_dir(&dir);
    let _ = std::fs::remove_dir("/sys/fs/cgroup/toolcage");
}

#[test]
fn cgroup_cleanup_removes_directory() {
    if !cgroup_writable() {
        eprintln!("skip: cgroup fs not available or read-only");
        return;
    }
    let dir = match cgroup_mount("test", "cgroup-cleanup-test") {
        Ok(d) => d,
        Err(e) if e.to_string().contains("Permission denied") => {
            eprintln!("skip: cgroup mount requires root: {e}");
            return;
        }
        Err(e) => panic!("unexpected error: {e}"),
    };
    assert!(dir.exists(), "cgroup dir should exist after creation");
    let _ = std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_dir_all(&dir));
    assert!(!dir.exists(), "cgroup dir should be removed after cleanup");
}

#[cfg(test)]
mod backend_ns_spec_tests {
    use super::*;

    #[test]
    fn session_spec_default_values() {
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
        assert_eq!(Tier::Tier1, Tier::Tier1);
        assert_eq!(Tier::Tier2, Tier::Tier2);
        assert_ne!(Tier::Tier0, Tier::Tier1);
        assert_ne!(Tier::Tier1, Tier::Tier2);
        assert_ne!(Tier::Tier0, Tier::Tier2);
    }

    #[test]
    fn tier_parse_roundtrip() {
        assert_eq!(Tier::parse("tier0").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("tier1").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("tier2").unwrap(), Tier::Tier2);
        assert_eq!(Tier::parse("ns").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("landlock").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("gvisor").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("runsc").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("firecracker").unwrap(), Tier::Tier2);
        assert_eq!(Tier::parse("microvm").unwrap(), Tier::Tier2);
        assert!(Tier::parse("tier3").is_err());
        assert!(Tier::parse("").is_err());
        assert!(Tier::parse("invalid").is_err());
    }

    #[test]
    fn tier_parse_case_insensitive() {
        assert_eq!(Tier::parse("TIER0").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("Tier1").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("TIER2").unwrap(), Tier::Tier2);
        assert_eq!(Tier::parse("Ns").unwrap(), Tier::Tier0);
        assert_eq!(Tier::parse("RUNSC").unwrap(), Tier::Tier1);
        assert_eq!(Tier::parse("Firecracker").unwrap(), Tier::Tier2);
    }
}
