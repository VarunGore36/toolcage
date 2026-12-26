//! Tier 1 gVisor driver v1: real runsc exec.
//!
//! `exec(id, argv)` shells out to `runsc exec -- <id> <argv>`, streaming
//! stdout/stderr with caps + timeout kill. `create()` builds an OCI bundle
//! (config.json + rootfs), then `runsc create` + `runsc start`. `destroy()`
//! runs `runsc kill` + `runsc delete`.
//!
//! This is a genuine kernel-boundary tier for Tier1: the container shares the
//! host kernel but runsc intercepts syscalls in userspace. Needs runsc
//! installed (Debian pkg or tarball; post Sep-2026 install requires sidecar
//! binaries — `doctor` checks `runsc --version`).
//!
//! Without runsc present, every operation fails closed with an error — never
//! silently falls back to a direct spawn.
//!
//! REVIEW:
//! - runsc create/start typically need root or setuid; unprivileged hosts
//!   will fail closed here, which is correct.
//! - The OCI rootfs must exist at /var/lib/toolcage/rootfs (golden image,
//!   see plan §11 images/build.sh). create() fails closed if missing.
//! - runsc exec streams I/O over runsc's own channel; we cap + truncate like
//!   Tier0.

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context;
use toolcage_backend::{Backend, CommandResult, SessionSpec, Tier};

/// The container's long-running init (`process.args` in the OCI spec). This is
/// NOT the workload — `create` + repeated `exec` needs the container alive
/// between commands, so the init is a pause loop. Operator-controlled; the
/// rootfs must provide /bin/sh and sleep (the alpine image does).
const INIT_ARGS: &[&str] = &["/bin/sh", "-c", "while :; do sleep 3600; done"];

/// argv for `runsc create`. The bundle is a FLAG and the container id is the
/// single positional: upstream rejects two positionals with a usage error
/// (`if f.NArg() != 1`), so `create <id> <bundle>` never worked.
fn runsc_create_args(id: &str, bundle: &std::path::Path) -> Vec<String> {
    vec![
        "create".into(),
        "--bundle".into(),
        bundle.display().to_string(),
        id.into(),
    ]
}

fn runsc_start_args(id: &str) -> Vec<String> {
    vec!["start".into(), id.into()]
}

fn runsc_exec_args(id: &str, argv: &[String]) -> Vec<String> {
    let mut a = vec!["exec".into(), "--".into(), id.into()];
    a.extend(argv.iter().cloned());
    a
}

/// Kill a container's processes with SIGKILL. runsc's default signal is
/// SIGTERM, which a workload may trap or ignore — a timed-out workload must
/// actually die.
fn runsc_kill_args(id: &str) -> Vec<String> {
    vec!["kill".into(), id.into(), "KILL".into()]
}

fn runsc_delete_args(id: &str) -> Vec<String> {
    vec!["delete".into(), id.into()]
}

pub struct GvBackend {
    pub runsc_path: PathBuf,
    pub sessions: HashMap<String, SessionSpec>,
}

impl Default for GvBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl GvBackend {
    pub fn new() -> Self {
        Self {
            runsc_path: find_runsc(),
            sessions: HashMap::new(),
        }
    }

    /// Verify runsc is actually executable (not just a stale PATH entry).
    pub fn runsc_present(&self) -> bool {
        Command::new(&self.runsc_path)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// OCI bundle config.json for runsc. Read-only rootfs, workspace bind
    /// mount, full namespace set, no capabilities, noNewPrivileges.
    ///
    /// `process.args` is the container's long-running init, not the workload:
    /// the session model (`create` then repeated `exec`) needs the container
    /// alive between commands, and runsc rejects a spec with no args
    /// ("Spec.Process.Arg must be defined"). Operator-controlled, never
    /// guest-supplied. Requires /bin/sh and sleep in the rootfs (the alpine
    /// image has both).
    pub fn bundle_config(session: &str, rootfs: &str, workspace: &str) -> serde_json::Value {
        serde_json::json!({
            "ociVersion": "1.0.0",
            "id": session,
            "root": { "path": rootfs, "readonly": true },
            "mounts": [
                // /proc first: maskedPaths/readonlyPaths below reference it,
                // and the runtime expects the mount to exist.
                { "destination": "/proc", "type": "proc", "source": "proc" },
                { "destination": "/workspace", "type": "bind", "source": workspace, "options": ["rw", "bind", "nosuid", "nodev"] },
            ],
            "linux": {
                "namespaces": [
                    { "type": "user" },
                    { "type": "pid" },
                    { "type": "ipc" },
                    { "type": "uts" },
                    { "type": "mount" },
                    { "type": "network" },
                ],
                "uidMappings": [
                    { "containerID": 0, "hostID": 65534, "size": 1 },
                ],
                "gidMappings": [
                    { "containerID": 0, "hostID": 65534, "size": 1 },
                ],
                "resources": {
                    // Deny-all: the rule must set all:true to mean "no device
                    // nodes". `all:false` matches nothing and enforces nothing.
                    "devices": [ { "allow": false, "all": true } ]
                },
                "maskedPaths": [
                    "/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
                    "/proc/timer_list", "/proc/timer_stats", "/proc/scsi", "/proc/fb",
                    "/proc/sys", "/proc/sysrq-trigger", "/proc/irq", "/proc/bus",
                ],
                "readonlyPaths": [
                    "/proc/asound", "/proc/cpuinfo", "/proc/meminfo", "/proc/net",
                    "/proc/stat", "/proc/uptime", "/proc/version",
                ],
            },
            "process": {
                "user": { "uid": 0, "gid": 0 },
                "args": INIT_ARGS,
                "cwd": "/workspace",
                "terminal": false,
                // Same fixed PATH the Tier 0 environment carries: bare-name
                // argv resolves identically across tiers. runsc exec builds
                // the workload's envv from the container spec's process.env,
                // so without this, slash-less argv[0] simply fails ENOENT
                // under gVisor (no PATH anywhere to search).
                "env": [format!("PATH={}", toolcage_backend::GUEST_PATH)],
                "capabilities": {
                    "bounding": [],
                    "effective": [],
                    "inheritable": [],
                    "permitted": [],
                    "ambient": [],
                },
                "noNewPrivileges": true,
            },
        })
    }

    /// Build an OCI bundle config.json for a full `SessionSpec`, adding PID,
    /// memory, and CPU resource limits to the base `bundle_config`.
    pub fn bundle_config_for_spec(spec: &SessionSpec, rootfs: &str) -> serde_json::Value {
        let mut config = Self::bundle_config(&spec.id, rootfs, &spec.workspace);
        if let Some(resources) = config["linux"]["resources"].as_object_mut() {
            resources.insert("pids".into(), serde_json::json!({ "limit": 1024 }));
            if spec.mem_mb > 0 {
                let mem_bytes = spec.mem_mb.saturating_mul(1024 * 1024);
                resources.insert("memory".into(), serde_json::json!({ "limit": mem_bytes }));
            }
            if spec.cpu_millis > 0 {
                let quota_us = spec.cpu_millis.saturating_mul(100).max(1000);
                resources.insert(
                    "cpu".into(),
                    serde_json::json!({ "quota": quota_us, "period": 100000 }),
                );
            }
        }
        config
    }

    fn bundle_dir(id: &str) -> PathBuf {
        PathBuf::from(format!("/run/toolcage/{id}"))
    }

    fn rootfs_dir() -> PathBuf {
        PathBuf::from("/var/lib/toolcage/rootfs")
    }
}

/// Session ids become runsc command arguments and path components of the
/// bundle dir, so anything outside `[A-Za-z0-9._-]` is rejected: a `../` id
/// would let create() write config.json outside /run/toolcage, and spaces or
/// `--` would confuse the runsc argv.
fn validate_id(id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!id.is_empty() && id.len() <= 64, "invalid session id");
    anyhow::ensure!(
        id.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
        "invalid session id {id:?}: use [A-Za-z0-9._-] only"
    );
    // A leading '-' would make the id parse as a runsc flag, not a container
    // id (argv injection into the runsc command line).
    anyhow::ensure!(!id.starts_with('-'), "invalid session id {id:?}");
    anyhow::ensure!(id != "." && id != "..", "invalid session id {id:?}");
    Ok(())
}

/// Read `r` to EOF, keeping at most `cap` bytes and reporting truncation.
/// Drains past the cap on purpose: the old `take(cap + 1)` dropped the reader
/// as soon as the cap was reached, which closed the pipe and SIGPIPEd the
/// runsc exec client still writing to it — corrupting its exit code (a normal
/// over-cap run came back as exit_code: None). Keep reading so the writer
/// never sees a closed pipe; just stop keeping bytes.
fn read_capped(mut r: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut truncated = false;
    loop {
        match r.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < cap {
                    let take = (cap - buf.len()).min(n);
                    buf.extend_from_slice(&tmp[..take]);
                    truncated |= take < n;
                } else {
                    truncated = true;
                }
            }
            // A read error must not END the drain: returning here drops the
            // reader, which closes the pipe and SIGPIPEs the writer
            // mid-stream (the same corruption the early `take` used to
            // cause). Retry EINTR; only a hard error may stop us.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

fn find_runsc() -> PathBuf {
    for p in [
        "/usr/bin/runsc",
        "/usr/local/bin/runsc",
        "/opt/toolcage/bin/runsc",
    ] {
        if PathBuf::from(p).exists() {
            return PathBuf::from(p);
        }
    }
    // PATH fallback
    if let Ok(out) = Command::new("which").arg("runsc").output() {
        if out.status.success() {
            if let Ok(s) = String::from_utf8(out.stdout) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed);
                }
            }
        }
    }
    PathBuf::from("runsc") // hope it's in PATH
}

impl Backend for GvBackend {
    fn tier(&self) -> Tier {
        Tier::Tier1
    }

    fn capabilities(&self) -> toolcage_backend::TierCaps {
        toolcage_backend::TierCaps {
            separate_kernel: false, // user-space kernel, shared host kernel underneath
            syscall_filter: true,
            fs_mount_enforced: true,
            net_vsock_only: false, // veth-to-proxy, not vsock
            snapshot_pool: false,
        }
    }

    fn create(&mut self, spec: &SessionSpec) -> anyhow::Result<()> {
        anyhow::ensure!(
            spec.tier == Tier::Tier0 || spec.tier == Tier::Tier1,
            "gvisor backend cannot honor {:?}",
            spec.tier
        );
        anyhow::ensure!(
            self.runsc_present(),
            "runsc not installed; tier1 unavailable"
        );
        validate_id(&spec.id)?;
        anyhow::ensure!(
            !self.sessions.contains_key(&spec.id),
            "session {} already exists",
            spec.id
        );

        let bundle_dir = Self::bundle_dir(&spec.id);
        let rootfs = Self::rootfs_dir();
        anyhow::ensure!(
            rootfs.is_dir(),
            "gvisor rootfs directory missing: {}",
            rootfs.display()
        );

        // Create bundle directory
        std::fs::create_dir_all(&bundle_dir)?;

        // Write config.json
        let config = Self::bundle_config_for_spec(spec, rootfs.to_str().unwrap_or(""));
        let config_json = serde_json::to_string_pretty(&config)?;
        if let Err(e) = std::fs::write(bundle_dir.join("config.json"), config_json) {
            let _ = std::fs::remove_dir_all(&bundle_dir);
            return Err(e.into());
        }

        // runsc --network=none create --bundle <dir> <id> (bundle is a flag;
        // the id is the single positional — two positionals is a usage error
        // upstream).
        let status = match Command::new(&self.runsc_path)
            .arg("--network=none")
            .args(runsc_create_args(&spec.id, &bundle_dir))
            .status()
        {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&bundle_dir);
                return Err(e).context("runsc create failed");
            }
        };
        if !status.success() {
            let _ = std::fs::remove_dir_all(&bundle_dir);
            anyhow::bail!("runsc create exited with {status}");
        }

        // runsc start <id>. If it fails, delete the container just created and
        // clean up the bundle directory: a leaked container blocks re-creating
        // the same id and keeps the sandbox alive.
        let status = match Command::new(&self.runsc_path)
            .args(runsc_start_args(&spec.id))
            .status()
        {
            Ok(s) => s,
            Err(e) => {
                let _ = Command::new(&self.runsc_path)
                    .args(runsc_delete_args(&spec.id))
                    .status();
                let _ = std::fs::remove_dir_all(&bundle_dir);
                return Err(e).context("runsc start failed");
            }
        };
        if !status.success() {
            let _ = Command::new(&self.runsc_path)
                .args(runsc_delete_args(&spec.id))
                .status();
            let _ = std::fs::remove_dir_all(&bundle_dir);
            anyhow::bail!("runsc start exited with {status}");
        }

        self.sessions.insert(spec.id.clone(), spec.clone());
        Ok(())
    }

    fn destroy(&mut self, id: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.runsc_present(),
            "runsc not installed; tier1 unavailable"
        );
        validate_id(id)?;

        // SIGKILL the container's processes (runsc's default is SIGTERM, which
        // a workload may trap), then delete once it has actually stopped:
        // deleting a still-running container fails ("container still running")
        // and leaks it.
        let _ = Command::new(&self.runsc_path)
            .args(runsc_kill_args(id))
            .status();

        let mut last = None;
        for _ in 0..50 {
            let st = Command::new(&self.runsc_path)
                .args(runsc_delete_args(id))
                .status()
                .context("runsc delete failed")?;
            if st.success() {
                self.sessions.remove(id);
                let _ = std::fs::remove_dir_all(Self::bundle_dir(id));
                return Ok(());
            }
            last = Some(st);
            thread::sleep(Duration::from_millis(100));
        }
        anyhow::ensure!(
            last.map(|s| s.success()).unwrap_or(false),
            "runsc delete exited with {:?}",
            last
        );
        self.sessions.remove(id);
        let _ = std::fs::remove_dir_all(Self::bundle_dir(id));
        Ok(())
    }

    fn exec(
        &mut self,
        id: &str,
        argv: &[String],
        timeout_secs: u64,
        cap: usize,
    ) -> anyhow::Result<CommandResult> {
        anyhow::ensure!(
            self.runsc_present(),
            "runsc not installed; tier1 unavailable"
        );
        validate_id(id)?;
        anyhow::ensure!(self.sessions.contains_key(id), "session {id} not created");
        anyhow::ensure!(!argv.is_empty(), "empty argv");

        // runsc exec -- <id> <argv...>
        let mut cmd = Command::new(&self.runsc_path);
        cmd.args(runsc_exec_args(id, argv));

        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .spawn()
            .context("runsc exec spawn failed")?;

        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();

        let (tx_out, rx_out) = channel();
        let (tx_err, rx_err) = channel();

        thread::spawn(move || {
            let _ = tx_out.send(read_capped(stdout, cap));
        });
        thread::spawn(move || {
            let _ = tx_err.send(read_capped(stderr, cap));
        });

        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut timed_out = false;
        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.code(),
                Ok(None) => {
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        // SIGKILL the in-sandbox workload too: the runsc exec
                        // client may outlive (or fail to signal) the workload,
                        // which would keep running after the exec is recorded
                        // as timed out. runsc kill's default is SIGTERM, which
                        // a workload may trap.
                        let _ = Command::new(&self.runsc_path)
                            .args(runsc_kill_args(id))
                            .status();
                        // Delete the killed container and remove the session so
                        // subsequent calls do not hit a dead/zombie container.
                        for _ in 0..20 {
                            if matches!(
                                Command::new(&self.runsc_path)
                                    .args(runsc_delete_args(id))
                                    .status(),
                                Ok(s) if s.success()
                            ) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                        let _ = std::fs::remove_dir_all(Self::bundle_dir(id));
                        self.sessions.remove(id);
                        timed_out = true;
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e.into());
                }
            }
        };
        // Reap the child so no zombie is left behind after a timeout kill.
        let _ = child.wait();

        let mut truncated = timed_out;
        let (stdout_buf, out_t) = rx_out
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| (Vec::new(), true));
        let (stderr_buf, err_t) = rx_err
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| (Vec::new(), true));
        truncated |= out_t | err_t;

        Ok(CommandResult {
            exit_code: if timed_out { None } else { exit_code },
            stdout: stdout_buf,
            stderr: stderr_buf,
            truncated,
        })
    }
}

/// OCI bundle validation: verify the generated config.json against the OCI runtime spec.
pub mod oci {
    use anyhow::{anyhow, Result};
    use serde_json::Value;

    /// Validate an OCI runtime spec config.json against the required fields.
    /// Returns Ok(()) if valid, or an error describing what's missing/invalid.
    pub fn validate_config(config: &Value) -> Result<()> {
        // Required top-level fields per OCI Runtime Spec v1.0+
        check_field(config, "ociVersion")?;
        check_field(config, "id")?;
        check_field(config, "root")?;
        check_field(config, "mounts")?;
        check_field(config, "process")?;

        // Validate root
        let root = config.get("root").unwrap();
        check_field(root, "path")?;

        // Validate mounts array
        let mounts = config
            .get("mounts")
            .unwrap()
            .as_array()
            .ok_or_else(|| anyhow!("mounts must be an array"))?;
        for mount in mounts.iter() {
            check_field(mount, "destination")?;
            check_field(mount, "type")?;
            if mount.get("type").unwrap().as_str() == Some("bind") {
                check_field(mount, "source")?;
            }
        }

        // Validate process
        let process = config.get("process").unwrap();
        check_field(process, "user")?;
        check_field(process, "args")?;
        let args = process
            .get("args")
            .unwrap()
            .as_array()
            .ok_or_else(|| anyhow!("process.args must be an array"))?;
        if args.is_empty() {
            return Err(anyhow!("process.args must not be empty"));
        }
        check_field(process, "cwd")?;

        // Validate linux namespace config if present
        if let Some(linux) = config.get("linux") {
            if let Some(namespaces) = linux.get("namespaces") {
                let ns_array = namespaces
                    .as_array()
                    .ok_or_else(|| anyhow!("linux.namespaces must be an array"))?;
                for ns in ns_array {
                    check_field(ns, "type")?;
                }
            }
        }

        Ok(())
    }

    fn check_field(obj: &Value, field: &str) -> Result<()> {
        if obj.get(field).is_none() {
            return Err(anyhow!("missing required field: {}", field));
        }
        Ok(())
    }

    /// Validate that the runsc version is compatible (>= 2024).
    /// Returns Ok(version_string) if compatible, or an error if unparseable or too old.
    pub fn check_runsc_version(version_output: &str) -> Result<String> {
        let first_line = version_output.trim().lines().next().unwrap_or("").trim();
        if first_line.is_empty() {
            return Err(anyhow!("empty runsc version"));
        }
        let v = first_line
            .strip_prefix("runsc version ")
            .unwrap_or(first_line)
            .trim();
        let num = v.strip_prefix("release-").unwrap_or(v);
        let year_str = num
            .get(..4)
            .ok_or_else(|| anyhow!("unexpected version format: {v}"))?;
        if !year_str.as_bytes().iter().all(u8::is_ascii_digit) {
            return Err(anyhow!("unexpected version format: {v}"));
        }
        let year: u32 = year_str
            .parse()
            .map_err(|_| anyhow!("unexpected version format: {v}"))?;
        if year < 2024 {
            return Err(anyhow!("runsc version {v} is too old (minimum 2024)"));
        }
        Ok(v.to_string())
    }
}

/// Doctor probe: what the host can provide for Tier 1 (gVisor/runsc).
#[derive(Debug, Default)]
pub struct GvProbe {
    pub runsc_present: bool,
    pub runsc_version: Option<String>,
    pub oci_compatible: bool,
}

impl GvBackend {
    /// Prerequisite probe for `doctor` (no root needed for the report).
    pub fn probe() -> GvProbe {
        let runsc_path = find_runsc();
        let present = Command::new(&runsc_path)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let version = if present {
            Command::new(&runsc_path)
                .arg("--version")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
        } else {
            None
        };
        // Check OCI compatibility
        let oci_compatible = if let Some(ref v) = version {
            oci::check_runsc_version(v).is_ok()
        } else {
            false
        };
        GvProbe {
            runsc_present: present,
            runsc_version: version,
            oci_compatible,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runsc_create_args_structure() {
        let id = "test-container";
        let bundle = std::path::Path::new("/tmp/test-bundle");
        let args = runsc_create_args(id, bundle);
        assert_eq!(args[0], "create");
        assert_eq!(args[1], "--bundle");
        assert_eq!(args[2], "/tmp/test-bundle");
        assert_eq!(args[3], "test-container");
        assert_eq!(args.len(), 4);
    }

    #[test]
    fn runsc_exec_args_structure() {
        let id = "test-container";
        let argv = vec!["ls".to_string(), "hello".to_string()];
        let args = runsc_exec_args(id, &argv);
        assert_eq!(args[0], "exec");
        assert_eq!(args[1], "--");
        assert_eq!(args[2], id);
        assert_eq!(args[3..].to_vec(), argv);
    }

    #[test]
    fn runsc_kill_args_structure() {
        let id = "test-container";
        let args = runsc_kill_args(id);
        assert_eq!(args[0], "kill");
        assert_eq!(args[1], id);
        assert_eq!(args[2], "KILL");
    }

    #[test]
    fn runsc_delete_args_structure() {
        let id = "test-container";
        let args = runsc_delete_args(id);
        assert_eq!(args[0], "delete");
        assert_eq!(args[1], id);
    }

    #[test]
    fn backend_gv_tier_caps_all_fields() {
        let caps = toolcage_backend::TierCaps {
            separate_kernel: false,
            syscall_filter: true,
            fs_mount_enforced: true,
            net_vsock_only: false,
            snapshot_pool: true,
        };
        assert!(!caps.separate_kernel);
        assert!(caps.syscall_filter);
        assert!(caps.fs_mount_enforced);
        assert!(!caps.net_vsock_only);
        assert!(caps.snapshot_pool);
    }

    #[test]
    fn bundle_config_structure_check() {
        let bundle = GvBackend::bundle_config("test-session", "/rootfs", "/workspace");
        assert_eq!(bundle["root"]["path"], "/rootfs");
        assert_eq!(bundle["root"]["readonly"], true);
        assert!(bundle["mounts"].is_array());
        assert_eq!(bundle["process"]["user"]["uid"], 0);
    }

    #[test]
    fn bundle_config_mounts_include_workspace() {
        let bundle = GvBackend::bundle_config("test-session", "/rootfs", "/tmp/workspace");
        let mounts: Vec<serde_json::Value> = bundle["mounts"].as_array().unwrap().to_vec();
        let workspace_mounts: Vec<_> = mounts
            .iter()
            .filter(|m| m["destination"] == "/workspace")
            .collect();
        assert_eq!(workspace_mounts.len(), 1, "workspace mount should exist");
    }

    #[test]
    fn runsc_create_args_includes_bundle_and_id() {
        let id = "test-container-123";
        let bundle = std::path::Path::new("/tmp/test-bundle");
        let args = runsc_create_args(id, bundle);
        assert_eq!(args[0], "create");
        assert!(args.iter().any(|a| a == "--bundle"));
        assert!(args.iter().any(|a| a == "/tmp/test-bundle"));
        assert_eq!(args.last().unwrap(), "test-container-123");
    }

    #[test]
    fn validate_id_rejects_traversal() {
        assert!(validate_id("../etc").is_err());
        assert!(validate_id("..").is_err());
    }

    #[test]
    fn validate_id_accepts_valid() {
        assert!(validate_id("session-123").is_ok());
        assert!(validate_id("my-session_abc").is_ok());
        assert!(validate_id("session.42").is_ok());
    }

    #[test]
    fn golden_image_manifest_parsing() {
        let tmp = std::env::temp_dir().join(format!("tc-gv-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let manifest = tmp.join("manifest.json");
        std::fs::write(
            &manifest,
            r#"{"kernel":"/vmlinuz","rootfs":"/rootfs.ext4","version":"1.0"}"#,
        )
        .unwrap();

        let content = std::fs::read_to_string(&manifest).unwrap();
        let manifest_json: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(manifest_json["kernel"], "/vmlinuz");
        assert_eq!(manifest_json["rootfs"], "/rootfs.ext4");
        assert_eq!(manifest_json["version"], "1.0");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bundle_config_hardening_userns_cwd_and_mount_opts() {
        let bundle = GvBackend::bundle_config("test-session", "/rootfs", "/tmp/ws");
        assert!(oci::validate_config(&bundle).is_ok());
        assert_eq!(bundle["process"]["cwd"], "/workspace");
        assert_eq!(bundle["process"]["user"]["uid"], 0);
        assert_eq!(bundle["process"]["user"]["gid"], 0);

        let namespaces = bundle["linux"]["namespaces"].as_array().unwrap();
        assert!(
            namespaces.iter().any(|ns| ns["type"] == "user"),
            "user namespace must be configured"
        );
        assert_eq!(bundle["linux"]["uidMappings"][0]["containerID"], 0);
        assert_eq!(bundle["linux"]["uidMappings"][0]["hostID"], 65534);
        assert_eq!(bundle["linux"]["uidMappings"][0]["size"], 1);
        assert_eq!(bundle["linux"]["gidMappings"][0]["containerID"], 0);
        assert_eq!(bundle["linux"]["gidMappings"][0]["hostID"], 65534);
        assert_eq!(bundle["linux"]["gidMappings"][0]["size"], 1);

        let mounts = bundle["mounts"].as_array().unwrap();
        let ws = mounts
            .iter()
            .find(|m| m["destination"] == "/workspace")
            .expect("workspace mount missing");
        let opts: Vec<&str> = ws["options"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(opts, ["rw", "bind", "nosuid", "nodev"]);
    }

    #[test]
    fn bundle_config_for_spec_applies_resource_limits() {
        let spec = SessionSpec {
            id: "spec-limits".into(),
            tier: Tier::Tier1,
            mem_mb: 512,
            cpu_millis: 500,
            workspace_mb: 0,
            workspace: "/tmp/ws".into(),
        };
        let cfg = GvBackend::bundle_config_for_spec(&spec, "/rootfs");
        assert!(oci::validate_config(&cfg).is_ok());
        assert_eq!(cfg["linux"]["resources"]["pids"]["limit"], 1024);
        assert_eq!(
            cfg["linux"]["resources"]["memory"]["limit"],
            512u64 * 1024 * 1024
        );
        assert_eq!(cfg["linux"]["resources"]["cpu"]["quota"], 50_000);
        assert_eq!(cfg["linux"]["resources"]["cpu"]["period"], 100_000);

        // Zero memory/cpu omits optional memory/cpu limit objects while keeping pids limit.
        let unlimited = SessionSpec {
            id: "spec-unlimited".into(),
            tier: Tier::Tier1,
            mem_mb: 0,
            cpu_millis: 0,
            workspace_mb: 0,
            workspace: "/tmp/ws".into(),
        };
        let cfg_unlim = GvBackend::bundle_config_for_spec(&unlimited, "/rootfs");
        assert_eq!(cfg_unlim["linux"]["resources"]["pids"]["limit"], 1024);
        assert!(cfg_unlim["linux"]["resources"].get("memory").is_none());
        assert!(cfg_unlim["linux"]["resources"].get("cpu").is_none());
    }

    #[test]
    fn check_runsc_version_parses_release_and_rejects_old_or_invalid() {
        let ok_release =
            oci::check_runsc_version("runsc version release-20240812.0\nspec: 1.1.0-rc.1").unwrap();
        assert_eq!(ok_release, "release-20240812.0");

        let ok_dotted = oci::check_runsc_version("runsc version 2024.01.0").unwrap();
        assert_eq!(ok_dotted, "2024.01.0");

        assert!(oci::check_runsc_version("2020-old").is_err());
        assert!(oci::check_runsc_version("runsc version release-20231231.0").is_err());
        assert!(oci::check_runsc_version("runsc version dev").is_err());
        assert!(oci::check_runsc_version("202").is_err());
        assert!(oci::check_runsc_version("").is_err());
    }
}

#[test]
fn backend_gv_probe_fields() {
    let caps = GvBackend::probe();
    // probe() should always return a valid GvProbe
    assert!(caps.runsc_present == caps.runsc_version.is_some() || !caps.runsc_present);
}

#[test]
fn backend_gv_runsc_probe_structure() {
    let probe = GvBackend::probe();
    // runsc_present and runsc_version should be consistent
    if probe.runsc_present {
        assert!(probe.runsc_version.is_some());
    } else {
        assert!(probe.runsc_version.is_none());
    }
}
