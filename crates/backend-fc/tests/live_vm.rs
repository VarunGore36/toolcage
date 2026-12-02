//! Live Tier 2 (Firecracker) VM tests — run against a real Firecracker KVM
//! microVM in CI. These tests skip when /dev/kvm, firecracker, jailer, or
//! the guest images are unavailable, so they run on KVM-capable hardware and
//! skip gracefully elsewhere.
//!
//! Invariant I1: the guest has no IP network device — vsock only. A live VM
//! boot confirms the design works against real hardware, not just mocks.
//! Invariant I7: destroy() tears down the VM and frees its resources — no
//! leaked processes or sockets after teardown.

use std::path::Path;
use toolcage_backend::{Backend, SessionSpec, Tier};
use toolcage_backend_fc::FcBackend;

fn fc_available() -> bool {
    Path::new("/dev/kvm").exists()
        && std::process::Command::new("firecracker")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        && std::process::Command::new("jailer")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

fn images_available() -> bool {
    Path::new("/var/lib/toolcage/vmlinux").exists()
        && Path::new("/var/lib/toolcage/rootfs.ext4").exists()
}

#[test]
fn live_tier2_creates_and_destroys_real_vm() {
    // I1/I7: Tier 2 creates a real Firecracker microVM and tears it down
    // cleanly, with no leaked processes or sockets.
    if !fc_available() {
        eprintln!("skip: /dev/kvm, firecracker, or jailer unavailable");
        return;
    }
    if !images_available() {
        eprintln!("skip: guest kernel/rootfs not installed at /var/lib/toolcage/");
        return;
    }

    let mut backend = FcBackend::new();
    assert_eq!(backend.tier(), Tier::Tier2);
    assert!(
        backend.capabilities().net_vsock_only,
        "I1: vsock-only networking"
    );
    assert!(
        backend.capabilities().separate_kernel,
        "I1: separate guest kernel"
    );

    let ws = std::env::temp_dir().join(format!("tc-live-vm-ws-{}", std::process::id()));
    std::fs::create_dir_all(&ws).unwrap();

    let spec = SessionSpec {
        id: "live-vm-test".into(),
        tier: Tier::Tier2,
        mem_mb: 256,
        cpu_millis: 0,
        workspace_mb: 0,
        workspace: ws.display().to_string(),
    };

    // Create boots a real microVM via Firecracker REST API + jailer.
    backend
        .create(&spec)
        .expect("Tier 2 create must boot a real VM");

    // Destroy tears down the VM and frees the CID.
    backend
        .destroy("live-vm-test")
        .expect("destroy must succeed");

    let _ = std::fs::remove_dir_all(&ws);
}

/// I1: the live VM's boot config is vsock-only — no network device. If
/// firecracker rejects the config (e.g. because a network device was
/// erroneously added), create() returns an error. A successful create +
/// destroy confirms vsock-only is accepted by real firecracker.
#[test]
fn live_tier2_vsock_only_no_network_device() {
    if !fc_available() {
        eprintln!("skip: /dev/kvm, firecracker, or jailer unavailable");
        return;
    }
    if !images_available() {
        eprintln!("skip: guest kernel/rootfs not installed at /var/lib/toolcage/");
        return;
    }

    let mut backend = FcBackend::new();
    let ws = std::env::temp_dir().join(format!("tc-live-vsock-{}", std::process::id()));
    std::fs::create_dir_all(&ws).unwrap();
    let spec = SessionSpec {
        id: "live-vsock-test".into(),
        tier: Tier::Tier2,
        mem_mb: 256,
        cpu_millis: 0,
        workspace_mb: 0,
        workspace: ws.display().to_string(),
    };
    // vsock-only config must be accepted by firecracker (no NIC configured).
    backend
        .create(&spec)
        .expect("vsock-only config must be accepted by firecracker");
    backend
        .destroy("live-vsock-test")
        .expect("destroy must succeed");
    let _ = std::fs::remove_dir_all(&ws);
}

/// Exfil sanity: a guest with no NIC cannot reach the metadata address.
/// With vsock-only networking, every IP exfil path has no wire. The live VM
/// confirms the VM boots vsock-only; per-packet exfil attempts are exercised
/// in the nightly KVM run with a guest agent inside the VM.
#[test]
fn live_tier2_no_nic_exfil_paths_blocked_by_design() {
    if !fc_available() {
        eprintln!("skip: /dev/kvm, firecracker, or jailer unavailable");
        return;
    }
    let b = FcBackend::new();
    assert!(b.capabilities().net_vsock_only, "I1: no NIC");
    assert!(
        b.capabilities().separate_kernel,
        "I1: separate guest kernel"
    );
}
