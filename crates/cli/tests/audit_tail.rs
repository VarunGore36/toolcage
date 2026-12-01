// Tests for `toolcage audit tail` command

use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn toolcage() -> Command {
    let bin = env::var("CARGO_BIN_EXE_toolcage").unwrap_or_else(|_| {
        // Fallback for running tests outside of cargo test
        // The binary is built at workspace_root/target/debug/toolcage-cli
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.push("../../target/debug/toolcage-cli");
        eprintln!("Using toolcage binary at: {}", path.display());
        path.to_string_lossy().to_string()
    });
    let mut cmd = Command::new(bin);
    cmd.env("RUST_BACKTRACE", "1");
    cmd
}

fn write_audit_log(dir: &std::path::Path, events: &[&str]) -> std::path::PathBuf {
    let log_path = dir.join("audit.jsonl");
    let mut f = fs::File::create(&log_path).unwrap();
    for e in events {
        writeln!(f, "{}", e).unwrap();
    }
    log_path
}

#[test]
fn audit_tail_shows_last_n_lines() {
    let dir = tempdir().unwrap();
    let events = [
        r#"{"seq":1,"ts_wall":"1000","session":"s1","decision":"allow","actor":"user","action":"proc.exec","result":"success","rule_ids":[],"request_hash":"h1","bytes":100,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":2,"ts_wall":"1001","session":"s1","decision":"deny","actor":"user","action":"proc.exec","result":"failed","rule_ids":["deny:1"],"request_hash":"h2","bytes":0,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":3,"ts_wall":"1002","session":"s2","decision":"allow","actor":"user","action":"http.request","result":"success","rule_ids":[],"request_hash":"h3","bytes":200,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
    ];
    let log = write_audit_log(dir.path(), &events);

    let output = toolcage()
        .args([
            "audit",
            "tail",
            "--log",
            log.to_str().unwrap(),
            "--lines",
            "2",
        ])
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute toolcage: {}", e));
    eprintln!("stdout: {}", String::from_utf8_lossy(&output.stdout));
    eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    eprintln!("status: {:?}", output.status);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Should show last 2 lines (seq 2 and 3)
    assert!(stdout.contains("seq\":2"));
    assert!(stdout.contains("seq\":3"));
    assert!(!stdout.contains("seq\":1"));
}

#[test]
fn audit_tail_filters_by_session() {
    let dir = tempdir().unwrap();
    let events = [
        r#"{"seq":1,"ts_wall":"1000","session":"s1","decision":"allow","actor":"user","action":"proc.exec","result":"success","rule_ids":[],"request_hash":"h1","bytes":100,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":2,"ts_wall":"1001","session":"s2","decision":"deny","actor":"user","action":"proc.exec","result":"failed","rule_ids":["deny:1"],"request_hash":"h2","bytes":0,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":3,"ts_wall":"1002","session":"s1","decision":"allow","actor":"user","action":"http.request","result":"success","rule_ids":[],"request_hash":"h3","bytes":200,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
    ];
    let log = write_audit_log(dir.path(), &events);

    let output = toolcage()
        .args([
            "audit",
            "tail",
            "--log",
            log.to_str().unwrap(),
            "--session",
            "s1",
        ])
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute toolcage: {}", e));
    eprintln!("stdout: {}", String::from_utf8_lossy(&output.stdout));
    eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    eprintln!("status: {:?}", output.status);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Should only show s1 events (seq 1 and 3)
    assert!(stdout.contains("seq\":1"));
    assert!(stdout.contains("seq\":3"));
    assert!(!stdout.contains("seq\":2"));
}

#[test]
fn audit_tail_filters_by_action() {
    let dir = tempdir().unwrap();
    let events = [
        r#"{"seq":1,"ts_wall":"1000","session":"s1","decision":"allow","actor":"user","action":"proc.exec","result":"success","rule_ids":[],"request_hash":"h1","bytes":100,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":2,"ts_wall":"1001","session":"s1","decision":"deny","actor":"user","action":"http.request","result":"failed","rule_ids":["deny:1"],"request_hash":"h2","bytes":0,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":3,"ts_wall":"1002","session":"s1","decision":"allow","actor":"user","action":"proc.exec","result":"success","rule_ids":[],"request_hash":"h3","bytes":200,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
    ];
    let log = write_audit_log(dir.path(), &events);

    let output = toolcage()
        .args([
            "audit",
            "tail",
            "--log",
            log.to_str().unwrap(),
            "--action",
            "proc.exec",
        ])
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute toolcage: {}", e));
    eprintln!("stdout: {}", String::from_utf8_lossy(&output.stdout));
    eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    eprintln!("status: {:?}", output.status);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Should only show proc.exec events (seq 1 and 3)
    assert!(stdout.contains("seq\":1"));
    assert!(stdout.contains("seq\":3"));
    assert!(!stdout.contains("seq\":2"));
}

#[test]
fn audit_tail_filters_by_decision() {
    let dir = tempdir().unwrap();
    let events = [
        r#"{"seq":1,"ts_wall":"1000","session":"s1","decision":"allow","actor":"user","action":"proc.exec","result":"success","rule_ids":[],"request_hash":"h1","bytes":100,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":2,"ts_wall":"1001","session":"s1","decision":"deny","actor":"user","action":"proc.exec","result":"failed","rule_ids":["deny:1"],"request_hash":"h2","bytes":0,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":3,"ts_wall":"1002","session":"s1","decision":"allow","actor":"user","action":"http.request","result":"success","rule_ids":[],"request_hash":"h3","bytes":200,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
    ];
    let log = write_audit_log(dir.path(), &events);

    let output = toolcage()
        .args([
            "audit",
            "tail",
            "--log",
            log.to_str().unwrap(),
            "--decision",
            "deny",
        ])
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute toolcage: {}", e));
    eprintln!("stdout: {}", String::from_utf8_lossy(&output.stdout));
    eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    eprintln!("status: {:?}", output.status);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Should only show deny events (seq 2)
    assert!(!stdout.contains("seq\":1"));
    assert!(stdout.contains("seq\":2"));
    assert!(!stdout.contains("seq\":3"));
}

#[test]
fn audit_tail_multi_value_filters() {
    let dir = tempdir().unwrap();
    let events = [
        r#"{"seq":1,"ts_wall":"1000","session":"s1","decision":"allow","actor":"user","action":"proc.exec","result":"success","rule_ids":[],"request_hash":"h1","bytes":100,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":2,"ts_wall":"1001","session":"s2","decision":"allow","actor":"user","action":"http.request","result":"success","rule_ids":[],"request_hash":"h2","bytes":200,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
        r#"{"seq":3,"ts_wall":"1002","session":"s3","decision":"deny","actor":"user","action":"proc.exec","result":"failed","rule_ids":["deny:1"],"request_hash":"h3","bytes":0,"prev_hash":"","hash":"","token_rev_id":"","claimed_by":"host"}"#,
    ];
    let log = write_audit_log(dir.path(), &events);

    // Filter by multiple sessions
    let output = toolcage()
        .args([
            "audit",
            "tail",
            "--log",
            log.to_str().unwrap(),
            "--session",
            "s1,s2",
        ])
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute toolcage: {}", e));
    eprintln!("stdout: {}", String::from_utf8_lossy(&output.stdout));
    eprintln!("stderr: {}", String::from_utf8_lossy(&output.stderr));
    eprintln!("status: {:?}", output.status);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("seq\":1"));
    assert!(stdout.contains("seq\":2"));
    assert!(!stdout.contains("seq\":3"));
}
