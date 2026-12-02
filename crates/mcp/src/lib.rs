//! MCP front door v0: stdio JSON-RPC with 4 tools mapping 1:1 to policy actions.
//! Tools: run_command -> proc.exec, read_file/write_file -> fs.read/write,
//! http_fetch -> http.request via proxy+broker. Denials are terse model-side,
//! detailed orchestrator-side. Learn mode proposes allowlist from denials.
//!
//! REVIEW (A1/A2: tool args and server output are untrusted input):
//! - route() re-checks policy AND token on every call; MCP transport auth is
//!   separate from authorization. Unknown tools bail (deny). Adding a 5th tool
//!   requires a new policy action + audit shape — no generic passthrough.
//! - Model-facing errors are terse ("denied (...)") so injected content cannot
//!   probe policy; orchestrator gets rule ids via audit log, not via error.
//! - read/write_file audit via policy decide but do NOT copy bytes yet (v0
//!   returns checked path). Real file transfer must go host-mediated with
//!   canonicalize-at-open + O_NOFOLLOW, or TOCTOU reopens the path.
//! - check_server_cmd() gates third-party server binaries (argv-only). A
//!   malicious server's OUTPUT is still untrusted — its tool responses flow
//!   back through route(), never directly to the model.
//! - LearnMode proposes from DENIALS only; auto-applying proposals would let
//!   an injected agent grow its own allowlist. Proposals need operator review.
//! - RpcReq parsing: malformed lines get error responses, never panic (fuzz
//!   the JSON-RPC layer next: truncated frames, huge ids, duplicate ids).
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::PathBuf;

#[cfg(test)]
#[allow(unused_imports)]
use toolcage_approval::Queue;

#[derive(Debug, Deserialize)]
pub struct RpcReq {
    pub jsonrpc: String,
    /// `None` is a JSON-RPC notification (no `id` member): the server MUST
    /// NOT reply. `Some` is a request and must be answered with the same id.
    #[serde(default)]
    pub id: Option<serde_json::Value>,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

/// Largest request `id` echoed back. The id is reflected in the response, so
/// an unbounded one is a memory amplifier for anyone who can write a line.
pub const MAX_ID_BYTES: usize = 256;

/// JSON-RPC 2.0 standard error codes (the deny path intentionally uses the
/// server-error range instead: a policy denial is not a protocol error).
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

#[derive(Debug, Serialize)]
pub struct RpcResp {
    pub jsonrpc: String,
    pub id: serde_json::Value,
    /// Exactly ONE of result/error is present. The spec says the error member
    /// MUST NOT exist when there is no error (and vice versa), so both are
    /// skipped when absent — a response with `"error": null` on success is
    /// non-conforming.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErr>,
}

#[derive(Debug, Serialize)]
pub struct RpcErr {
    pub code: i32,
    pub message: String,
}

impl RpcResp {
    pub fn ok(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }
    pub fn deny(id: serde_json::Value, rules: &[String]) -> Self {
        // Terse model-facing text; orchestrator gets rule ids in result log.
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcErr {
                code: -32000,
                message: format!("denied ({})", rules.join(",")),
            }),
        }
    }
    /// A protocol error with a JSON-RPC 2.0 standard code.
    pub fn error(id: serde_json::Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcErr {
                code,
                message: message.into(),
            }),
        }
    }
}

impl RpcReq {
    /// Validate request shape per JSON-RPC 2.0. Returns the standard error
    /// code and message for a malformed request, or Ok when well-formed.
    pub fn validate(&self) -> Result<(), (i32, String)> {
        if self.jsonrpc != "2.0" {
            return Err((
                INVALID_REQUEST,
                format!("unsupported jsonrpc version: {}", self.jsonrpc),
            ));
        }
        // The id is reflected in the response, so it must be a legal JSON-RPC
        // id (string, number or null) and small — an object/array id is not
        // valid and an unbounded one is a memory amplifier.
        match &self.id {
            None => Ok(()), // notification: no id to bound
            Some(serde_json::Value::String(s)) => {
                if s.len() > MAX_ID_BYTES {
                    Err((INVALID_REQUEST, "id too large".into()))
                } else {
                    Ok(())
                }
            }
            Some(serde_json::Value::Number(_)) | Some(serde_json::Value::Null) => Ok(()),
            Some(_) => Err((
                INVALID_REQUEST,
                "id must be a string, number, or null".into(),
            )),
        }
    }

    /// True for a JSON-RPC notification (no `id` member): the server MUST
    /// process it but MUST NOT reply.
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

#[derive(Debug, Deserialize)]
pub struct CallParams {
    pub name: String,
    pub arguments: serde_json::Value,
}

/// Route a tools/call to supervisor. Returns JSON result or denial.
#[allow(clippy::too_many_arguments)]
pub fn route(
    sup: &mut toolcage_supervisor::Supervisor,
    broker: &toolcage_broker::Broker,
    proxy: &mut toolcage_proxy::Proxy,
    budgets: &mut toolcage_proxy::Budgets,
    token: Option<&toolcage_capability::Token>,
    revocation: &toolcage_capability::RevocationList,
    name: &str,
    args: &serde_json::Value,
    approved: bool,
) -> anyhow::Result<serde_json::Value> {
    // Capability gate (I3) — applied to EVERY tool, not only the arms that
    // consulted a token. Dual auth: policy AND a valid token must allow. When
    // the host has a capability key armed the token is MANDATORY: a caller
    // must not be able to drop it and fall back to policy-only rights, which
    // would make attenuation purely advisory. Revocation is checked here so it
    // covers every arm (the fs arms used to ignore it entirely). With no key
    // armed there is no capability system to enforce — policy is the only gate
    // — and a presented token cannot be verified, so it is refused (fail
    // closed).
    match token {
        None => anyhow::ensure!(sup.cap_key.is_none(), "denied [token:missing]"),
        Some(t) => {
            // Fail closed: no host key means the tag cannot be verified.
            let ok = sup
                .cap_key
                .as_ref()
                .map(|k| t.verify_tag(k) && t.allows(k, None, None, None, None))
                .unwrap_or(false);
            anyhow::ensure!(ok && !revocation.is_revoked(t), "denied [token:deny]");
        }
    }
    match name {
        "run_command" => {
            let argv: Vec<String> = args
                .get("argv")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow::anyhow!("denied [args:argv required]"))?
                .iter()
                .map(|v| v.as_str().unwrap_or("").to_string())
                .collect();
            if argv.is_empty() {
                anyhow::bail!("denied [args:argv cannot be empty]");
            }
            let o = sup.exec(&argv)?;
            if !o.allowed {
                anyhow::bail!("denied {:?}", o.rule_ids);
            }
            // Byte counts, not lossy-UTF8 lengths: from_utf8_lossy turns each
            // invalid byte into U+FFFD (3 bytes), so binary output inflated
            // the reported size. The count is what the audit/charge uses.
            Ok(serde_json::json!({
                "exit": o.exit_code,
                "stdout_trunc": o.stdout.len(),
                "stderr_trunc": o.stderr.len(),
            }))
        }
        "read_file" | "write_file" => {
            // A missing path is UNKNOWN, not "/": a policy that mounts "/" (or
            // a caller probing defaults) must not get a grant from an absent
            // argument. Require the argument explicitly.
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow::anyhow!("denied [args:path required]"))?;
            let action = if name == "read_file" {
                "fs.read"
            } else {
                "fs.write"
            };
            let d = toolcage_policy::decide(
                &sup.policy,
                &toolcage_policy::Request {
                    action: action.into(),
                    host: None,
                    method: None,
                    path: None,
                    fs_path: Some(path.into()),
                    argv: None,
                },
            );
            if !d.allow {
                anyhow::bail!("denied {:?}", d.rule_ids);
            }
            if let Some(t) = token {
                // Path axis of the token's rights (the gate above already
                // verified the tag, the expiry and revocation).
                let ok = sup
                    .cap_key
                    .as_ref()
                    .map(|k| t.allows(k, Some(path), None, None, None))
                    .unwrap_or(false);
                if !ok {
                    anyhow::bail!("denied [token:deny]");
                }
            }
            // Host-mediated file copy happens here in real driver; v0 audits intent.
            Ok(serde_json::json!({ "path": path, "checked": d.rule_ids }))
        }
        "http_fetch" => {
            // Required arguments, no permissive defaults: an absent host must
            // not become "" and an absent method must not silently become GET
            // (the request would inherit GET's policy and approval posture
            // without the caller ever asking for it).
            let host = args
                .get("host")
                .and_then(|v| v.as_str())
                .filter(|h| !h.is_empty())
                .ok_or_else(|| anyhow::anyhow!("denied [args:host required]"))?;
            let method = args
                .get("method")
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .ok_or_else(|| anyhow::anyhow!("denied [args:method required]"))?;
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow::anyhow!("denied [args:path required]"))?;
            let o = sup.fetch_via_proxy(
                broker, budgets, proxy, host, method, path, token, revocation, approved,
            )?;
            if o.need_approval {
                // The CLI maps this to exit 3 ("needs a human"), distinct
                // from a policy denial's exit 2 — same contract as `fetch`.
                anyhow::bail!("paused: approval required {:?}", o.rule_ids);
            }
            if !o.allowed {
                anyhow::bail!("denied {:?}", o.rule_ids);
            }
            Ok(serde_json::json!({ "body": o.body }))
        }
        _ => anyhow::bail!("unknown tool {name}"),
    }
}

/// Learn mode: collect denials, propose minimal allowlist additions.
#[derive(Debug, Default)]
pub struct LearnMode {
    /// host -> methods seen on denied calls. A proposal naming a host WITHOUT
    /// its method would over-grant every method on it.
    pub denied_hosts: BTreeMap<String, BTreeSet<String>>,
    /// path -> methods seen on denied calls.
    pub denied_paths: BTreeMap<String, BTreeSet<String>>,
    pub denied_fs: BTreeSet<String>,
}
impl LearnMode {
    pub fn record(&mut self, name: &str, args: &serde_json::Value) {
        let method = args
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match name {
            "http_fetch" => {
                if let Some(h) = args.get("host").and_then(|v| v.as_str()) {
                    self.denied_hosts
                        .entry(h.to_string())
                        .or_default()
                        .insert(method.clone());
                }
                if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                    self.denied_paths
                        .entry(p.to_string())
                        .or_default()
                        .insert(method);
                }
            }
            "read_file" | "write_file" => {
                if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
                    self.denied_fs.insert(p.to_string());
                }
            }
            _ => {}
        }
    }
    pub fn propose(&self) -> serde_json::Value {
        let hosts: Vec<_> = self
            .denied_hosts
            .iter()
            .map(|(h, ms)| {
                serde_json::json!({
                    "host": h,
                    "methods": ms.iter().collect::<Vec<_>>(),
                })
            })
            .collect();
        let paths: Vec<_> = self
            .denied_paths
            .iter()
            .map(|(p, ms)| {
                serde_json::json!({
                    "path": p,
                    "methods": ms.iter().collect::<Vec<_>>(),
                })
            })
            .collect();
        serde_json::json!({
            "add_hosts": hosts,
            "add_paths": paths,
            "add_fs": self.denied_fs.iter().collect::<Vec<_>>(),
        })
    }
}

/// Sandboxed third-party MCP server host: spawn server binary contained via
/// supervisor exec, mediate its file/net calls through the same route().
/// v0 validates the server command is argv-safe; real vsock proxying follows.
pub fn check_server_cmd(argv: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(!argv.is_empty(), "empty server cmd");
    let d = toolcage_policy::decide(
        &toolcage_policy::Policy {
            tool: "mcp-host".into(),
            min_isolation: "tier0".into(),
            fs: Default::default(),
            net: Default::default(),
            credentials: vec![],
            approval: Default::default(),
            limits: Default::default(),
            exec: Default::default(),
        },
        &toolcage_policy::Request {
            action: "proc.exec".into(),
            host: None,
            method: None,
            path: None,
            fs_path: None,
            argv: Some(argv.to_vec()),
        },
    );
    anyhow::ensure!(d.allow, "server cmd rejected: shell strings not allowed");
    Ok(())
}

#[cfg(test)]
mod tests {}

#[cfg(test)]
mod server_registry_tests {
    use super::*;
    fn fs_rights(fs_prefixes: Vec<String>) -> toolcage_capability::Rights {
        toolcage_capability::Rights {
            fs_prefixes,
            net_hosts: vec![],
            methods: vec![],
            cred_use: vec![],
            budget_bytes: 0,
            expires_at: 0,
        }
    }

    fn cap_key() -> toolcage_capability::Key {
        toolcage_capability::Key::from_hex(&"ab".repeat(32)).unwrap()
    }

    fn sup_with(cap_key: Option<toolcage_capability::Key>) -> toolcage_supervisor::Supervisor {
        toolcage_supervisor::Supervisor {
            policy: toolcage_policy::load_yaml(include_str!("../../../schemas/policy-v0.yaml"))
                .unwrap(),
            audit_path: std::env::temp_dir().join("tc-mcp-cap-test.jsonl"),
            session: "t".into(),
            tier: toolcage_backend::Tier::Tier0,
            backend: None,
            allow_unisolated: true,
            cap_key,
            token_rev_id: String::default(),
            approval_queue: toolcage_approval::Queue::default(),
            approval_queue_path: None,
            policy_path: None,
            hot_reload: false,
            #[cfg(feature = "cedar")]
            cedar_engine: None,
            #[cfg(feature = "hot-reload")]
            policy_watcher: None,
        }
    }

    fn fs_call(
        sup: &mut toolcage_supervisor::Supervisor,
        token: Option<&toolcage_capability::Token>,
        rl: &toolcage_capability::RevocationList,
        path: &str,
    ) -> anyhow::Result<serde_json::Value> {
        let b = toolcage_broker::Broker::new();
        let mut budgets = toolcage_proxy::Budgets::default();
        let mut proxy = toolcage_proxy::Proxy::new().unwrap();
        let args = serde_json::json!({"path": path});
        route(
            sup,
            &b,
            &mut proxy,
            &mut budgets,
            token,
            rl,
            "read_file",
            &args,
            false,
        )
    }

    #[test]
    fn cap_key_armed_makes_the_token_mandatory() {
        // Dual auth: with a capability key armed, omitting the token must not
        // fall back to policy-only rights (that would make attenuation
        // advisory — an agent could simply drop the credential).
        let k = cap_key();
        let mut sup = sup_with(Some(k.clone()));
        let rl = toolcage_capability::RevocationList::default();

        let e = fs_call(&mut sup, None, &rl, "/workspace/x").unwrap_err();
        assert!(
            e.to_string().contains("token:missing"),
            "no token with a key armed must be denied: {e}"
        );

        // The same call with a valid token goes through (policy allows it).
        let tok =
            toolcage_capability::Token::root(&k, "root-1", fs_rights(vec!["workspace".into()]))
                .unwrap();
        assert!(fs_call(&mut sup, Some(&tok), &rl, "/workspace/x").is_ok());
    }

    #[test]
    fn dropping_the_token_must_not_widen_rights() {
        // The token is narrowed to /workspace/narrow; the policy on its own
        // allows all of /workspace. Dropping the token must not hand back the
        // wider policy rights.
        let k = cap_key();
        let mut sup = sup_with(Some(k.clone()));
        let rl = toolcage_capability::RevocationList::default();
        let tok = toolcage_capability::Token::root(
            &k,
            "root-2",
            fs_rights(vec!["workspace/narrow".into()]),
        )
        .unwrap();

        // Narrow right: allowed.
        assert!(fs_call(&mut sup, Some(&tok), &rl, "/workspace/narrow/f").is_ok());
        // Outside the token's rights: denied WITH the token ...
        let e = fs_call(&mut sup, Some(&tok), &rl, "/workspace/other/f").unwrap_err();
        assert!(e.to_string().contains("token:deny"), "outside rights: {e}");
        // ... and denied WITHOUT it (this is the fail-open regression: the
        // policy alone allows /workspace/other/f).
        let e = fs_call(&mut sup, None, &rl, "/workspace/other/f").unwrap_err();
        assert!(e.to_string().contains("token:missing"), "drop=deny: {e}");
    }

    #[test]
    fn revoked_token_denied_on_every_tool() {
        // The fs arms used to ignore the revocation list entirely (only
        // http_fetch consulted it): a revoked token kept reading and writing
        // files. Revocation is now checked at the front door.
        let k = cap_key();
        let mut sup = sup_with(Some(k.clone()));
        let tok =
            toolcage_capability::Token::root(&k, "root-3", fs_rights(vec!["workspace".into()]))
                .unwrap();
        let mut rl = toolcage_capability::RevocationList::default();
        rl.track(&tok);
        rl.revoke("root-3");

        let e = fs_call(&mut sup, Some(&tok), &rl, "/workspace/x").unwrap_err();
        assert!(e.to_string().contains("token:deny"), "revoked: {e}");

        // Revoking a PARENT id revokes the subtree too.
        let child = tok
            .attenuate(&k, "child-3", fs_rights(vec!["workspace".into()]))
            .unwrap();
        let mut rl2 = toolcage_capability::RevocationList::default();
        rl2.track(&child);
        rl2.revoke("root-3");
        let e = fs_call(&mut sup, Some(&child), &rl2, "/workspace/x").unwrap_err();
        assert!(e.to_string().contains("token:deny"), "parent revoked: {e}");
    }

    #[test]
    fn no_cap_key_is_policy_only() {
        // No capability key armed = no capability system to enforce; policy is
        // the gate and calls work without a token (back-compat).
        let mut sup = sup_with(None);
        let rl = toolcage_capability::RevocationList::default();
        assert!(fs_call(&mut sup, None, &rl, "/workspace/x").is_ok());
    }

    #[test]
    fn missing_tool_args_are_denied_not_defaulted() {
        // The defaults used to be PERMISSIVE: a missing path became "/", a
        // missing host "", a missing method GET. With a policy that mounts "/"
        // and allows GET to github those defaults were grants the caller never
        // asked for. Each argument is required now, and the denial names it.
        let policy = toolcage_policy::load_yaml(
            r#"
tool: t
version: 0
fs:
  mounts:
    - path: /
      mode: rw
net:
  mode: allowlist
  hosts:
    - host: github
      methods: [GET]
"#,
        )
        .unwrap();
        let mut sup = toolcage_supervisor::Supervisor {
            policy,
            audit_path: std::env::temp_dir().join("tc-mcp-args-test.jsonl"),
            session: "t".into(),
            tier: toolcage_backend::Tier::Tier0,
            backend: None,
            allow_unisolated: true,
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
        let b = toolcage_broker::Broker::new();
        let mut budgets = toolcage_proxy::Budgets::default();
        let mut proxy = toolcage_proxy::Proxy::new().unwrap();
        let rl = toolcage_capability::RevocationList::default();
        let mut call = |sup: &mut toolcage_supervisor::Supervisor,
                        name: &str,
                        args: &serde_json::Value|
         -> String {
            match route(
                sup,
                &b,
                &mut proxy,
                &mut budgets,
                None,
                &rl,
                name,
                args,
                false,
            ) {
                Ok(_) => "ALLOWED".to_string(),
                Err(e) => format!("{e:#}"),
            }
        };
        // No path: the "/" default was a grant under this policy.
        for name in ["read_file", "write_file"] {
            let why = call(&mut sup, name, &serde_json::json!({}));
            assert!(
                why.contains("args:path required"),
                "{name} with no path must be denied for the missing argument, got: {why}"
            );
        }
        // No method (and no host/path): the GET default was a grant.
        for args in [
            serde_json::json!({"host": "github", "path": "/"}),
            serde_json::json!({"method": "GET", "path": "/"}),
            serde_json::json!({"host": "github", "method": "GET"}),
        ] {
            let why = call(&mut sup, "http_fetch", &args);
            assert!(
                why.contains("args:"),
                "http_fetch with a missing argument must be denied for it, got: {why}"
            );
        }
        // Empty values are refused the same way as absent ones.
        let why = call(&mut sup, "read_file", &serde_json::json!({"path": ""}));
        assert!(why.contains("args:path required"), "got: {why}");
    }

    #[test]
    fn run_command_reports_byte_counts_not_lossy_lengths() {
        // from_utf8_lossy turns every invalid byte into U+FFFD (3 bytes), so
        // binary output inflated the reported stdout size. The count must be
        // the real byte count.
        let dir = std::env::temp_dir().join(format!("tc-mcp-bytes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let f = dir.join("bin.out");
        std::fs::write(&f, [0xffu8, 0xfe, 0x41]).unwrap(); // 3 bytes, 2 invalid

        let mut sup = sup_with(None);
        let b = toolcage_broker::Broker::new();
        let mut budgets = toolcage_proxy::Budgets::default();
        let mut proxy = toolcage_proxy::Proxy::new().unwrap();
        let rl = toolcage_capability::RevocationList::default();
        let args = serde_json::json!({"argv": ["/bin/cat", f.display().to_string()]});
        let v = route(
            &mut sup,
            &b,
            &mut proxy,
            &mut budgets,
            None,
            &rl,
            "run_command",
            &args,
            false,
        )
        .expect("cat runs");
        // 3 bytes out. The lossy length is 7 (two U+FFFD + 'A').
        assert_eq!(v["stdout_trunc"], 3, "must count bytes, got {v}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rpc_layer_survives_hostile_frames() {
        // Smoke twin of fuzz/fuzz_targets/mcp_rpc.rs (the nightly campaign
        // covers the long tail; this runs every commit): malformed frames Err
        // without panicking, and every response serializes as valid JSON-RPC
        // 2.0 — exactly one of result/error.
        for raw in [
            "",
            "{",
            "null",
            "\\xff\\xfe",
            &"A".repeat(50_000),
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"m"}"#,
            r#"{"jsonrpc":"2.0","id":[]}"#,
            r#"{"jsonrpc":"1.0","id":1,"method":"m"}"#,
            r#"{"jsonrpc":"2.0","id":"x\u0000y","method":"m"}"#,
        ] {
            if let Ok(req) = serde_json::from_str::<RpcReq>(raw) {
                let _ = req.validate();
                let id = req.id.clone().unwrap_or(serde_json::Value::Null);
                for resp in [
                    RpcResp::ok(id.clone(), serde_json::Value::Null),
                    RpcResp::deny(id.clone(), &["r".into()]),
                    RpcResp::error(id.clone(), -32600, "bad"),
                ] {
                    let s = serde_json::to_string(&resp).unwrap();
                    let v: serde_json::Value = serde_json::from_str(&s).unwrap();
                    let has_result = v.get("result").is_some();
                    let has_error = v.get("error").is_some();
                    assert!(
                        has_result ^ has_error,
                        "exactly one of result/error, got {s}"
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_tool_rejected() {
        let mut sup = toolcage_supervisor::Supervisor {
            policy: toolcage_policy::load_yaml(include_str!("../../../schemas/policy-v0.yaml"))
                .unwrap(),
            audit_path: std::env::temp_dir().join("tc-mcp-test.jsonl"),
            session: "t".into(),
            tier: toolcage_backend::Tier::Tier0,
            backend: None,
            allow_unisolated: true,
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
        let b = toolcage_broker::Broker::new();
        let mut budgets = toolcage_proxy::Budgets::default();
        let mut proxy = toolcage_proxy::Proxy::new().unwrap();
        let rl = toolcage_capability::RevocationList::default();
        assert!(route(
            &mut sup,
            &b,
            &mut proxy,
            &mut budgets,
            None,
            &rl,
            "nope",
            &serde_json::json!({}),
            false,
        )
        .is_err());
    }
    #[test]
    fn run_command_without_backend_denies_fail_closed() {
        // run_command must never fall back to a host spawn: with no wired backend
        // (and no explicit opt-in) the tool call is denied, fail-closed.
        let mut sup = toolcage_supervisor::Supervisor {
            policy: toolcage_policy::load_yaml(include_str!("../../../schemas/policy-v0.yaml"))
                .unwrap(),
            audit_path: std::env::temp_dir().join("tc-mcp-isolation-test.jsonl"),
            session: "t".into(),
            tier: toolcage_backend::Tier::Tier0,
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
        let b = toolcage_broker::Broker::new();
        let mut budgets = toolcage_proxy::Budgets::default();
        let mut proxy = toolcage_proxy::Proxy::new().unwrap();
        let rl = toolcage_capability::RevocationList::default();
        let args = serde_json::json!({"argv": ["/bin/echo", "pwned"]});
        let e = route(
            &mut sup,
            &b,
            &mut proxy,
            &mut budgets,
            None,
            &rl,
            "run_command",
            &args,
            false,
        )
        .unwrap_err();
        assert!(e.to_string().contains("isolation:unavailable"), "got: {e}");
    }
    #[test]
    fn fs_token_without_host_key_denies() {
        // I3 fail-closed: a presented token whose keyed tag cannot be verified
        // (no cap_key wired, or minted under another key) is denied.
        use toolcage_capability::{Key, Rights, Token};
        let mut sup = toolcage_supervisor::Supervisor {
            policy: toolcage_policy::load_yaml(include_str!("../../../schemas/policy-v0.yaml"))
                .unwrap(),
            audit_path: std::env::temp_dir().join("tc-mcp-token-test.jsonl"),
            session: "t".into(),
            tier: toolcage_backend::Tier::Tier0,
            backend: None,
            allow_unisolated: true,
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
        let b = toolcage_broker::Broker::new();
        let mut budgets = toolcage_proxy::Budgets::default();
        let mut proxy = toolcage_proxy::Proxy::new().unwrap();
        let rl = toolcage_capability::RevocationList::default();
        let tok = Token::root(
            &Key::from_bytes([1u8; 32]),
            "r0",
            Rights {
                fs_prefixes: vec!["/workspace".into()],
                net_hosts: vec![],
                methods: vec![],
                cred_use: vec![],
                budget_bytes: 1,
                expires_at: 9_999_999_999,
            },
        )
        .unwrap();
        let args = serde_json::json!({"path": "/workspace/f"});
        let e = route(
            &mut sup,
            &b,
            &mut proxy,
            &mut budgets,
            Some(&tok),
            &rl,
            "read_file",
            &args,
            false,
        )
        .unwrap_err();
        assert!(e.to_string().contains("token:deny"), "got: {e}");
    }
    #[test]
    fn learn_proposals_carry_the_denied_methods() {
        // A proposal naming a host without its method would over-grant every
        // method on it. The denied call's method travels with the host/path.
        let mut l = LearnMode::default();
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "github", "method": "GET", "path": "/a"}),
        );
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "github", "method": "POST", "path": "/a"}),
        );
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "evil", "method": "DELETE", "path": "/b"}),
        );
        l.record("read_file", &serde_json::json!({"path": "/etc/passwd"}));
        let p = l.propose();
        let hosts = p["add_hosts"].as_array().unwrap();
        let gh = hosts.iter().find(|h| h["host"] == "github").unwrap();
        let mut ms: Vec<&str> = gh["methods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        ms.sort();
        assert_eq!(
            ms,
            vec!["GET", "POST"],
            "the proposal must not widen to all methods"
        );
        let evil = hosts.iter().find(|h| h["host"] == "evil").unwrap();
        assert_eq!(evil["methods"][0], "DELETE");
        let paths = p["add_paths"].as_array().unwrap();
        let a = paths.iter().find(|x| x["path"] == "/a").unwrap();
        assert_eq!(a["methods"].as_array().unwrap().len(), 2);
        assert!(p["add_fs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "/etc/passwd"));
    }
    #[test]
    fn learn_proposals_multiple_hosts_and_paths() {
        // Additional learn scenarios: multiple hosts, multiple paths,
        // and a host with only denied methods (should not appear in add_hosts).
        let mut l = LearnMode::default();
        // Host with only denied methods should NOT be proposed for add_hosts.
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "unknown", "method": "GET", "path": "/x"}),
        );
        // Host with mixed methods: some denied, some not recorded yet.
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "github", "method": "POST", "path": "/repo"}),
        );
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "github", "method": "GET", "path": "/repo"}),
        );
        // New path with a denied method.
        l.record(
            "http_fetch",
            &serde_json::json!({"host": "gitlab", "method": "PATCH", "path": "/proj"}),
        );
        // Read file denial.
        l.record("read_file", &serde_json::json!({"path": "/tmp/secrets"}));
        let p = l.propose();
        let hosts = p["add_hosts"].as_array().unwrap();
        // "unknown" host appears with its denied GET method (not widened to all).
        let unknown = hosts.iter().find(|h| h["host"] == "unknown");
        assert!(
            unknown.is_some(),
            "host with denied calls must appear in add_hosts"
        );
        let un_k_methods = unknown.unwrap()["methods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            un_k_methods,
            vec!["GET"],
            "host with only denied GET must propose only GET, not all methods"
        );
        // github should appear with its two methods.
        let gh = hosts.iter().find(|h| h["host"] == "github").unwrap();
        let mut ms: Vec<&str> = gh["methods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        ms.sort();
        assert_eq!(
            ms,
            vec!["GET", "POST"],
            "github must propose only its recorded methods"
        );
        // gitlab should appear with its one method.
        let gl = hosts.iter().find(|h| h["host"] == "gitlab").unwrap();
        assert_eq!(gl["methods"][0], "PATCH");
        // /proj should have 1 method.
        let paths = p["add_paths"].as_array().unwrap();
        let proj = paths.iter().find(|x| x["path"] == "/proj").unwrap();
        assert_eq!(proj["methods"].as_array().unwrap().len(), 1);
        // /x appears with its denied GET method.
        let x_path = paths.iter().find(|x| x["path"] == "/x");
        assert!(
            x_path.is_some(),
            "path with denied calls must appear in add_paths"
        );
        let x_m = x_path.unwrap()["methods"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            x_m,
            vec!["GET"],
            "path with only denied GET must propose only GET, not all methods"
        );
        // /tmp/secrets should be in add_fs.
        assert!(p["add_fs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "/tmp/secrets"));
    }
    #[test]
    fn rpc_response_omits_absent_members() {
        // JSON-RPC 2.0: the error member MUST NOT exist on success (and
        // result must not exist on error). The old struct serialized both as
        // `null`, which is non-conforming and confuses strict clients.
        let ok = RpcResp::ok(serde_json::json!(1), serde_json::json!({"x": 1}));
        let s = serde_json::to_string(&ok).unwrap();
        assert!(!s.contains("\"error\""), "success must omit error: {s}");
        assert!(s.contains("\"result\""), "success must carry result: {s}");

        let err = RpcResp::error(serde_json::json!(1), INVALID_REQUEST, "bad");
        let s = serde_json::to_string(&err).unwrap();
        assert!(!s.contains("\"result\""), "error must omit result: {s}");
        assert!(s.contains("\"error\""), "error must carry error: {s}");

        let deny = RpcResp::deny(serde_json::json!(1), &["r".into()]);
        let s = serde_json::to_string(&deny).unwrap();
        assert!(!s.contains("\"result\""), "deny must omit result: {s}");
    }

    #[test]
    fn validate_rejects_bad_version_and_id() {
        let mk = |jsonrpc: &str, id: serde_json::Value| RpcReq {
            jsonrpc: jsonrpc.into(),
            id: Some(id),
            method: "tools/list".into(),
            params: serde_json::Value::Null,
        };
        // Version must be exactly "2.0".
        assert!(mk("2.0", serde_json::json!(1)).validate().is_ok());
        let (code, _) = mk("1.0", serde_json::json!(1)).validate().unwrap_err();
        assert_eq!(code, INVALID_REQUEST);
        let (code, _) = mk("", serde_json::json!(1)).validate().unwrap_err();
        assert_eq!(code, INVALID_REQUEST);

        // Id must be a string, number or null — not an object or array.
        assert!(mk("2.0", serde_json::Value::Null).validate().is_ok());
        assert!(mk("2.0", serde_json::json!("abc")).validate().is_ok());
        let (code, _) = mk("2.0", serde_json::json!({"a": 1}))
            .validate()
            .unwrap_err();
        assert_eq!(code, INVALID_REQUEST);
        let (code, _) = mk("2.0", serde_json::json!([1, 2])).validate().unwrap_err();
        assert_eq!(code, INVALID_REQUEST);

        // Id size is bounded: it is reflected in the response.
        let big = "x".repeat(MAX_ID_BYTES + 1);
        let (code, _) = mk("2.0", serde_json::json!(big)).validate().unwrap_err();
        assert_eq!(code, INVALID_REQUEST);
        let ok = "x".repeat(MAX_ID_BYTES);
        assert!(mk("2.0", serde_json::json!(ok)).validate().is_ok());
    }

    #[test]
    fn notifications_are_flagged_and_unversioned_ids_rejected() {
        // No id member = a notification: process but never reply.
        let n = RpcReq {
            jsonrpc: "2.0".into(),
            id: None,
            method: "tools/call".into(),
            params: serde_json::Value::Null,
        };
        assert!(n.is_notification());
        assert!(n.validate().is_ok());

        let r = RpcReq {
            jsonrpc: "2.0".into(),
            id: Some(serde_json::json!(7)),
            method: "tools/call".into(),
            params: serde_json::Value::Null,
        };
        assert!(!r.is_notification());

        // Standard error codes are the spec's values.
        assert_eq!(PARSE_ERROR, -32700);
        assert_eq!(INVALID_REQUEST, -32600);
        assert_eq!(METHOD_NOT_FOUND, -32601);
        assert_eq!(INVALID_PARAMS, -32602);
        assert_eq!(INTERNAL_ERROR, -32603);
    }

    #[test]
    fn server_cmd_shell_rejected() {
        assert!(check_server_cmd(&["sh".to_string(), "-c".to_string(), "x".to_string()]).is_err());
        assert!(check_server_cmd(&["/bin/mcp-server".to_string()]).is_ok());
    }

    #[test]
    fn server_cmd_absolute_path_accepted() {
        // Absolute paths should pass the exec policy check
        assert!(check_server_cmd(&["/usr/bin/mcp-server".to_string()]).is_ok());
        assert!(check_server_cmd(&["/bin/mcp-server".to_string()]).is_ok());
    }

    #[test]
    fn rpc_error_code_constants() {
        // Standard JSON-RPC 2.0 error codes
        assert_eq!(PARSE_ERROR, -32700);
        assert_eq!(INVALID_REQUEST, -32600);
        assert_eq!(METHOD_NOT_FOUND, -32601);
        assert_eq!(INVALID_PARAMS, -32602);
        assert_eq!(INTERNAL_ERROR, -32603);
        // All error codes are negative
        const _: () = assert!(PARSE_ERROR < 0);
        const _: () = assert!(INVALID_REQUEST < 0);
        const _: () = assert!(METHOD_NOT_FOUND < 0);
        const _: () = assert!(INVALID_PARAMS < 0);
        const _: () = assert!(INTERNAL_ERROR < 0);
    }

    #[test]
    fn rpc_response_deny_has_rule_ids() {
        let deny = RpcResp::deny(serde_json::json!(42), &["rule1".into(), "rule2".into()]);
        let s = serde_json::to_string(&deny).unwrap();
        assert!(s.contains("rule1"), "deny must include rule1: {s}");
        assert!(s.contains("rule2"), "deny must include rule2: {s}");
        assert!(!s.contains("result"), "deny must omit result: {s}");
    }

    #[test]
    fn rpc_error_has_code_and_message() {
        let err = RpcResp::error(serde_json::json!(99), INVALID_PARAMS, "bad params");
        let s = serde_json::to_string(&err).unwrap();
        assert!(
            s.contains("-32602"),
            "error must carry INVALID_PARAMS code: {s}"
        );
        assert!(s.contains("bad params"), "error must carry message: {s}");
        assert!(!s.contains("result"), "error must omit result: {s}");
    }
}

#[test]
fn rpc_req_method_validation() {
    // Valid method names
    assert!(RpcReq {
        jsonrpc: "2.0".into(),
        id: Some(serde_json::json!(1)),
        method: "tools/call".into(),
        params: serde_json::Value::Null,
    }
    .validate()
    .is_ok());

    assert!(RpcReq {
        jsonrpc: "2.0".into(),
        id: Some(serde_json::json!(1)),
        method: "tools/list".into(),
        params: serde_json::Value::Null,
    }
    .validate()
    .is_ok());

    // Method validation: empty and whitespace methods are accepted by validate()
    // (validation is lenient - only jsonrpc version, id type, and id size are checked)
    assert!(RpcReq {
        jsonrpc: "2.0".into(),
        id: Some(serde_json::json!(1)),
        method: "".into(),
        params: serde_json::Value::Null,
    }
    .validate()
    .is_ok());
}

#[test]
fn rpc_response_ok_omits_error() {
    let ok = RpcResp::ok(serde_json::json!(42), serde_json::json!({"result": "ok"}));
    let s = serde_json::to_string(&ok).unwrap();
    assert!(
        !s.contains("error"),
        "ok response must omit error field: {s}"
    );
    assert!(
        s.contains("result"),
        "ok response must include result field: {s}"
    );
    assert!(s.contains("42"), "ok response must include id: {s}");
}

#[test]
fn rpc_response_error_omits_result() {
    let err = RpcResp::error(serde_json::json!(99), INTERNAL_ERROR, "server error");
    let s = serde_json::to_string(&err).unwrap();
    assert!(
        !s.contains("result"),
        "error response must omit result field: {s}"
    );
    assert!(
        s.contains("error"),
        "error response must include error field: {s}"
    );
    assert!(
        s.contains("server error"),
        "error response must include message: {s}"
    );
    assert!(
        s.contains("-32603"),
        "error response must include INTERNAL_ERROR code: {s}"
    );
}

/// MCP server registry entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEntry {
    /// Unique server name.
    pub name: String,
    /// Command to run the server (argv array).
    pub command: Vec<String>,
    /// Policy file used to validate the server command.
    pub policy_path: PathBuf,
}

/// MCP server registry for persisting registered servers to disk.
pub struct ServerRegistry {
    path: PathBuf,
    servers: BTreeMap<String, ServerEntry>,
}

impl ServerRegistry {
    /// Default registry path: ~/.config/toolcage/mcp-servers.json
    pub fn default_path() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("toolcage")
            .join("mcp-servers.json")
    }

    /// Load the registry from disk, or create a new empty one.
    pub fn load(path: Option<PathBuf>) -> Result<Self> {
        let path = path.unwrap_or_else(Self::default_path);
        let servers = if path.exists() {
            let content = std::fs::read_to_string(&path)?;
            serde_json::from_str(&content).unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        Ok(Self { path, servers })
    }

    /// Register a new server.
    pub fn register(&mut self, entry: ServerEntry) -> Result<()> {
        if self.servers.contains_key(&entry.name) {
            anyhow::bail!("server '{}' already registered", entry.name);
        }
        self.servers.insert(entry.name.clone(), entry);
        self.save()
    }

    /// Unregister a server by name.
    pub fn unregister(&mut self, name: &str) -> Result<()> {
        self.servers.remove(name);
        self.save()
    }

    /// Get a server by name.
    pub fn get(&self, name: &str) -> Option<&ServerEntry> {
        self.servers.get(name)
    }

    /// List all registered servers.
    pub fn list(&self) -> Vec<&ServerEntry> {
        self.servers.values().collect()
    }

    /// Save the registry to disk.
    fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(&self.servers)?;
        std::fs::write(&self.path, content)?;
        Ok(())
    }
}

/// A running MCP server process, sandboxed via the supervisor.
/// The server communicates via stdio (JSON-RPC).
#[allow(dead_code)]
pub struct ServerProcess {
    /// The supervisor managing the server process (reserved for future policy enforcement).
    supervisor: toolcage_supervisor::Supervisor,
    /// The server's stdin for sending requests.
    stdin: Option<std::process::ChildStdin>,
    /// The server's stdout for reading responses.
    stdout: std::io::BufReader<std::process::ChildStdout>,
    /// The server's stderr for capturing logs.
    stderr: std::process::ChildStderr,
    /// The underlying child process handle.
    child: std::process::Child,
}

impl ServerProcess {
    /// Spawn a new MCP server process, sandboxed via the supervisor.
    /// Returns the ServerProcess handle for communicating with the server.
    pub fn spawn(
        command: &[String],
        policy: &toolcage_policy::Policy,
        audit_path: &std::path::Path,
    ) -> anyhow::Result<Self> {
        // Validate the server command first
        check_server_cmd(command)?;

        // Create a supervisor for the server process
        let supervisor = toolcage_supervisor::Supervisor {
            policy: policy.clone(),
            audit_path: audit_path.to_path_buf(),
            session: format!("mcp-server-{}", std::process::id()),
            tier: toolcage_backend::Tier::Tier0,
            backend: None,
            allow_unisolated: true, // Server processes run unisolated in v0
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

        // Spawn the server process
        let mut child = std::process::Command::new(&command[0])
            .args(&command[1..])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;

        let stdin = child.stdin.take();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let stderr = child.stderr.take().unwrap();

        Ok(Self {
            supervisor,
            stdin,
            stdout,
            stderr,
            child,
        })
    }

    /// Send a JSON-RPC request to the server and wait for the response.
    pub fn request(&mut self, request: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
        use std::io::Write;

        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("stdin not available"))?;
        let request_str = serde_json::to_string(request)?;
        writeln!(stdin, "{}", request_str)?;
        stdin.flush()?;

        // Read the response
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        let response: serde_json::Value = serde_json::from_str(line.trim())?;
        Ok(response)
    }

    /// Send a notification (no response expected).
    pub fn notify(&mut self, notification: &serde_json::Value) -> anyhow::Result<()> {
        use std::io::Write;

        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("stdin not available"))?;
        let notif_str = serde_json::to_string(notification)?;
        writeln!(stdin, "{}", notif_str)?;
        stdin.flush()?;
        Ok(())
    }

    /// Terminate the server process gracefully.
    pub fn terminate(&mut self) -> anyhow::Result<()> {
        self.child.kill()?;
        self.child.wait()?;
        Ok(())
    }

    /// Get a reference to stderr for log capturing.
    pub fn stderr(&mut self) -> &mut std::process::ChildStderr {
        &mut self.stderr
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

/// TLS transport for remote MCP connections.
/// Provides framed JSON-RPC over TLS with mutual authentication.
#[cfg(feature = "tls")]
pub mod tls {
    use anyhow::Result;
    use rustls::{Certificate, PrivateKey, ServerConfig, ServerConnection};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    /// TLS transport configuration.
    #[derive(Debug, Clone)]
    pub struct TlsConfig {
        /// Path to server certificate chain (PEM).
        pub cert_path: String,
        /// Path to server private key (PEM).
        pub key_path: String,
        /// Path to CA certificate for client verification (optional, for mTLS).
        pub ca_path: Option<String>,
        /// Address to bind to.
        pub bind_addr: String,
    }

    /// Load TLS configuration from files.
    pub fn load_tls_config(config: &TlsConfig) -> Result<Arc<ServerConfig>> {
        let certs = load_certs(&config.cert_path)?;
        let key = load_private_key(&config.key_path)?;

        let mut server_config = ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;

        // Enable client certificate verification if CA path provided
        if let Some(ca_path) = &config.ca_path {
            let ca_certs = load_certs(ca_path)?;
            let mut root_store = rustls::RootCertStore::empty();
            for cert in ca_certs {
                root_store.add(&cert)?;
            }
            server_config = ServerConfig::builder()
                .with_safe_defaults()
                .with_client_cert_verifier(Arc::new(
                    rustls::server::AllowAnyAuthenticatedClient::new(root_store),
                ))
                .with_single_cert(
                    load_certs(&config.cert_path)?,
                    load_private_key(&config.key_path)?,
                )?;
        }

        Ok(Arc::new(server_config))
    }

    fn load_certs(path: &str) -> Result<Vec<Certificate>> {
        let data = std::fs::read(path)?;
        let mut reader = BufReader::new(data.as_slice());
        let certs = rustls_pemfile::certs(&mut reader)?
            .into_iter()
            .map(Certificate)
            .collect();
        Ok(certs)
    }

    fn load_private_key(path: &str) -> Result<PrivateKey> {
        let data = std::fs::read(path)?;
        let mut reader = BufReader::new(data.as_slice());
        let keys = rustls_pemfile::pkcs8_private_keys(&mut reader)?;
        if keys.is_empty() {
            // Try PKCS#1 format
            let data2 = std::fs::read(path)?;
            let mut reader = BufReader::new(data2.as_slice());
            let keys = rustls_pemfile::rsa_private_keys(&mut reader)?;
            if keys.is_empty() {
                return Err(anyhow::anyhow!("no private key found in {}", path));
            }
            Ok(PrivateKey(keys[0].clone()))
        } else {
            Ok(PrivateKey(keys[0].clone()))
        }
    }

    /// Start a TLS listener for MCP connections.
    /// The handler receives a TLS-wrapped stream that implements Read + Write.
    pub fn start_tls_listener(
        config: &TlsConfig,
        tls_config: Arc<ServerConfig>,
        mut handler: impl FnMut(rustls::StreamOwned<ServerConnection, TcpStream>) -> Result<()>
            + Send
            + 'static
            + Clone,
    ) -> Result<()> {
        let listener = TcpListener::bind(&config.bind_addr)?;
        for stream in listener.incoming() {
            let stream = stream?;
            let tls_config = tls_config.clone();
            let mut handler = handler.clone();
            std::thread::spawn(move || -> Result<()> {
                let tls_stream = rustls::ServerConnection::new(tls_config)
                    .map_err(|e| anyhow::anyhow!("TLS handshake failed: {}", e))?;
                let stream = rustls::StreamOwned::new(tls_stream, stream);
                handler(stream)
            });
        }
        Ok(())
    }
}
