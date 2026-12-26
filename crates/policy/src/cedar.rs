use crate::{Decision, Request};
use anyhow::{anyhow, Result};
use cedar_policy::{
    Authorizer, Context, Entities, EntityId, EntityTypeName, EntityUid, PolicySet, Schema,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// Cedar policy configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CedarConfig {
    /// Path to the Cedar policy file(s).
    pub policy_files: Vec<String>,
    /// Path to the Cedar entities file.
    pub entities_file: Option<String>,
    /// Cedar schema (optional).
    pub schema_file: Option<String>,
}

/// Cedar policy engine for evaluating authorization requests.
pub struct CedarEngine {
    authorizer: Authorizer,
    policy_set: PolicySet,
    entities: Entities,
    schema: Option<Schema>,
}

fn make_uid(type_name: &str, id: &str) -> Result<EntityUid> {
    let ty = EntityTypeName::from_str(type_name)
        .map_err(|e| anyhow!("invalid entity type {}: {}", type_name, e))?;
    let eid = EntityId::from_str(id).map_err(|e| anyhow!("invalid entity id: {}", e))?;
    Ok(EntityUid::from_type_name_and_id(ty, eid))
}

fn cedar_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out
}

fn cedar_escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '*' => out.push_str("\\*"),
            c => out.push(c),
        }
    }
    out
}

impl CedarEngine {
    /// Create a new Cedar engine from configuration.
    pub fn new(config: &CedarConfig) -> Result<Self> {
        let mut policy_set = PolicySet::new();

        // Load schema if provided
        let schema = if let Some(schema_file) = &config.schema_file {
            let schema_text = std::fs::read_to_string(schema_file)
                .map_err(|e| anyhow!("failed to read schema file {}: {}", schema_file, e))?;
            let parsed = if schema_text.trim_start().starts_with('{') {
                Schema::from_json_str(&schema_text)
                    .map_err(|e| anyhow!("failed to parse JSON schema {}: {}", schema_file, e))?
            } else {
                Schema::from_cedarschema_str(&schema_text)
                    .map_err(|e| anyhow!("failed to parse Cedar schema {}: {}", schema_file, e))?
                    .0
            };
            Some(parsed)
        } else {
            None
        };

        // Load policies (each file may contain one or more Cedar policies)
        for policy_file in &config.policy_files {
            let policy_text = std::fs::read_to_string(policy_file)
                .map_err(|e| anyhow!("failed to read policy file {}: {}", policy_file, e))?;
            let file_policies = PolicySet::from_str(&policy_text)
                .map_err(|e| anyhow!("failed to parse policy file {}: {}", policy_file, e))?;
            let _ = policy_set
                .merge(&file_policies, true)
                .map_err(|e| anyhow!("failed to add policy from {}: {}", policy_file, e))?;
        }

        // Load entities if provided
        let entities = if let Some(entities_file) = &config.entities_file {
            let entities_text = std::fs::read_to_string(entities_file)
                .map_err(|e| anyhow!("failed to read entities file {}: {}", entities_file, e))?;
            Entities::from_json_str(&entities_text, schema.as_ref())
                .map_err(|e| anyhow!("failed to parse entities: {}", e))?
        } else {
            Entities::empty()
        };

        let authorizer = Authorizer::new();

        Ok(Self {
            authorizer,
            policy_set,
            entities,
            schema,
        })
    }

    /// Evaluate an authorization request using Cedar policies.
    pub fn authorize(&self, request: &Request) -> Result<Decision> {
        // Global forbid: cloud metadata / link-local always denied before Cedar.
        if request
            .host
            .as_deref()
            .is_some_and(crate::is_forbidden_metadata_host)
        {
            return Ok(Decision {
                allow: false,
                rule_ids: vec!["forbid:metadata".into()],
                reason: "metadata address is never reachable".into(),
            });
        }

        // Convert our Request to a Cedar Request
        let cedar_request = self.convert_request(request)?;

        // Evaluate the request using Cedar's Authorizer
        let response =
            self.authorizer
                .is_authorized(&cedar_request, &self.policy_set, &self.entities);

        match response.decision() {
            cedar_policy::Decision::Allow => Ok(Decision {
                allow: true,
                rule_ids: vec!["cedar:allow".into()],
                reason: "Allowed by Cedar policy".into(),
            }),
            cedar_policy::Decision::Deny => Ok(Decision {
                allow: false,
                rule_ids: vec!["cedar:deny".into()],
                reason: "Denied by Cedar policy".into(),
            }),
        }
    }

    /// Convert our internal Request to a Cedar Request.
    fn convert_request(&self, request: &Request) -> Result<cedar_policy::Request> {
        let (action_name, resource, ctx_json) = match request.action.as_str() {
            "http.request" | "net.connect" => {
                let host = request
                    .host
                    .as_deref()
                    .filter(|h| !h.is_empty())
                    .ok_or_else(|| anyhow!("missing host in network request"))?;
                let method = request.method.as_deref().unwrap_or("").to_ascii_uppercase();
                let raw_path = request.path.as_deref().unwrap_or("/");
                let path_only = raw_path.split('?').next().unwrap_or(raw_path);
                (
                    "http_request",
                    make_uid("toolcage::Host", &host.to_ascii_lowercase())?,
                    serde_json::json!({
                        "method": method,
                        "path": path_only,
                    }),
                )
            }
            "fs.read" => {
                let fs_path = request
                    .fs_path
                    .as_deref()
                    .filter(|p| p.starts_with('/') && !p.contains('\0'))
                    .ok_or_else(|| anyhow!("missing or invalid fs_path for fs.read"))?;
                let canon = crate::canonical_path(fs_path);
                (
                    "fs_read",
                    make_uid("toolcage::Path", &canon)?,
                    serde_json::json!({}),
                )
            }
            "fs.write" => {
                let fs_path = request
                    .fs_path
                    .as_deref()
                    .filter(|p| p.starts_with('/') && !p.contains('\0'))
                    .ok_or_else(|| anyhow!("missing or invalid fs_path for fs.write"))?;
                let canon = crate::canonical_path(fs_path);
                (
                    "fs_write",
                    make_uid("toolcage::Path", &canon)?,
                    serde_json::json!({}),
                )
            }
            "proc.exec" => {
                let argv = request
                    .argv
                    .as_deref()
                    .filter(|a| !a.is_empty())
                    .ok_or_else(|| anyhow!("empty or missing argv for proc.exec"))?;
                (
                    "proc_exec",
                    make_uid("toolcage::Binary", &argv[0])?,
                    serde_json::json!({}),
                )
            }
            other => return Err(anyhow!("unsupported action: {}", other)),
        };

        let principal = make_uid("toolcage::Session", "default")?;
        let action_uid = make_uid("toolcage::Action", action_name)?;
        let context =
            Context::from_json_value(ctx_json, self.schema.as_ref().map(|s| (s, &action_uid)))
                .map_err(|e| anyhow!("failed to create Cedar context: {}", e))?;

        cedar_policy::Request::new(
            principal,
            action_uid,
            resource,
            context,
            self.schema.as_ref(),
        )
        .map_err(|e| anyhow!("failed to create Cedar request: {}", e))
    }
}

/// Load Cedar policies from a directory.
pub fn load_cedar_policies<P: AsRef<std::path::Path>>(dir: P) -> Result<Vec<String>> {
    let mut policies = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("cedar") {
            let content = std::fs::read_to_string(&path)?;
            // Validate one or more Cedar policies in the file
            let _ = PolicySet::from_str(&content)
                .map_err(|e| anyhow!("invalid Cedar policy in {:?}: {}", path, e))?;
            policies.push(content);
        }
    }
    Ok(policies)
}

/// Convert our internal Policy to Cedar policies (for hybrid approach).
pub fn policy_to_cedar(policy: &crate::Policy) -> Result<Vec<String>> {
    let mut cedar_policies = Vec::new();

    // Convert network rules only when network mode is allowlist
    if policy.net.mode.eq_ignore_ascii_case("allowlist") {
        for host_rule in &policy.net.hosts {
            let mut host_names: Vec<String> = Vec::new();
            if let Some(h) = host_rule.host.as_deref().filter(|s| !s.is_empty()) {
                host_names.push(h.to_ascii_lowercase());
            }
            if let Some(a) = host_rule.alias.as_deref().filter(|s| !s.is_empty()) {
                let lower = a.to_ascii_lowercase();
                if !host_names.contains(&lower) {
                    host_names.push(lower);
                }
            }
            if host_names.is_empty() {
                continue;
            }

            let mut conditions = Vec::new();
            if !host_rule.methods.is_empty() {
                let methods = host_rule
                    .methods
                    .iter()
                    .map(|m| format!("\"{}\"", cedar_escape(&m.to_ascii_uppercase())))
                    .collect::<Vec<_>>()
                    .join(", ");
                conditions.push(format!("[{}].contains(context.method)", methods));
            }
            if !host_rule.paths.is_empty() {
                let path_preds: Vec<String> = host_rule
                    .paths
                    .iter()
                    .map(|p| {
                        if let Some(prefix) = p.strip_suffix("/**") {
                            format!(
                                "context.path == \"{}\" || context.path like \"{}/*\"",
                                cedar_escape(prefix),
                                cedar_escape_like(prefix)
                            )
                        } else {
                            format!("context.path == \"{}\"", cedar_escape(p))
                        }
                    })
                    .collect();
                conditions.push(format!("({})", path_preds.join(" || ")));
            }

            let condition = if conditions.is_empty() {
                "true".to_string()
            } else {
                conditions.join(" && ")
            };

            for host_name in host_names {
                let policy_str = format!(
                    "permit(\n    principal,\n    action == toolcage::Action::\"http_request\",\n    resource == toolcage::Host::\"{}\"\n) when {{ {} }};",
                    cedar_escape(&host_name),
                    condition
                );
                cedar_policies.push(policy_str);
            }
        }
    }

    // Convert filesystem rules
    for mount in &policy.fs.mounts {
        let escaped_path = cedar_escape(&crate::canonical_path(&mount.path));
        if mount.mode.eq_ignore_ascii_case("rw") {
            for action in ["fs_read", "fs_write"] {
                cedar_policies.push(format!(
                    "permit(\n    principal,\n    action == toolcage::Action::\"{}\",\n    resource == toolcage::Path::\"{}\"\n);",
                    action, escaped_path
                ));
            }
        } else if mount.mode.eq_ignore_ascii_case("ro") {
            cedar_policies.push(format!(
                "permit(\n    principal,\n    action == toolcage::Action::\"fs_read\",\n    resource == toolcage::Path::\"{}\"\n);",
                escaped_path
            ));
        } else {
            return Err(anyhow!(
                "unknown fs mount mode {:?} on {} (want ro or rw)",
                mount.mode,
                mount.path
            ));
        }
    }

    // Convert exec allowlist
    for binary in &policy.exec.allowlist {
        let policy_str = format!(
            "permit(\n    principal,\n    action == toolcage::Action::\"proc_exec\",\n    resource == toolcage::Binary::\"{}\"\n);",
            cedar_escape(binary)
        );
        cedar_policies.push(policy_str);
    }

    Ok(cedar_policies)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("tc-cedar-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_cedar_config_default() {
        let config = CedarConfig::default();
        assert!(config.policy_files.is_empty());
        assert!(config.entities_file.is_none());
        assert!(config.schema_file.is_none());
    }

    #[test]
    fn ced01_structural_uids_action_dispatch_and_metadata_forbid() {
        let dir = temp_dir("ced01");
        let policy_path = dir.join("allow_all.cedar");
        std::fs::write(&policy_path, "permit(principal, action, resource);").unwrap();

        let engine = CedarEngine::new(&CedarConfig {
            policy_files: vec![policy_path.to_string_lossy().into_owned()],
            entities_file: None,
            schema_file: None,
        })
        .unwrap();

        // Metadata endpoints are denied BEFORE Cedar evaluation even under permit-all.
        for bad_host in [
            "169.254.169.254",
            "0xa9fea9fe",
            "fd00:ec2::254",
            "metadata.google.internal",
        ] {
            let d = engine
                .authorize(&Request {
                    action: "http.request".into(),
                    host: Some(bad_host.into()),
                    method: Some("GET".into()),
                    path: Some("/".into()),
                    fs_path: None,
                    argv: None,
                })
                .unwrap();
            assert!(!d.allow, "{bad_host} must be forbidden");
            assert_eq!(d.rule_ids, vec!["forbid:metadata".to_string()]);
        }

        // Host containing quotes/Cedar syntax cannot inject into EntityUid parsing.
        let scoped_path = dir.join("scoped.cedar");
        std::fs::write(
            &scoped_path,
            r#"permit(principal, action == toolcage::Action::"http_request", resource == toolcage::Host::"example.com");"#,
        )
        .unwrap();
        let scoped = CedarEngine::new(&CedarConfig {
            policy_files: vec![scoped_path.to_string_lossy().into_owned()],
            entities_file: None,
            schema_file: None,
        })
        .unwrap();

        let injected = scoped
            .authorize(&Request {
                action: "http.request".into(),
                host: Some("example.com\" || true".into()),
                method: Some("GET".into()),
                path: Some("/".into()),
                fs_path: Some("/workspace".into()),
                argv: None,
            })
            .unwrap();
        assert!(
            !injected.allow,
            "quoted host must not inject into EntityUid"
        );

        // Mixed fields: http.request ignores fs_path and dispatches strictly on Host.
        let mixed = scoped
            .authorize(&Request {
                action: "http.request".into(),
                host: Some("evil.com".into()),
                method: Some("GET".into()),
                path: Some("/".into()),
                fs_path: Some("/workspace".into()),
                argv: None,
            })
            .unwrap();
        assert!(!mixed.allow);

        // Unknown action errors instead of mis-dispatching.
        assert!(scoped
            .authorize(&Request {
                action: "unknown.action".into(),
                host: Some("example.com".into()),
                method: None,
                path: None,
                fs_path: None,
                argv: None,
            })
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ced02_multi_policy_files_and_schema_enforcement() {
        let dir = temp_dir("ced02");
        let p1 = dir.join("a.cedar");
        let p2 = dir.join("b.cedar");
        let schema_path = dir.join("toolcage.cedarschema");

        // Multi-policy file + second file (tests PolicySet::from_str and ID collision handling)
        std::fs::write(
            &p1,
            r#"
permit(
    principal,
    action == toolcage::Action::"http_request",
    resource == toolcage::Host::"example.com"
) when { ["GET"].contains(context.method) };

forbid(
    principal,
    action == toolcage::Action::"http_request",
    resource == toolcage::Host::"example.com"
) when { context.path like "/admin/*" };
"#,
        )
        .unwrap();
        std::fs::write(
            &p2,
            r#"
permit(
    principal,
    action == toolcage::Action::"http_request",
    resource == toolcage::Host::"other.example.com"
) when { ["GET"].contains(context.method) };
"#,
        )
        .unwrap();
        std::fs::write(
            &schema_path,
            r#"
namespace toolcage {
    entity Session;
    entity Host;
    entity Path;
    entity Binary;
    action "http_request" appliesTo {
        principal: [Session],
        resource: [Host],
        context: {
            method: String,
            path: String,
        }
    };
    action "fs_read" appliesTo {
        principal: [Session],
        resource: [Path],
    };
}
"#,
        )
        .unwrap();

        // load_cedar_policies accepts multi-policy .cedar files
        let loaded = load_cedar_policies(&dir).unwrap();
        assert_eq!(loaded.len(), 2);

        let engine = CedarEngine::new(&CedarConfig {
            policy_files: vec![
                p1.to_string_lossy().into_owned(),
                p2.to_string_lossy().into_owned(),
            ],
            entities_file: None,
            schema_file: Some(schema_path.to_string_lossy().into_owned()),
        })
        .unwrap();

        assert!(
            engine
                .authorize(&Request {
                    action: "http.request".into(),
                    host: Some("example.com".into()),
                    method: Some("GET".into()),
                    path: Some("/public/1".into()),
                    fs_path: None,
                    argv: None,
                })
                .unwrap()
                .allow
        );
        assert!(
            !engine
                .authorize(&Request {
                    action: "http.request".into(),
                    host: Some("example.com".into()),
                    method: Some("GET".into()),
                    path: Some("/admin/secret".into()),
                    fs_path: None,
                    argv: None,
                })
                .unwrap()
                .allow
        );
        assert!(
            engine
                .authorize(&Request {
                    action: "http.request".into(),
                    host: Some("other.example.com".into()),
                    method: Some("GET".into()),
                    path: Some("/".into()),
                    fs_path: None,
                    argv: None,
                })
                .unwrap()
                .allow
        );
        // Schema does not declare proc_exec, so Request::new rejects it.
        assert!(engine
            .authorize(&Request {
                action: "proc.exec".into(),
                host: None,
                method: None,
                path: None,
                fs_path: None,
                argv: Some(vec!["ls".into()]),
            })
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ced03_policy_to_cedar_escaping_mode_gating_and_roundtrip() {
        // net.mode == deny emits no network rules
        let deny_pol = crate::load_yaml(
            r#"
tool: t
version: 0
net:
  mode: deny
  hosts:
    - host: example.com
      methods: [GET]
"#,
        )
        .unwrap();
        assert!(policy_to_cedar(&deny_pol).unwrap().is_empty());

        // Unknown mount mode returns Err
        let mut bad_mount = crate::Policy::default();
        bad_mount.fs.mounts.push(crate::Mount {
            path: "/workspace".into(),
            mode: "readonly".into(),
            source: String::new(),
        });
        assert!(policy_to_cedar(&bad_mount).is_err());

        // Escaping special characters still produces parseable Cedar
        let mut tricky = crate::Policy::default();
        tricky.net.mode = "allowlist".into();
        tricky.net.hosts.push(crate::HostRule {
            host: Some("API.GitHub.com".into()),
            alias: Some("GitHub".into()),
            methods: vec!["get".into(), "post".into()],
            paths: vec!["/repos/acme/app/**".into()],
        });
        tricky.fs.mounts.push(crate::Mount {
            path: "/workspace".into(),
            mode: "rw".into(),
            source: String::new(),
        });
        tricky.fs.mounts.push(crate::Mount {
            path: "/readonly".into(),
            mode: "ro".into(),
            source: String::new(),
        });
        tricky
            .exec
            .allowlist
            .push("weird\"bin\\name\n\r\t\0".into());

        let policies = policy_to_cedar(&tricky).unwrap();
        let combined = policies.join("\n\n");
        let dir = temp_dir("ced03");
        let pfile = dir.join("generated.cedar");
        std::fs::write(&pfile, &combined).unwrap();

        let engine = CedarEngine::new(&CedarConfig {
            policy_files: vec![pfile.to_string_lossy().into_owned()],
            entities_file: None,
            schema_file: None,
        })
        .unwrap();

        // Both real host and alias work, with /** path matching and method checking
        for h in ["api.github.com", "github", "API.GITHUB.COM"] {
            assert!(
                engine
                    .authorize(&Request {
                        action: "http.request".into(),
                        host: Some(h.into()),
                        method: Some("get".into()),
                        path: Some("/repos/acme/app/issues/1?state=open".into()),
                        fs_path: None,
                        argv: None,
                    })
                    .unwrap()
                    .allow
            );
            assert!(
                !engine
                    .authorize(&Request {
                        action: "http.request".into(),
                        host: Some(h.into()),
                        method: Some("DELETE".into()),
                        path: Some("/repos/acme/app/issues/1".into()),
                        fs_path: None,
                        argv: None,
                    })
                    .unwrap()
                    .allow
            );
            assert!(
                !engine
                    .authorize(&Request {
                        action: "http.request".into(),
                        host: Some(h.into()),
                        method: Some("GET".into()),
                        path: Some("/repos/acme/app2/issues".into()),
                        fs_path: None,
                        argv: None,
                    })
                    .unwrap()
                    .allow
            );
        }

        // rw mount permits BOTH fs_read and fs_write; ro permits ONLY fs_read
        for action in ["fs.read", "fs.write"] {
            assert!(
                engine
                    .authorize(&Request {
                        action: action.into(),
                        host: None,
                        method: None,
                        path: None,
                        fs_path: Some("/workspace".into()),
                        argv: None,
                    })
                    .unwrap()
                    .allow
            );
        }
        assert!(
            engine
                .authorize(&Request {
                    action: "fs.read".into(),
                    host: None,
                    method: None,
                    path: None,
                    fs_path: Some("/readonly".into()),
                    argv: None,
                })
                .unwrap()
                .allow
        );
        assert!(
            !engine
                .authorize(&Request {
                    action: "fs.write".into(),
                    host: None,
                    method: None,
                    path: None,
                    fs_path: Some("/readonly".into()),
                    argv: None,
                })
                .unwrap()
                .allow
        );

        // Escaped binary matches literally
        assert!(
            engine
                .authorize(&Request {
                    action: "proc.exec".into(),
                    host: None,
                    method: None,
                    path: None,
                    fs_path: None,
                    argv: Some(vec!["weird\"bin\\name\n\r\t\0".into()]),
                })
                .unwrap()
                .allow
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
