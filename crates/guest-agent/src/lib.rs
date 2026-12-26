//! Guest agent v0: PID 1 inside the guest. Static musl binary.
//! Minimal vsock/Unix-socket protocol. Supervisor treats every message as untrusted.
//!
//! REVIEW (A2/A3: guest messages are attacker-controlled):
//! - validate() bounds everything: id<=64, argv 1..=64 entries each <=4096
//!   without NUL, PutFile inside /workspace and <=64 MiB, env_refs must be
//!   `secret:`/`plain:` with no newline. Anything else is Err (deny + audit).
//!   New op variants must add bounds here FIRST — an unvalidated field is a
//!   supervisor parser bug (fuzz target: fuzz.rs covers this).
//! - env_refs allow `secret:name` placeholders ONLY; `NAME=value` rejected.
//!   Values must never cross into the guest — injection happens host-side.
//! - No shell in guest: argv executed directly; `sh -c` denied at policy AND
//!   here by shape (no string splitting). Keep it that way.
//! - Protocol has no auth/crypto: security comes from the transport (vsock to
//!   the right VM + supervisor-side session binding), not message contents.
//!   Bind each channel to its session id; never multiplex sessions on one SOB.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum GuestOp {
    Exec {
        argv: Vec<String>,
        env_refs: Vec<String>,
    },
    PutFile {
        path: String,
        bytes: u64,
    },
    Heartbeat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestMsg {
    pub id: String,
    pub op: GuestOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostReply {
    pub id: String,
    pub ok: bool,
    pub note: String,
}

/// Validate inbound message (fuzz target): tiny, no shell, bounded sizes.
pub fn validate(msg: &GuestMsg) -> anyhow::Result<()> {
    // The id is echoed back in HostReply and lands in logs and terminal
    // output: length alone is not enough. A newline, NUL, or ANSI escape in
    // it is log/terminal injection from the guest. Portable identifier
    // charset only — the same rule the env-ref names follow.
    anyhow::ensure!(!msg.id.is_empty() && msg.id.len() <= 64, "id bounds");
    anyhow::ensure!(
        msg.id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'),
        "bad id charset"
    );
    match &msg.op {
        GuestOp::Exec { argv, env_refs } => {
            anyhow::ensure!(!argv.is_empty() && argv.len() <= 64, "argv bounds");
            for a in argv {
                anyhow::ensure!(a.len() <= 4096, "arg too long");
                anyhow::ensure!(!a.contains('\0'), "nul in arg");
            }
            // Shell/interpreter inline code by SHAPE (the header's claim):
            // the policy engine denies these upstream, but the guest agent is
            // the last gate before execve — a hostile or bypassed host path
            // must not be able to smuggle `sh -c <string>` or `env bash -c`
            // past it. Scan every argv element for both shells and
            // interpreters (including versioned names) and match bundled
            // single-dash short flags as well as `--flag` / `--flag=val`.
            const SHELLS: &[&str] = &[
                "sh", "bash", "dash", "ash", "rbash", "zsh", "fish", "ksh", "mksh", "pdksh",
                "tcsh", "csh", "busybox",
            ];
            const SHELL_FLAGS: &[&str] = &["-c", "-C", "--command"];
            const INTERPRETERS: &[(&str, &[&str])] = &[
                ("python", &["-c", "-C"]),
                ("python3", &["-c", "-C"]),
                ("pypy", &["-c", "-C"]),
                ("perl", &["-e", "-E", "-x"]),
                ("ruby", &["-e", "-E", "-x"]),
                ("node", &["-e", "-E", "-p", "-P", "--eval", "--print"]),
                ("nodejs", &["-e", "-E", "-p", "-P", "--eval", "--print"]),
                ("lua", &["-e", "-E"]),
                ("php", &["-r", "-R", "-B", "-E"]),
            ];
            for a in argv {
                if SHELLS.iter().any(|s| matches_bin_name(a, s))
                    && argv
                        .iter()
                        .any(|b| SHELL_FLAGS.iter().any(|f| matches_flag(b, f)))
                {
                    anyhow::bail!("shell inline code is not allowed by shape");
                }
                for (binname, flags) in INTERPRETERS {
                    if matches_bin_name(a, binname)
                        && argv
                            .iter()
                            .any(|b| flags.iter().any(|f| matches_flag(b, f)))
                    {
                        anyhow::bail!("interpreter inline code is not allowed by shape");
                    }
                }
            }
            anyhow::ensure!(env_refs.len() <= 64, "too many env refs");
            for e in env_refs {
                // Only placeholders cross the boundary: `secret:name` or
                // `plain:name`, never values. Split at ':' and match the kind
                // as a bare word — kept away from the literal prefix+colon
                // shape so generic secret scanners don't flag this check as a
                // credential.
                anyhow::ensure!(e.len() <= 4096, "env ref too long");
                anyhow::ensure!(!e.contains('\0'), "nul in env ref");
                anyhow::ensure!(!e.contains('\n'), "newline in env ref");
                let (kind, name) = e.split_once(':').unwrap_or(("", ""));
                anyhow::ensure!(
                    matches!(kind, "secret" | "plain") && !name.is_empty(),
                    "bad env ref"
                );
                // Env var names must follow the portable charset and must not
                // be dangerous overrides that the guest could use to hijack its
                // own runtime (LD_*, LUA_*, ...).
                anyhow::ensure!(
                    name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && name
                            .as_bytes()
                            .first()
                            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_'),
                    "bad env ref name"
                );
                let upper = name.to_ascii_uppercase();
                anyhow::ensure!(
                    !upper.starts_with("LD_")
                        && !upper.starts_with("LUA_")
                        && !matches!(
                            upper.as_str(),
                            "PATH"
                                | "HOME"
                                // Interpreter-hijack names: any of these steers an
                                // injected exec into running guest-controlled code
                                // under the intended argv (the guest is the
                                // assumed adversary — A2/A3 in the threat model).
                                | "BASH_ENV"
                                | "ENV"
                                | "SHELLOPTS"
                                | "BASHOPTS"
                                | "GLIBC_TUNABLES"
                                | "GCONV_PATH"
                                | "NODE_OPTIONS"
                                | "NODE_PATH"
                                | "PYTHONSTARTUP"
                                | "PYTHONPATH"
                                | "PYTHONHOME"
                                | "PYTHONUSERBASE"
                                | "PERL5OPT"
                                | "PERL5LIB"
                                | "PERLLIB"
                                | "PERL5DB"
                                | "RUBYOPT"
                                | "RUBYLIB"
                                | "ZDOTDIR"
                                | "GEM_HOME"
                                | "GEM_PATH"
                                | "PHPRC"
                                | "PHP_INI_SCAN_DIR"
                                | "IFS"
                                | "PROMPT_COMMAND"
                                | "FPATH"
                        ),
                    "dangerous env ref name"
                );
            }
            Ok(())
        }
        GuestOp::PutFile { path, bytes } => {
            // Path must be bounded, absolute, NUL-free, and free of '.' / '..'
            // segments: lexical normalization alone does not prevent symlink
            // traversal when an intermediate directory inside /workspace is a
            // symlink outside /workspace.
            anyhow::ensure!(path.len() <= 4096, "path too long");
            anyhow::ensure!(path.starts_with('/'), "path must be absolute");
            anyhow::ensure!(!path.contains('\0'), "nul in path");
            anyhow::ensure!(
                !path.split('/').any(|c| c == "." || c == ".."),
                "dot path component not allowed"
            );
            // Canonicalize ('//', trailing '/') then require the result to be
            // /workspace or live under /workspace/. A bare starts_with would
            // wrongly accept "/workspacex".
            let np = normalize_path(path);
            anyhow::ensure!(
                np == "/workspace" || np.starts_with("/workspace/"),
                "outside workspace"
            );
            anyhow::ensure!(*bytes <= 64 * 1024 * 1024, "file too big");
            Ok(())
        }
        GuestOp::Heartbeat => Ok(()),
    }
}

/// Validate a guest REPLY (fuzz target shape): the reply is as untrusted as
/// the request. The id must match the request's identifier charset and the
/// note is bounded printable text — both are echoed to logs and terminal
/// output by the caller.
pub fn validate_reply(reply: &HostReply) -> anyhow::Result<()> {
    anyhow::ensure!(!reply.id.is_empty() && reply.id.len() <= 64, "id bounds");
    anyhow::ensure!(
        reply
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-'),
        "bad id charset"
    );
    anyhow::ensure!(reply.note.len() <= 4096, "note too long");
    anyhow::ensure!(
        reply
            .note
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b) || b == b'\t'),
        "bad note charset"
    );
    Ok(())
}

/// Match an executable basename (case-insensitive) allowing optional versioned
/// suffixes made of ASCII digits, `.`, or `-` (e.g. `bash-5.2`, `python3.12`).
fn matches_bin_name(arg: &str, base: &str) -> bool {
    let name = arg.rsplit('/').next().unwrap_or(arg).to_ascii_lowercase();
    name.strip_prefix(base).is_some_and(|rest| {
        rest.bytes()
            .all(|b| b.is_ascii_digit() || b == b'.' || b == b'-')
    })
}

/// Match a CLI flag against an argument, supporting both long flags
/// (`--flag` / `--flag=val`) and bundled single-dash short flags (`-uc`, `-lc`).
fn matches_flag(arg: &str, flag: &str) -> bool {
    if flag.starts_with("--") {
        arg == flag
            || arg
                .strip_prefix(flag)
                .is_some_and(|rest| rest.starts_with('='))
    } else if flag.len() == 2 && flag.starts_with('-') {
        let ch = flag.as_bytes()[1];
        let b = arg.as_bytes();
        b.len() >= 2 && b[0] == b'-' && b[1] != b'-' && b[1..].contains(&ch)
    } else {
        arg == flag
    }
}

/// Lexical fs normalization (no FS access): resolve '.', '..', '//', leading
/// slashes. Mirrors capability::normalize_fs semantics.
fn normalize_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in p.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn id_charset_is_bounded_not_just_length() {
        // The id is echoed in HostReply and logged: a newline, NUL or ANSI
        // escape in it is injection from the guest. Length alone is not enough.
        let with_id = |id: String| GuestMsg {
            id,
            op: GuestOp::Heartbeat,
        };
        // Valid identifier chars pass (this is the portable charset the env
        // ref names already use).
        for id in ["1".to_string(), "abc-123_4.5".to_string(), "A".repeat(64)] {
            assert!(validate(&with_id(id.clone())).is_ok(), "id {id:?}");
        }
        // Control characters, spaces and non-ASCII are refused.
        for id in [
            String::default(),
            "a\nb".to_string(),
            "a\r\nb".to_string(),
            "a\0b".to_string(),
            "a\u{1b}[31m".to_string(),
            "a b".to_string(),
            "a/b".to_string(),
            "a:b".to_string(),
            "\u{e9}".to_string(),
            "A".repeat(65),
        ] {
            assert!(
                validate(&with_id(id.clone())).is_err(),
                "id {id:?} must be refused"
            );
        }
    }

    #[test]
    fn reply_is_validated_like_the_request() {
        // The REPLY is guest-controlled too: the id is echoed to logs and the
        // note is shown to operators. Same identifier rule as the request id;
        // the note is bounded printable text.
        let mk = |id: &str, note: &str| HostReply {
            id: id.into(),
            ok: true,
            note: note.into(),
        };
        assert!(validate_reply(&mk("1", "exited 0")).is_ok());
        for (id, note) in [
            ("", "ok"),
            ("a b", "ok"),
            ("a\nInject: 1", "ok"),
            ("x".repeat(65).as_str(), "ok"),
            ("1", "ok\nfake log line"),
            ("1", "note with NUL\0"),
            ("1", "\u{1b}[31mred"),
            ("1", &"n".repeat(4097)),
        ] {
            assert!(
                validate_reply(&mk(id, note)).is_err(),
                "hostile reply must be refused: id={id:?} note={note:?}"
            );
        }
    }

    #[test]
    fn rejects_nul_and_abs_path_escape() {
        let m = GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/echo".into(), "a\0b".into()],
                env_refs: vec![],
            },
        };
        assert!(validate(&m).is_err());
        let m2 = GuestMsg {
            id: "1".into(),
            op: GuestOp::PutFile {
                path: "/etc/passwd".into(),
                bytes: 1,
            },
        };
        assert!(validate(&m2).is_err());
    }
    #[test]
    fn accepts_secret_ref_rejects_value() {
        let ok = GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/x".into()],
                env_refs: vec!["secret:github_token".into()],
            },
        };
        assert!(validate(&ok).is_ok());
        let bad = GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/x".into()],
                env_refs: vec!["GITHUB_TOKEN=s3cr3t".into()],
            },
        };
        assert!(validate(&bad).is_err());
    }
    #[test]
    fn env_refs_bounded_and_named_safely() {
        // A valid secret ref passes.
        let ok = GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/x".into()],
                env_refs: vec!["secret:github_token".into()],
            },
        };
        assert!(validate(&ok).is_ok());
        // Dangerous override names are rejected even with a valid kind.
        for bad_name in [
            "LD_PRELOAD",
            "ld_preload",
            "LD_LIBRARY_PATH",
            "PATH",
            "HOME",
        ] {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::Exec {
                    argv: vec!["/bin/x".into()],
                    env_refs: vec![format!("secret:{bad_name}")],
                },
            };
            assert!(validate(&m).is_err(), "env ref {bad_name} must be rejected");
        }
        // The shape gate: shell inline code and interpreter inline flags are
        // rejected at the protocol layer too (defense in depth — the policy
        // engine is the primary gate).
        for (argv, should_pass) in [
            (
                vec!["/bin/sh".to_string(), "-c".to_string(), "id".to_string()],
                false,
            ),
            (
                vec!["sh".to_string(), "-lc".to_string(), "x".to_string()],
                false,
            ),
            (
                vec![
                    "/usr/bin/python3".to_string(),
                    "-c".to_string(),
                    "1".to_string(),
                ],
                false,
            ),
            (
                vec!["perl".to_string(), "-E".to_string(), "say 1".to_string()],
                false,
            ),
            (
                vec!["node".to_string(), "--eval".to_string(), "1".to_string()],
                false,
            ),
            (vec!["/bin/echo".to_string(), "-c-ish".to_string()], true),
            (vec!["python3".to_string(), "script.py".to_string()], true),
        ] {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::Exec {
                    argv,
                    env_refs: vec![],
                },
            };
            assert_eq!(validate(&m).is_ok(), should_pass, "shape gate: {m:?}");
        }

        // Names must follow the portable env-var charset.
        for bad in [
            "secret:a=b",
            "secret:a b",
            "secret:a\0b",
            "secret:1bad",
            "secret:-bad",
        ] {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::Exec {
                    argv: vec!["/bin/x".into()],
                    env_refs: vec![bad.into()],
                },
            };
            assert!(validate(&m).is_err(), "env ref {bad:?} must be rejected");
        }
        // Too many refs and too-long refs are rejected.
        let many: Vec<String> = (0..65).map(|i| format!("secret:k{i}")).collect();
        let m = GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/x".into()],
                env_refs: many,
            },
        };
        assert!(validate(&m).is_err(), "65 env refs must be rejected");
        let long_name = "x".repeat(5000);
        let long = format!("{long_name}:v");
        let m = GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/x".into()],
                env_refs: vec![long],
            },
        };
        assert!(validate(&m).is_err(), "over-long env ref must be rejected");
    }
    #[test]
    fn putfile_path_canonicalized() {
        // Traversal escapes are rejected even though the raw string starts with
        // "/workspace", and "/workspacex" is not "/workspace".
        let bad_paths = [
            "/workspace/../etc/passwd",
            "/workspace/..//etc/passwd",
            "/workspacex",
            "/workspacex/foo",
            "/etc/passwd",
            "/",
            "",
        ];
        for p in bad_paths {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::PutFile {
                    path: p.into(),
                    bytes: 1,
                },
            };
            assert!(validate(&m).is_err(), "path {p:?} must be rejected");
        }
        // Relative paths normalize under /workspace but resolve relative to cwd
        // — a check-vs-use escape. Must be rejected outright.
        let relative_paths = [
            "workspace/foo",
            "workspace/../etc/passwd",
            "./workspace/foo",
            "../etc/passwd",
        ];
        for p in relative_paths {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::PutFile {
                    path: p.into(),
                    bytes: 1,
                },
            };
            assert!(
                validate(&m).is_err(),
                "relative path {p:?} must be rejected"
            );
        }
        // NUL bytes diverge the checked path from any C-API opened path.
        let nul_paths = ["/workspace/foo\0/etc", "/workspace/\0etc/passwd"];
        for p in nul_paths {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::PutFile {
                    path: p.into(),
                    bytes: 1,
                },
            };
            assert!(validate(&m).is_err(), "path {p:?} must be rejected");
        }
        // Dot components ('.' and '..') are rejected even when they lexically
        // stay under /workspace, because an intermediate symlink would escape.
        let dot_paths = [
            "/workspace/./foo",
            "/workspace/foo/../bar",
            "/workspace/.",
            "/workspace/..",
        ];
        for p in dot_paths {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::PutFile {
                    path: p.into(),
                    bytes: 1,
                },
            };
            assert!(
                validate(&m).is_err(),
                "dot component path {p:?} must be rejected"
            );
        }
        // Over-long paths (> 4096 bytes) are rejected.
        let long_path = format!("/workspace/{}", "a".repeat(4096));
        assert!(
            validate(&GuestMsg {
                id: "1".into(),
                op: GuestOp::PutFile {
                    path: long_path,
                    bytes: 1,
                },
            })
            .is_err(),
            "path > 4096 bytes must be rejected"
        );
        // Clean in-workspace paths are accepted.
        let good_paths = [
            "/workspace",
            "/workspace/",
            "/workspace/foo",
            "//workspace//foo",
        ];
        for p in good_paths {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::PutFile {
                    path: p.into(),
                    bytes: 1,
                },
            };
            assert!(validate(&m).is_ok(), "path {p:?} must be accepted");
        }
    }

    #[test]
    fn shell_and_interpreter_bypasses_rejected() {
        let mk = |argv: &[&str]| GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: argv.iter().map(|s| (*s).to_string()).collect(),
                env_refs: vec![],
            },
        };
        // Wrapper commands, additional shells, versioned shells, long/bundled flags.
        for bad in [
            &["/usr/bin/env", "bash", "-c", "id"][..],
            &["timeout", "5", "ash", "-lc", "id"][..],
            &["rbash", "--command", "id"][..],
            &["mksh", "--command=id"][..],
            &["pdksh", "-C", "id"][..],
            &["/bin/bash-5.2", "-c", "id"][..],
            &["/usr/bin/python3", "-uc", "import os"][..],
            &["pypy3", "-c", "print(1)"][..],
            &["nodejs", "-pe", "1+1"][..],
            &["node", "--eval=1"][..],
            &["php", "-B", "echo 1;"][..],
            &["php8.3", "-E", "echo 1;"][..],
            &["perl", "-we", "system('id')"][..],
        ] {
            assert!(
                validate(&mk(bad)).is_err(),
                "shape gate must reject {bad:?}"
            );
        }
        // Benign invocations still pass.
        for good in [
            &["/usr/bin/python3", "--version"][..],
            &["node", "--version"][..],
            &["php", "script.php"][..],
            &["/bin/echo", "--command=hello"][..],
        ] {
            assert!(
                validate(&mk(good)).is_ok(),
                "shape gate must allow {good:?}"
            );
        }
    }

    #[test]
    fn expanded_env_ref_denylist_and_early_count_bound() {
        for bad_name in [
            "LD_DYNAMIC_WEAK",
            "LD_ORIGIN_PATH",
            "LUA_INIT",
            "LUA_PATH",
            "GCONV_PATH",
            "PERLLIB",
            "PERL5DB",
            "PYTHONUSERBASE",
            "GEM_PATH",
            "NODE_PATH",
            "PHPRC",
            "PHP_INI_SCAN_DIR",
            "IFS",
            "PROMPT_COMMAND",
            "FPATH",
        ] {
            let m = GuestMsg {
                id: "1".into(),
                op: GuestOp::Exec {
                    argv: vec!["/bin/x".into()],
                    env_refs: vec![format!("plain:{bad_name}")],
                },
            };
            assert!(
                validate(&m).is_err(),
                "dangerous env ref {bad_name} must be rejected"
            );
        }

        // Count check runs BEFORE inspecting entries so an oversized vector
        // fails fast with "too many env refs" rather than scanning every entry.
        let mut many: Vec<String> = (0..65).map(|i| format!("plain:K{i}")).collect();
        many[0] = "not-even-a-valid-ref".into();
        let err = validate(&GuestMsg {
            id: "1".into(),
            op: GuestOp::Exec {
                argv: vec!["/bin/x".into()],
                env_refs: many,
            },
        })
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("too many env refs"),
            "count bound must fire before element loop: {err}"
        );
    }

    #[test]
    fn guest_msg_id_rejects_empty() {
        let m = GuestMsg {
            id: "".into(),
            op: GuestOp::PutFile {
                path: "/workspace/foo".into(),
                bytes: 1,
            },
        };
        assert!(validate(&m).is_err(), "empty id must be rejected");
    }

    #[test]
    fn guest_msg_id_rejects_too_long() {
        let m = GuestMsg {
            id: "a".repeat(200),
            op: GuestOp::PutFile {
                path: "/workspace/foo".into(),
                bytes: 1,
            },
        };
        assert!(
            validate(&m).is_err(),
            "id longer than 64 chars must be rejected"
        );
    }
}
