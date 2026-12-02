# Threat model — toolcage v1

Source: `Agent Sandbox Analysis and Build Plan.md` §2, §4, §5, §16, §17.

This document is the security specification for toolcage. Every invariant below is
testable: if an invariant cannot be tested, it is a wish, not a requirement.

## 1. Core assumption

Assume the model will be steered by whatever it reads, and that any code it
writes may be hostile. The adversary is rarely the user; it is the content, tool,
or package the agent touches on the user's behalf.

A normal program separates instructions from data. An agent cannot: a sentence
in a CSV, web page, or tool result can become an instruction. Published 2026
research shows the consequence:

- **CSA note on DNS escape and exfiltration** — a DNS-based sandbox bypass in a
  managed code interpreter triggered through indirect prompt injection in a
  malicious CSV; an isolation gap and an injection compounded into end-to-end
  data theft.
- **NemoClaw research coverage** — exfiltration that abused legitimate workflows
  inside a sandbox without breaking its controls, plus persistence through a
  malicious npm package that altered the agent's configuration.

Treat the lesson as structural: containment alone does not stop an agent from
being tricked into misusing what it is allowed to do.

## 2. Adversaries

| ID | Adversary | How they reach you |
|----|-----------|-------------------|
| A1 | Remote attacker controlling content the agent reads | Injected text in documents, web pages, emails, tool output |
| A2 | Malicious or compromised tool, MCP server, or package | Supply chain: a dependency, plugin, or tool description the agent trusts |
| A3 | The model itself, steered or jailbroken | Treated as A1 in effect: its outputs are untrusted input |
| A4 | A neighboring session | Shared host, shared caches, shared network namespace |
| A5 | The operator, by mistake | Over-broad policy, leaked token, destructive command |

## 3. Assets to protect

- The host kernel, filesystem, and the control plane.
- Credentials and API keys, including cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `instance-data`).
- Workspace data and anything the user mounted into the session.
- Other sessions' state.
- The audit log, whose value depends on being unforgeable.
- Compute and spend budgets.

## 4. Trust boundaries

**Untrusted:** model output, guest processes, tool/MCP output, file/web content,
the guest kernel (Tier 0/1 share the host kernel).

**Trusted (keep small):** supervisor, policy engine, credential broker, egress
proxy, audit writer, signing key.

**Host kernel trusted with reservations:** Tier 2 uses a separate guest kernel via
KVM precisely because the host kernel is not a perfect boundary.

## 5. Attack paths and primary controls

| Attack path | Example | Primary control |
|-------------|---------|-----------------|
| Sandbox escape | Kernel or hypervisor bug reached from guest code | Tiered isolation (§6) |
| Network exfiltration | HTTP POST, DNS tunneling, ICMP, abuse of an allowed host | Single egress proxy, DNS control (§8) |
| Exfiltration through legitimate tools | `git push`, package publish, an allowed SaaS API | Capability scoping per destination and verb (§7) |
| Credential theft | Reading env vars, files, process args, or cloud metadata | Credential brokering, metadata blocked (§8) |
| Persistence | Poisoned workspace, agent config, shell startup files, a bad package | Ephemeral sessions, read-only config, snapshot hygiene (§6) |
| Lateral movement | Guest talking to the control plane or another guest | No guest-reachable control socket beyond a narrow channel (§5) |
| Policy confusion | Symlink races, path canonicalization, argument smuggling | Resolve and check at the enforcement point, not in the guest (§7) |
| Resource exhaustion | Fork bombs, disk fill, runaway spend | cgroup quotas, per-session budgets (§11) |
| Log tampering | Attacker edits or deletes evidence | Hash chain plus signed checkpoints (§10) |

## 6. Security invariants (testable)

| ID | Invariant | How it is tested |
|----|-----------|-----------------|
| I1 | No guest process reaches any network except through the egress proxy | Escape suite: raw sockets, DNS, ICMP, IPv6, tunnels; Tier 2 is vsock-only (no NIC) |
| I2 | No credential value ever appears in guest memory, files, environment, or arguments | Canary secrets planted; memory, filesystem, env, argv scans |
| I3 | A token can only be narrowed, never widened, when delegated | Property tests over 200-seed token chains; approval gate fails closed on unknown/empty method/host |
| I4 | Every decision and side effect is recorded before the action completes | Kill the supervisor mid-action; compare log to observed effects; write-ahead intent/outcome pairing |
| I5 | Any edit, deletion, or reordering of the audit log is detected by `audit verify` | Mutation tests on log files (flip bytes, delete, reorder, truncate) |
| I6 | The guest cannot loosen its own policy or reach the policy engine except through the narrow channel | Adversarial guest agent; exec resolution pinned to fixed PATH; inline-code denylist closed on argv-shape vectors |
| I7 | After teardown, no state from a session is reachable by another | Cross-session canary tests |

### I1 — No guest network except via the egress proxy

- Tier 2: the microVM gets **no IP network device at all** — vsock only. Raw sockets, packet sockets, DNS, ICMP, IPv6, and tunneling tools have no wire to leave on.
- Tier 0/1: a network namespace with a single veth to the proxy; host firewall drops everything else, IPv6 included.
- The guest never resolves names; the proxy resolves hostnames only for allowed destinations (DNS is an exfil channel).
- No route to link-local or metadata addresses, by construction.

### I2 — No credential value in the guest

- Secrets live in the host, encrypted at rest. A broker injects them at the egress proxy for allowed destinations only.
- The guest holds placeholders (`secret:NAME`), never values. Env vars are references resolved by the broker at the proxy, never placed in the guest environment.
- Responses are scrubbed: if an upstream echoes a credential back, it is stripped before reaching the guest.
- Canary secrets are planted in test sessions so I2 can be checked by scanning guest memory and files.

### I3 — Tokens only narrow on delegate

- Capability tokens are signed; attenuation appends blocks and can only shrink rights (paths, hosts, methods, budget, expiry).
- Delegation shrinks: a sub-agent token gets narrower paths, shorter expiry, smaller budget, and no `cred.use` unless explicitly passed down.
- The approval gate fails closed: `needs_approval` fires on UNKNOWN (missing/empty method or host), KNOWN-WRONG passes, absent list = wildcard. This is pinned by decision-table tests in both the policy and approval crates.

### I4 — Decision recorded before action (write-ahead)

- Every action appends an **intent** record to the audit log before anything runs. If the intent append fails, the action is denied.
- An **outcome** record is appended after the action completes (or on backend error), so every intent has a paired outcome.
- Kill the supervisor mid-action: the log must contain the intent; the action must not have side effects outside the log (or the outcome must record the failure).
- `audit verify` re-hashes the chain and checks seq continuity; a log extended after a deny-all freeze fails verification.

### I5 — Tamper-evident audit log

- Append-only hash chain: `hash = SHA256(prev_hash || canonical(event))`.
- Periodic Ed25519 signed checkpoints cover `(seq, head_hash, time)`.
- Mutation tests: flip bytes, delete, reorder, truncate segments — `audit verify` must fail.
- A checkpoint at seq N binds head(N); truncating the tail after checkpointing fails `verify_with_pubkey`.

### I6 — Guest cannot loosen policy

- Exec resolution is pinned to the sandbox's fixed PATH (`/usr/bin:/bin`); bare `argv[0]` resolves only from that set, not-found is a pre-fork error, and the guest-writable workspace is never consulted. A guest-written file cannot run under an allowlisted name.
- The inline-code denylist is closed on argv-shape vectors: `env -S`/`--split-string` reassembly, shell `--rcfile=`/`--init-file=` startup files, the awk family (program text is code), python `-m` (workspace on `sys.path[0]`), and perl/ruby `-x` program extraction are all denied.
- Residual denylist blind spots (GNU sed `e`, interpreter script files, self-executing tools) are documented and belong behind `exec.allowlist`.
- The control channel (vsock/Unix socket) validates every message before it can steer the supervisor.

### I7 — No cross-session state after teardown

- Sessions are ephemeral by default; destroyed at end of life.
- Golden images only are snapshotted — never a session that has run untrusted code.
- Cross-session canary: write marked data in one session; confirm no later session can read it.

## 7. Where the design answers specific research

- **DNS exfiltration (CSA note):** the guest never resolves names; DNS is handled by the proxy for allowed destinations only, and Tier 2 has no NIC at all.
- **NemoClaw / malicious package:** two-phase sessions — setup phase reaches only a pinned package mirror with hash-checked installs; run phase closes or narrows the network so code that arrived in setup cannot phone home.
- **Persistence via poisoned config:** ephemeral sessions, read-only config, snapshot hygiene.

## 8. Out of scope for v1

- Alignment of the model and prompt-level defenses (useful but not a security boundary).
- Hostile multi-tenant hosting at cloud-provider scale.
- Hardware side channels beyond host hardening guidance.
- GPU workloads inside the sandbox.

## 9. Trusted computing base

The TCB is the supervisor, policy engine, credential broker, egress proxy, audit
writer, and the Ed25519 signing key. Losing any trusted component stops the
actions that depend on it rather than letting them proceed unchecked
(fail-closed). The audit log is written by a different user than anything that
touches guests, and key material is never reachable from the guest.
