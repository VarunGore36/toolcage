//! Egress proxy v1: real dialer with DNS control, metadata blocking, TLS.
//!
//! The proxy is the single egress chokepoint. The guest never dials or
//! resolves DNS. All guest network flows through decide() (policy) then
//! fetch() (real dial).
//!
//! Security properties:
//! - Guest never dials: decide() returns an upstream; the guest string is
//!   only a policy key.
//! - Proxy resolves DNS: guest DNS = exfil channel, so we resolve here and
//!   block metadata/link-local IPs at the socket level.
//! - TLS for https://: native-tls originates the upstream connection.
//! - Budgets enforced per destination: bytes + requests, fail-closed.
//! - No fallback: if the proxy can't dial, the action is denied.

use native_tls::TlsConnector;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use toolcage_policy::{Policy, Request};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// Trait object workaround: Rust doesn't allow Box<dyn Read + Write>
// (two non-auto traits). Define a single supertrait instead.
/// Hard cap on one buffered response, in bytes. The egress budget bounds
/// policy damage; this bounds supervisor MEMORY when the budget is unset or
/// huge — the read loop used to buffer until connection close, so one hostile
/// upstream could OOM the supervisor before any budget saw the bytes.
pub const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Read a response (head + body) until connection close, bounded by `cap` and
/// an overall wall-clock `deadline`.
///
/// The bound bites DURING the transfer: charging the egress budget after the
/// fact left an unbounded check-then-act window (the whole response was
/// buffered before `charge_bytes` could reject it), so `egress_bytes` never
/// bounded anything. Over the cap is a budget failure — fail closed, nothing
/// buffered past the bound. The overall `deadline` also prevents slowloris
/// upstreams from pinning a supervisor thread indefinitely with trickle bytes.
fn read_capped(
    stream: &mut dyn IoStream,
    cap: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ProxyError> {
    let mut buf = Vec::new();
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ProxyError::Io("response read deadline exceeded".into()));
        };
        if rem.is_zero() {
            return Err(ProxyError::Io("response read deadline exceeded".into()));
        }
        stream
            .set_remaining_read_timeout(rem)
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() + n > cap {
                    return Err(ProxyError::Budget(format!(
                        "response exceeds {cap} byte cap"
                    )));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) && Instant::now() >= deadline =>
            {
                return Err(ProxyError::Io("response read deadline exceeded".into()));
            }
            Err(e) => return Err(ProxyError::Io(e.to_string())),
        }
    }
    Ok(buf)
}

trait IoStream: Read + Write + std::fmt::Debug {
    fn set_remaining_read_timeout(&mut self, _dur: Duration) -> std::io::Result<()> {
        Ok(())
    }
}

impl IoStream for TcpStream {
    fn set_remaining_read_timeout(&mut self, dur: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(dur.max(Duration::from_millis(1))))
    }
}

impl IoStream for native_tls::TlsStream<TcpStream> {
    fn set_remaining_read_timeout(&mut self, dur: Duration) -> std::io::Result<()> {
        self.get_ref()
            .set_read_timeout(Some(dur.max(Duration::from_millis(1))))
    }
}

#[cfg(test)]
impl IoStream for std::io::Cursor<Vec<u8>> {}

// Metadata / link-local / loopback ranges that must never be dialed.
// 169.254.0.0/16 is where cloud metadata lives (AWS/Azure/GCP).
// Checked inline in is_blocked_ip().

/// Result of a proxy fetch.
#[derive(Debug)]
pub struct ProxyResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Error from the proxy layer.
#[derive(Debug)]
pub enum ProxyError {
    Policy(String),
    Dns(String),
    BlockedIp(String),
    Connect(String),
    Tls(String),
    Io(String),
    Budget(String),
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyError::Policy(s) => write!(f, "policy: {s}"),
            ProxyError::Dns(s) => write!(f, "dns: {s}"),
            ProxyError::BlockedIp(s) => write!(f, "blocked-ip: {s}"),
            ProxyError::Connect(s) => write!(f, "connect: {s}"),
            ProxyError::Tls(s) => write!(f, "tls: {s}"),
            ProxyError::Io(s) => write!(f, "io: {s}"),
            ProxyError::Budget(s) => write!(f, "budget: {s}"),
        }
    }
}

impl std::error::Error for ProxyError {}

/// alias -> real upstream host. Guest never learns the real hostname/IP.
pub fn alias_map() -> HashMap<String, String> {
    HashMap::from([
        ("github".to_string(), "api.github.com".to_string()),
        ("github.internal".to_string(), "api.github.com".to_string()),
        ("registry".to_string(), "registry.npmjs.org".to_string()),
    ])
}

#[derive(Debug, Clone)]
pub struct ProxyDecision {
    pub allow: bool,
    pub rule_ids: Vec<String>,
    pub reason: String,
    /// Upstream host the proxy will dial (guest never dials directly).
    pub upstream: Option<String>,
}

/// Upstream the proxy dials for a guest-supplied name (the guest never learns
/// it). Names outside the alias map are dialed as written.
pub fn upstream_host(alias_or_host: &str) -> String {
    let key = alias_or_host.to_ascii_lowercase();
    alias_map().get(&key).cloned().unwrap_or(key)
}

/// Canonical policy-side name for a guest-supplied host/alias. The proxy maps
/// aliases to upstreams, while policy rules are written against the name the
/// operator chose (`alias: github` or `host: registry.npmjs.org`), so every
/// spelling of one destination must resolve to that single name before policy,
/// approval, credential binding or budgets are consulted. Names outside the
/// alias map resolve to themselves (lowercased).
pub fn policy_host(policy: &Policy, alias_or_host: &str) -> String {
    let aliases = alias_map();
    let key = alias_or_host.to_ascii_lowercase();
    let Some(upstream) = aliases.get(&key) else {
        return key;
    };
    // Deterministic pick: several aliases may share one upstream and more
    // than one may be named in the policy, so HashMap iteration order must not
    // decide which rule applies. Sorted first match.
    let mut names: Vec<String> = aliases
        .iter()
        .filter(|(alias, up)| {
            up.as_str() == upstream.as_str()
                && policy.net.hosts.iter().any(|h| {
                    h.alias
                        .as_deref()
                        .is_some_and(|a| a.eq_ignore_ascii_case(alias))
                })
        })
        .map(|(alias, _)| alias.clone())
        .collect();
    names.sort();
    if let Some(n) = names.into_iter().next() {
        return n;
    }
    // The operator may have written the rule as `host: registry.npmjs.org`
    // instead of `alias: registry` — resolve to the upstream in that case.
    if policy.net.hosts.iter().any(|h| {
        h.host
            .as_deref()
            .is_some_and(|hh| hh.eq_ignore_ascii_case(upstream))
    }) {
        return upstream.clone();
    }
    key
}

/// Every spelling that denotes the same destination as `alias_or_host`: the
/// canonical policy host, the upstream the proxy dials, and every alias of
/// that upstream. Callers that enforce a *destination* property (credential
/// binding, approval gates) must compare against these, not against the raw
/// guest string — otherwise an alias spelling or scheme/port variant of a gated
/// host slips past the check that policy already resolved.
pub fn destination_names(policy: &Policy, alias_or_host: &str) -> Vec<String> {
    let aliases = alias_map();
    let mut out: Vec<String> = Vec::new();
    let mut push = |s: &str| {
        let l = s.to_ascii_lowercase();
        if !l.is_empty() && !out.contains(&l) {
            out.push(l);
        }
    };
    let key = alias_or_host.to_ascii_lowercase();
    let bare = parse_upstream(&key)
        .map(|(_, h, _)| h.to_string())
        .unwrap_or_else(|_| key.clone());
    // Resolve the guest's spelling (and scheme/port-stripped host) to the
    // upstream it dials: an alias maps to its upstream (`github` ->
    // `api.github.com`), and an upstream maps to itself (`registry.npmjs.org`,
    // which policy allows via a `host:` rule). Then every alias of that
    // upstream — plus the upstream, bare host, canonical policy host, and raw
    // spelling — names the same destination.
    let upstream = aliases
        .get(&key)
        .or_else(|| aliases.get(&bare))
        .cloned()
        .unwrap_or_else(|| bare.clone());
    push(&key);
    push(&bare);
    push(&policy_host(policy, alias_or_host));
    if bare != key {
        push(&policy_host(policy, &bare));
    }
    push(&upstream);
    for (alias, up) in &aliases {
        if up.as_str() == upstream.as_str() {
            push(alias);
        }
    }
    out
}

/// Canonical budget bucket key for a destination: resolves aliases to their
/// upstream, strips scheme/port via `parse_upstream`, and returns the
/// lowercased canonical hostname so every spelling of one destination draws
/// from a single budget bucket.
pub fn budget_key(alias_or_host: &str) -> String {
    let resolved = upstream_host(alias_or_host);
    let bare = parse_upstream(&resolved)
        .map(|(_, h, _)| h.to_ascii_lowercase())
        .unwrap_or(resolved);
    let canonical = upstream_host(&bare);
    parse_upstream(&canonical)
        .map(|(_, h, _)| h.to_ascii_lowercase())
        .unwrap_or(canonical)
}

/// Single choke point for all guest network. Policy + alias + metadata forbid.
pub fn decide(policy: &Policy, alias_or_host: &str, method: &str, path: &str) -> ProxyDecision {
    // Resolve the guest's spelling to the operator's name first (see
    // policy_host). E.g. "github.internal" -> upstream "api.github.com" ->
    // policy checks against the operator alias "github".
    let req = Request {
        action: "http.request".into(),
        host: Some(policy_host(policy, alias_or_host)),
        method: Some(method.to_string()),
        path: Some(path.to_string()),
        fs_path: None,
        argv: None,
    };
    let d = toolcage_policy::decide(policy, &req);
    if !d.allow {
        return ProxyDecision {
            allow: false,
            rule_ids: d.rule_ids,
            reason: d.reason,
            upstream: None,
        };
    }
    let upstream = upstream_host(alias_or_host);
    ProxyDecision {
        allow: true,
        rule_ids: d.rule_ids,
        reason: "proxy allow".into(),
        upstream: Some(upstream),
    }
}

/// Resolve a hostname to IPs and reject any that fall in blocked ranges.
fn resolve_allowed_ip(host: &str) -> Result<IpAddr, ProxyError> {
    let addrs: Vec<IpAddr> = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| ProxyError::Dns(format!("{host}: {e}")))?
        .map(|a| a.ip())
        .collect();
    select_allowed_ip(host, &addrs)
}

/// Validate every resolved address fail-closed (checking IPv4 via
/// `is_blocked_ip` and IPv6 via `is_blocked_v6`) and return the first allowed
/// IPv4 address if present (so dual-stack hosts like `registry.npmjs.org`
/// succeed even without IPv6 routing), or the first allowed IPv6 address.
fn select_allowed_ip(host: &str, addrs: &[IpAddr]) -> Result<IpAddr, ProxyError> {
    if addrs.is_empty() {
        return Err(ProxyError::Dns(format!("{host}: no addresses")));
    }
    // PRX-3: fail closed if ANY resolved address is blocked. The old
    // skip-blocked-continue behavior let a DNS answer mixing an internal
    // address with a public one slip through on the public one — a hostile
    // or misbehaving authoritative server could park an internal address in
    // the answer and probe which slot gets dialed. The policy allows the
    // HOSTNAME; an answer that contains a blocked address means the name
    // cannot be trusted to point where the policy intended.
    for addr in addrs {
        let blocked = match addr {
            IpAddr::V4(_) => is_blocked_ip(addr),
            IpAddr::V6(v6) => is_blocked_v6(v6),
        };
        if blocked {
            return Err(ProxyError::BlockedIp(format!(
                "{host}: resolved address {addr} is blocked"
            )));
        }
    }
    Ok(addrs
        .iter()
        .copied()
        .find(|a| a.is_ipv4())
        .unwrap_or(addrs[0]))
}

/// Returns true when an IPv6 address must never be dialed.
/// Allows ONLY global unicast `2000::/3` (excluding RFC 3849 documentation
/// `2001:db8::/32`, Teredo `2001::/32`, and 6to4 `2002::/16`), and delegates
/// IPv4-mapped addresses (`::ffff:a.b.c.d`) to `is_blocked_ip`.
/// Blocks loopback `::1`, unspecified `::`, ULA `fc00::/7` (including AWS
/// IMDS `fd00:ec2::254`), link-local `fe80::/10`, multicast `ff00::/8`, and
/// NAT64 `64:ff9b::/96`.
fn is_blocked_v6(v6: &Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ip(&IpAddr::V4(v4));
    }
    let segs = v6.segments();
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }
    if segs[0] == 0x2001 && (segs[1] == 0x0db8 || segs[1] == 0x0000) {
        return true;
    }
    if segs[0] == 0x2002 {
        return true;
    }
    false
}

fn is_blocked_ip(addr: &IpAddr) -> bool {
    let ip = match addr {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => return is_blocked_v6(v6),
    };
    let octets = ip.octets();
    // 169.254.0.0/16 link-local / cloud metadata
    if octets[0] == 169 && octets[1] == 254 {
        return true;
    }
    // 127.0.0.0/8 loopback
    if octets[0] == 127 {
        return true;
    }
    // 0.0.0.0/8 this network
    if octets[0] == 0 {
        return true;
    }
    // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved / broadcast
    if octets[0] >= 224 {
        return true;
    }
    // RFC-1918 private ranges that must never be dialed from a guest:
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
    if octets[0] == 10 {
        return true;
    }
    if octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31 {
        return true;
    }
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }
    // CGNAT 100.64.0.0/10.
    if octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127 {
        return true;
    }
    // RFC 2544 benchmarking 198.18.0.0/15.
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    // RFC 6890 IETF protocol assignments 192.0.0.0/24.
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return true;
    }
    false
}

/// Split an upstream specifier into (scheme, host, port).
/// Accepts "https://host:port", "http://host:port", "host:port", "host".
/// Defaults to https (the secure default — the proxy's upstreams are APIs).
/// Returns the host portion without scheme or port, suitable for DNS
/// resolution and TLS SNI. IPv6 literals aren't supported (all IPv6 is
/// blocked downstream by is_blocked_ip).
fn parse_upstream(upstream: &str) -> Result<(&str, &str, u16), ProxyError> {
    let (scheme, rest) = if let Some(rest) = upstream.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = upstream.strip_prefix("http://") {
        ("http", rest)
    } else {
        ("https", upstream) // secure default
    };
    let (host, port) = match rest.find(':') {
        // A colon means an explicit port; it must be all digits (hostnames
        // contain no colons; we don't support IPv6 literals, which are
        // blocked downstream by is_blocked_ip).
        Some(i) => {
            let host = &rest[..i];
            let port: u16 = rest[i + 1..]
                .parse()
                .map_err(|_| ProxyError::Dns(format!("{upstream}: bad port")))?;
            (host, port)
        }
        None => (rest, if scheme == "https" { 443 } else { 80 }),
    };
    Ok((scheme, host, port))
}

/// Build the HTTP/1.1 Host header value: "host" for default port,
/// "host:port" otherwise.
fn host_header(host: &str, port: u16, scheme: &str) -> String {
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// The egress proxy. All guest network flows through here.
pub struct Proxy {
    tls: TlsConnector,
    connect_timeout: Duration,
    read_timeout: Duration,
}

impl Proxy {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            tls: TlsConnector::new()?,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(30),
        })
    }

    /// Dial the upstream and perform an HTTP request. Returns status + body.
    /// The caller (supervisor) is responsible for budget checks and credential
    /// injection; this method only does network I/O.
    pub fn fetch(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        max_response: u64,
    ) -> Result<ProxyResponse, ProxyError> {
        // Defense in depth at the wire. The request head below is assembled by
        // string formatting, so a method, path or header carrying CR/LF/NUL/
        // space — or a traversal sequence the upstream would resolve to a
        // different resource than the one policy authorised — must never reach
        // the socket. policy::decide already refuses such targets; this covers
        // callers that reach fetch() with a host that was checked elsewhere.
        if !toolcage_policy::method_is_token(method)
            || !toolcage_policy::request_target_is_clean(path)
        {
            return Err(ProxyError::Policy(
                "malformed or ambiguous request target".into(),
            ));
        }
        for (name, value) in headers {
            if !toolcage_policy::method_is_token(name)
                || !value.bytes().all(|b| b > 0x1f && b != 0x7f)
            {
                return Err(ProxyError::Policy("malformed header".into()));
            }
        }
        let (scheme, host, port) = parse_upstream(upstream)?;
        let ip = resolve_allowed_ip(host)?;
        let socket_addr = std::net::SocketAddr::new(ip, port);

        let stream = TcpStream::connect_timeout(&socket_addr, self.connect_timeout)
            .map_err(|e| ProxyError::Connect(format!("{socket_addr}: {e}")))?;
        stream
            .set_read_timeout(Some(self.read_timeout))
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        stream
            .set_write_timeout(Some(self.read_timeout))
            .map_err(|e| ProxyError::Io(e.to_string()))?;

        let use_tls = scheme == "https";
        let mut stream: Box<dyn IoStream> = if use_tls {
            let tls_stream = self
                .tls
                .connect(host, stream)
                .map_err(|e| ProxyError::Tls(e.to_string()))?;
            Box::new(tls_stream)
        } else {
            Box::new(stream)
        };

        // Build HTTP request.
        use std::fmt::Write as _;
        let mut req = String::with_capacity(256 + headers.len() * 48);
        let _ = write!(req, "{method} {path} HTTP/1.1\r\n");
        let _ = write!(req, "Host: {}\r\n", host_header(host, port, scheme));
        req.push_str("Connection: close\r\n");
        // Ask for an uncompressed body: the secret scrub downstream matches
        // literal bytes, and a compressed body cannot be scrubbed (see the
        // Content-Encoding check below).
        req.push_str("Accept-Encoding: identity\r\n");
        for (name, value) in headers {
            let _ = write!(req, "{name}: {value}\r\n");
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| ProxyError::Io(e.to_string()))?;
        stream.flush().map_err(|e| ProxyError::Io(e.to_string()))?;

        // Read response until connection close — bounded by the caller's
        // remaining egress budget, MAX_RESPONSE_BYTES, and an overall
        // wall-clock read deadline (preventing slowloris pinning).
        let cap = max_response.min(MAX_RESPONSE_BYTES) as usize;
        let deadline = Instant::now() + self.read_timeout;
        let buf = read_capped(stream.as_mut(), cap, deadline)?;

        // Require an explicit CRLF header terminator and validate the entire
        // response head strictly (no bare CR/LF smuggling, no obs-fold, no 1xx
        // informational framing desync, valid HTTP/1.0 or HTTP/1.1 status line
        // and valid header field names).
        let head_end = find_head_end(&buf).ok_or_else(|| {
            ProxyError::Policy("response missing CRLF header terminator; refusing".into())
        })?;
        let status = validate_response_head(&buf[..head_end])?;

        // Split headers from body.
        let body_start = head_end + 4;
        let head = &buf[..body_start];
        let raw_body = &buf[body_start..];

        let body = decode_response_body(head, raw_body)?;

        Ok(ProxyResponse { status, body })
    }
}

/// RFC 9110 Section 5.6.2 HTTP token byte (`tchar`).
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Split a byte slice strictly on `b"\r\n"`.
fn split_crlf(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    while let Some(pos) = bytes.windows(2).position(|w| w == b"\r\n") {
        lines.push(&bytes[..pos]);
        bytes = &bytes[pos + 2..];
    }
    lines.push(bytes);
    lines
}

/// Parse an HTTP/1.0 or HTTP/1.1 status line with a 3-digit status code in
/// `200..=599` (rejecting `1xx` informational responses fail-closed) and no
/// bare CR/LF/NUL bytes.
fn parse_status_line_bytes(line: &[u8]) -> Option<u16> {
    if line.iter().any(|&b| b == b'\r' || b == b'\n' || b == b'\0') {
        return None;
    }
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    if rest.len() < 3
        || !rest[0].is_ascii_digit()
        || !rest[1].is_ascii_digit()
        || !rest[2].is_ascii_digit()
    {
        return None;
    }
    if rest.len() > 3 && rest[3] != b' ' {
        return None;
    }
    let code = ((rest[0] - b'0') as u16) * 100
        + ((rest[1] - b'0') as u16) * 10
        + ((rest[2] - b'0') as u16);
    if !(200..=599).contains(&code) {
        return None;
    }
    Some(code)
}

/// Strictly validate an HTTP response head (the slice before `\r\n\r\n`).
/// Rejects bare CR/LF, `1xx` or non-HTTP/1.x status lines, `obs-fold`
/// continuation headers, and header lines lacking a valid non-empty token name.
fn validate_response_head(head: &[u8]) -> Result<u16, ProxyError> {
    let lines = split_crlf(head);
    let Some((&first, rest)) = lines.split_first() else {
        return Err(ProxyError::Policy("empty response head; refusing".into()));
    };
    if first
        .iter()
        .any(|&b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(ProxyError::Policy(
            "bare CR, LF, or NUL in response status line; refusing".into(),
        ));
    }
    let status = parse_status_line_bytes(first).ok_or_else(|| {
        ProxyError::Policy(
            "response has unsupported or unparseable HTTP/1.x status line; refusing".into(),
        )
    })?;
    for &line in rest {
        if line.iter().any(|&b| b == b'\r' || b == b'\n' || b == b'\0') {
            return Err(ProxyError::Policy(
                "bare CR, LF, or NUL in response header; refusing".into(),
            ));
        }
        if line.is_empty() || matches!(line[0], b' ' | b'\t') {
            return Err(ProxyError::Policy(
                "obs-fold or empty line in response header; refusing".into(),
            ));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(ProxyError::Policy(
                "malformed response header missing colon; refusing".into(),
            ));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_http_tchar(b)) {
            return Err(ProxyError::Policy(
                "invalid response header field name; refusing".into(),
            ));
        }
    }
    Ok(status)
}

/// Turn a raw response body into the bytes safe to hand to the guest: decode
/// transfer-coding framing and refuse content encodings we cannot scrub.
///
/// The secret scrub downstream matches literal bytes in this body, so any
/// framing or compression that hides those bytes defeats it (a secret split
/// across a chunk boundary, or one inside gzip, is not matched and reaches the
/// guest intact). Fail closed rather than return bytes we cannot sanitize.
pub fn decode_response_body(head: &[u8], raw_body: &[u8]) -> Result<Vec<u8>, ProxyError> {
    // Defense in depth for direct callers of decode_response_body: reject bare
    // CR/LF smuggling, obs-fold, or malformed header names even if called
    // without validate_response_head (while still permitting a status-less head
    // so header-only inputs are checked rather than silently skipped).
    let trimmed = head
        .strip_suffix(b"\r\n\r\n")
        .or_else(|| head.strip_suffix(b"\r\n"))
        .unwrap_or(head);
    if !trimmed.is_empty() {
        for (i, line) in split_crlf(trimmed).into_iter().enumerate() {
            if line.iter().any(|&b| b == b'\r' || b == b'\n' || b == b'\0') {
                return Err(ProxyError::Policy(
                    "bare CR, LF, or NUL in response head; refusing".into(),
                ));
            }
            if i == 0 && parse_status_line_bytes(line).is_some() {
                continue;
            }
            if line.is_empty() || matches!(line[0], b' ' | b'\t') {
                return Err(ProxyError::Policy(
                    "obs-fold or empty line in response head; refusing".into(),
                ));
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return Err(ProxyError::Policy(
                    "malformed header in response head; refusing".into(),
                ));
            };
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|&b| is_http_tchar(b)) {
                return Err(ProxyError::Policy(
                    "invalid header name in response head; refusing".into(),
                ));
            }
        }
    }

    // Content-Encoding: inspect EVERY header line and comma-separated token.
    // Checking only the first header allowed `Content-Encoding: identity`
    // followed by `Content-Encoding: gzip` to smuggle compressed secrets past
    // Broker::scrub.
    for val in header_values(head, "content-encoding") {
        for tok in val.split(',') {
            let enc = tok.trim();
            if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") {
                return Err(ProxyError::Policy(format!(
                    "content-encoded response ({}) cannot be scrubbed; refusing",
                    enc.to_ascii_lowercase()
                )));
            }
        }
    }
    // Transfer-Encoding: inspect every token across all Transfer-Encoding
    // headers. Only `chunked` (at most once) and `identity` are understood;
    // stacked codings like `gzip, chunked` or duplicate `chunked` are refused.
    let mut chunked_count = 0usize;
    for val in header_values(head, "transfer-encoding") {
        for tok in val.split(',') {
            let te = tok.trim();
            if te.is_empty() || te.eq_ignore_ascii_case("identity") {
                // no-op
            } else if te.eq_ignore_ascii_case("chunked") {
                chunked_count += 1;
            } else {
                return Err(ProxyError::Policy(format!(
                    "transfer-encoded response ({}) cannot be scrubbed; refusing",
                    te.to_ascii_lowercase()
                )));
            }
        }
    }
    if chunked_count > 1 {
        return Err(ProxyError::Io(
            "duplicate chunked transfer-encoding refused".to_string(),
        ));
    }
    if chunked_count == 1 {
        decode_chunked(raw_body)
            .ok_or_else(|| ProxyError::Io("malformed chunked response body".to_string()))
    } else {
        Ok(raw_body.to_vec())
    }
}

/// Extract all header values matching `name` (case-insensitive) in order.
/// Splits strictly on `\r\n` and skips any line containing bare CR/LF,
/// `obs-fold` leading whitespace, or an invalid header token name.
pub fn header_values(head: &[u8], name: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(head);
    let mut out = Vec::new();
    for (i, line) in text.split("\r\n").enumerate() {
        // Reject bare CR/LF inside a CRLF-delimited line (bare-LF smuggling).
        if line.contains('\r') || line.contains('\n') {
            continue;
        }
        // Skip the status line — but only when line 0 actually IS one. The
        // old unconditional `.skip(1)` swallowed the first header of a
        // status-less response, hiding Content-Encoding/Transfer-Encoding
        // from the body-sanitization checks. Defense in depth: fetch()
        // already refuses a head with no parseable status line.
        if i == 0 && parse_status_line_bytes(line.as_bytes()).is_some() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if !k.is_empty() && k.bytes().all(is_http_tchar) && k.eq_ignore_ascii_case(name) {
                out.push(v.to_string());
            }
        }
    }
    out
}

#[cfg(test)]
fn header_value(head: &[u8], name: &str) -> Option<String> {
    header_values(head, name).into_iter().next()
}

/// Decode an HTTP/1.1 chunked body into its payload. Returns None on any
/// malformed framing (fail closed: better to error than return bytes we
/// cannot sanitize or account for).
fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    loop {
        // Chunk size line: "<hex>[;ext]\r\n".
        let line_end = find_crlf(body, pos)?;
        let line_bytes = &body[pos..line_end];
        if line_bytes.iter().any(|&b| b == b'\r' || b == b'\n') {
            return None;
        }
        let line = std::str::from_utf8(line_bytes).ok()?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        // Strict hex digits only: `from_str_radix` also accepts a leading
        // `+`, and chunk sizes are defined as HEXDIG. Refuse anything else.
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size = usize::from_str_radix(size_str, 16).ok()?;
        pos = line_end + 2;
        // Checked bounds: a hostile size near usize::MAX used to wrap
        // `pos + size` past this check and panic on the slice (a remote
        // DoS of the egress chokepoint). `pos <= body.len()` always holds
        // (find_crlf guarantees the CRLF fits), so subtract instead.
        if size > body.len() - pos {
            return None;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size;
        if size == 0 {
            // Terminating chunk: must be followed immediately by final CRLF
            // (empty trailers) or terminated trailer lines ending in \r\n\r\n.
            let rest = &body[pos..];
            if rest.starts_with(b"\r\n")
                || find_head_end(rest).is_some_and(|end| {
                    !split_crlf(&rest[..end])
                        .iter()
                        .any(|l| l.iter().any(|&b| b == b'\r' || b == b'\n'))
                })
            {
                return Some(out);
            }
            return None;
        }
        // Require CRLF immediately after the chunk data (do not skip ahead).
        if !body[pos..].starts_with(b"\r\n") {
            return None;
        }
        pos += 2;
    }
}

/// Index of the CRLF at or after `from`, or None.
fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len().saturating_sub(1)).find(|&i| buf[i] == b'\r' && buf[i + 1] == b'\n')
}

/// Index of the `\r\n\r\n` header terminator, or None.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Find the start of the body in an HTTP response (after \r\n\r\n).
#[cfg(test)]
fn find_body_start(buf: &[u8]) -> usize {
    find_head_end(buf).map(|p| p + 4).unwrap_or(buf.len())
}

/// Parse the HTTP status code from the response head. Splits strictly on
/// `\r\n`, rejects bare CR/LF before the CRLF terminator, and requires a valid
/// HTTP/1.0 or HTTP/1.1 status line with a 3-digit status code in `200..=599`.
pub fn parse_status(buf: &[u8]) -> Option<u16> {
    let slice = &buf[..buf.len().min(4096)];
    let first_end = find_crlf(slice, 0)?;
    let first_line = &slice[..first_end];
    if first_line.iter().any(|&b| b == b'\r' || b == b'\n') {
        return None;
    }
    parse_status_line_bytes(first_line)
}

/// Per-destination budgets (M2 damage bound). Returns false when over budget.
///
/// Budgets are persisted to disk so damage bounds survive supervisor
/// restarts. Without a path, budgets are in-memory only (back-compat).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Budgets {
    pub bytes: HashMap<String, u64>,
    pub requests: HashMap<String, u64>,
    #[serde(skip)]
    persist_path: Option<PathBuf>,
}

#[cfg(unix)]
struct BudgetFileLock {
    file: fs::File,
}

#[cfg(unix)]
impl BudgetFileLock {
    fn acquire(path: &Path) -> anyhow::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let mut lock_os = path.as_os_str().to_owned();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| anyhow::anyhow!("lock open: {e}"))?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow::anyhow!("flock: {err}"));
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for BudgetFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl Budgets {
    /// Create budgets with persistence to the given path. Loads existing
    /// state if the file exists, otherwise starts fresh. Fails closed on I/O
    /// errors such as `EACCES` rather than treating unreadable files as absent.
    pub fn with_path(path: &Path) -> anyhow::Result<Self> {
        let mut b = Self {
            bytes: HashMap::new(),
            requests: HashMap::new(),
            persist_path: Some(path.to_path_buf()),
        };
        b.reload_from_disk()?;
        Ok(b)
    }

    fn reload_from_disk(&mut self) -> anyhow::Result<()> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        match fs::read(path) {
            Ok(data) => {
                let saved: Budgets = serde_json::from_slice(&data)
                    .map_err(|e| anyhow::anyhow!("deserialize: {e}"))?;
                self.bytes = saved.bytes;
                self.requests = saved.requests;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(anyhow::anyhow!("io: {e}")),
        }
    }

    /// Persist current budget state to disk atomically + durably.
    /// Writes to a unique `create_new` sibling temp file (`0600`), fsyncs it,
    /// atomically renames over the target, and fsyncs the parent directory.
    fn save(&self) -> anyhow::Result<()> {
        let path = self
            .persist_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no persist path"))?;
        let data =
            serde_json::to_vec_pretty(self).map_err(|e| anyhow::anyhow!("serialize: {e}"))?;
        let pid = std::process::id();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = path.as_os_str().to_owned();
        tmp_os.push(format!(".tmp.{pid}.{seq}"));
        let tmp = PathBuf::from(tmp_os);

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| anyhow::anyhow!("io: {e}"))?;
        let write_res: anyhow::Result<()> = (|| {
            f.write_all(&data).map_err(|e| anyhow::anyhow!("io: {e}"))?;
            f.sync_all().map_err(|e| anyhow::anyhow!("fsync: {e}"))?;
            // 0600 explicitly: the store is a DAMAGE BOUND — a local user who
            // can edit it can reset the counters.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| anyhow::anyhow!("chmod: {e}"))?;
            }
            Ok(())
        })();
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(anyhow::anyhow!("io: {e}"));
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(f) = fs::File::open(parent) {
            let _ = f.sync_all();
        }
        Ok(())
    }

    /// Bytes charged to `dest` so far (pre-charges included).
    pub fn used_bytes(&self, dest: &str) -> u64 {
        self.bytes.get(dest).copied().unwrap_or(0)
    }

    /// Charge `bytes` + 1 request to `dest`. Returns Ok(false) when over budget.
    /// Serialized across processes with `flock` on Unix, uses checked overflow
    /// math, and rolls back in-memory state if `save()` fails (fail-closed).
    pub fn check(
        &mut self,
        dest: &str,
        bytes: u64,
        max_bytes: u64,
        max_req: u64,
    ) -> anyhow::Result<bool> {
        #[cfg(unix)]
        let _lock = match &self.persist_path {
            Some(p) => Some(BudgetFileLock::acquire(p)?),
            None => None,
        };
        if self.persist_path.is_some() {
            self.reload_from_disk()?;
        }
        let cur_b = self.bytes.get(dest).copied().unwrap_or(0);
        let cur_r = self.requests.get(dest).copied().unwrap_or(0);
        let Some(new_b) = cur_b.checked_add(bytes).filter(|&s| s <= max_bytes) else {
            return Ok(false);
        };
        let Some(new_r) = cur_r.checked_add(1).filter(|&s| s <= max_req) else {
            return Ok(false);
        };
        let prev_b = self.bytes.insert(dest.to_string(), new_b);
        let prev_r = self.requests.insert(dest.to_string(), new_r);
        if self.persist_path.is_some() {
            if let Err(e) = self.save() {
                match prev_b {
                    Some(v) => {
                        self.bytes.insert(dest.to_string(), v);
                    }
                    None => {
                        self.bytes.remove(dest);
                    }
                }
                match prev_r {
                    Some(v) => {
                        self.requests.insert(dest.to_string(), v);
                    }
                    None => {
                        self.requests.remove(dest);
                    }
                }
                return Err(e);
            }
        }
        Ok(true)
    }

    /// Charge `bytes` to `dest` without counting a new request (true-up after
    /// an already-authorized transaction). Serialized with `flock` on Unix and
    /// fails closed with rollback on persist error.
    pub fn charge_bytes(&mut self, dest: &str, bytes: u64, max_bytes: u64) -> anyhow::Result<bool> {
        #[cfg(unix)]
        let _lock = match &self.persist_path {
            Some(p) => Some(BudgetFileLock::acquire(p)?),
            None => None,
        };
        if self.persist_path.is_some() {
            self.reload_from_disk()?;
        }
        let cur_b = self.bytes.get(dest).copied().unwrap_or(0);
        let Some(new_b) = cur_b.checked_add(bytes).filter(|&s| s <= max_bytes) else {
            return Ok(false);
        };
        let prev_b = self.bytes.insert(dest.to_string(), new_b);
        if self.persist_path.is_some() {
            if let Err(e) = self.save() {
                match prev_b {
                    Some(v) => {
                        self.bytes.insert(dest.to_string(), v);
                    }
                    None => {
                        self.bytes.remove(dest);
                    }
                }
                return Err(e);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use toolcage_policy::load_yaml;

    fn sample() -> Policy {
        load_yaml(include_str!("../../../schemas/policy-v0.yaml")).unwrap()
    }

    #[test]
    fn alias_resolves_and_allows() {
        let d = decide(
            &sample(),
            "github.internal",
            "GET",
            "/repos/acme/app/issues/1",
        );
        assert!(d.allow);
        assert_eq!(d.upstream.as_deref(), Some("api.github.com"));
    }

    #[test]
    fn metadata_has_no_path() {
        for h in [
            "169.254.169.254",
            "metadata.google.internal",
            "instance-data",
        ] {
            let d = decide(&sample(), h, "GET", "/");
            assert!(!d.allow, "{h} must be denied");
        }
    }

    #[test]
    fn raw_unknown_host_denied() {
        let d = decide(&sample(), "evil.example.com", "GET", "/");
        assert!(!d.allow);
    }

    #[test]
    fn fetch_refuses_request_line_injection_before_dialing() {
        // The request head is string-formatted onto the wire, so a
        // guest-controlled method/path must not inject headers or smuggle a
        // second request on the connection that carries the broker-injected
        // credential. The check runs before any dial, so this is hermetic: a
        // regression would show up as a DNS lookup here, not as a clean
        // Policy error.
        let p = Proxy::new().unwrap();
        for path in [
            "/x HTTP/1.1\r\nX-Injected: 1\r\n\r\nGET /smuggled",
            "/x\r\nX-Injected: 1",
            "/x\nX-Injected: 1",
            "/x\0y",
            "/x name",
            "/../etc/passwd",
            "/a/../../etc/passwd",
            "/a/%2e%2e/evil",
        ] {
            match p.fetch("api.github.com", "GET", path, &[], u64::MAX) {
                Err(ProxyError::Policy(_)) => {}
                other => panic!("target {path:?} must be rejected before dialing: {other:?}"),
            }
        }
        for method in [
            "GET / HTTP/1.1\r\nX: 1",
            "GET\r\nX: 1",
            "GET POST",
            "GE\0T",
            "",
        ] {
            match p.fetch("api.github.com", method, "/x", &[], u64::MAX) {
                Err(ProxyError::Policy(_)) => {}
                other => panic!("method {method:?} must be rejected before dialing: {other:?}"),
            }
        }
        let hdrs = vec![("X-A".to_string(), "v\r\nX-Injected: 1".to_string())];
        match p.fetch("api.github.com", "GET", "/x", &hdrs, u64::MAX) {
            Err(ProxyError::Policy(_)) => {}
            other => panic!("injected header must be rejected before dialing: {other:?}"),
        }
    }

    #[test]
    fn budgets_bound_damage() -> anyhow::Result<()> {
        let mut b = Budgets::default();
        assert!(b.check("github", 100, 150, 2)?);
        assert!(!b.check("github", 100, 150, 2)?); // over bytes
        Ok(())
    }

    #[test]
    fn budget_persists_across_reload() -> anyhow::Result<()> {
        // fsync'd budget state must survive a simulated supervisor restart.
        let dir = std::env::temp_dir().join(format!("tc-budget-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("budgets.json");
        {
            let mut b = Budgets::with_path(&path)?;
            assert!(b.check("github", 100, 1000, 10)?);
            assert!(b.charge_bytes("github", 50, 1000)?); // 150 bytes, 1 request
        }
        let mut b = Budgets::with_path(&path)?;
        assert!(!b.check("github", 900, 1000, 10)?); // 150 + 900 > 1000
        assert!(b.check("github", 800, 1000, 10)?); // 150 + 800 <= 1000
        Ok(())
    }

    #[test]
    fn blocked_ip_detection() {
        assert!(is_blocked_ip(&"169.254.169.254".parse().unwrap()));
        assert!(is_blocked_ip(&"127.0.0.1".parse().unwrap()));
        assert!(is_blocked_ip(&"0.0.0.0".parse().unwrap()));
        assert!(!is_blocked_ip(&"1.1.1.1".parse().unwrap()));
        assert!(is_blocked_ip(&"::1".parse().unwrap())); // IPv6 loopback blocked
                                                         // RFC-1918 private ranges must never be dialed from a guest.
        assert!(is_blocked_ip(&"10.0.0.5".parse().unwrap()));
        assert!(is_blocked_ip(&"172.16.0.1".parse().unwrap()));
        assert!(is_blocked_ip(&"172.31.255.254".parse().unwrap()));
        assert!(!is_blocked_ip(&"172.15.255.255".parse().unwrap())); // outside /12
        assert!(!is_blocked_ip(&"172.32.0.0".parse().unwrap())); // outside /12
        assert!(is_blocked_ip(&"192.168.0.1".parse().unwrap()));
        assert!(is_blocked_ip(&"192.168.255.254".parse().unwrap()));
        // CGNAT 100.64.0.0/10.
        assert!(is_blocked_ip(&"100.64.0.1".parse().unwrap()));
        assert!(is_blocked_ip(&"100.127.255.254".parse().unwrap()));
        assert!(!is_blocked_ip(&"100.63.255.255".parse().unwrap())); // outside /10
        assert!(!is_blocked_ip(&"100.128.0.0".parse().unwrap())); // outside /10
    }

    #[test]
    fn find_body_start_works() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(find_body_start(resp), 38);
        assert_eq!(&resp[38..], b"hello");
    }

    #[test]
    fn parse_status_works() {
        let resp = b"HTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(parse_status(resp), Some(200));
        let resp = b"HTTP/1.1 404 Not Found\r\n\r\n";
        assert_eq!(parse_status(resp), Some(404));
    }

    #[test]
    fn parse_upstream_scheme_and_port() {
        // No scheme → https default, port 443.
        let (s, h, p) = parse_upstream("api.github.com").unwrap();
        assert_eq!((s, h, p), ("https", "api.github.com", 443));
        // Explicit https.
        let (s, h, p) = parse_upstream("https://api.github.com").unwrap();
        assert_eq!((s, h, p), ("https", "api.github.com", 443));
        // https with non-default port → TLS still on.
        let (s, h, p) = parse_upstream("https://api.github.com:8443").unwrap();
        assert_eq!((s, h, p), ("https", "api.github.com", 8443));
        // http → no TLS, port 80 default.
        let (s, h, p) = parse_upstream("http://example.com").unwrap();
        assert_eq!((s, h, p), ("http", "example.com", 80));
        let (s, h, p) = parse_upstream("http://example.com:8080").unwrap();
        assert_eq!((s, h, p), ("http", "example.com", 8080));
        // Bad port is an error.
        assert!(parse_upstream("http://example.com:notaport").is_err());
    }

    #[test]
    fn host_header_default_and_nondefault() {
        assert_eq!(
            host_header("api.github.com", 443, "https"),
            "api.github.com"
        );
        assert_eq!(
            host_header("api.github.com", 8443, "https"),
            "api.github.com:8443"
        );
        assert_eq!(host_header("example.com", 80, "http"), "example.com");
        assert_eq!(host_header("example.com", 8080, "http"), "example.com:8080");
    }

    #[test]
    fn budget_store_is_owner_only() {
        // The store is a DAMAGE BOUND: a local user who can edit it resets
        // the counters. The creation mode is umask-derived (0666 & !umask),
        // so under the common 022 it was world-readable — and the tmp name
        // used with_extension, which replaces the last suffix.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tc-budget-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.jsonl.budget");
        let mut b = Budgets::with_path(&path).unwrap();
        assert!(b.check("github", 10, 1000, 100).unwrap());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the budget store must be 0600 regardless of umask"
        );
        // The transient file is `<path>.tmp` — appended, not extension-replaced.
        let expected_tmp = dir.join("a.jsonl.budget.tmp");
        assert!(!expected_tmp.exists(), "the tmp file is renamed away");
        // (its name is what the append produces; with_extension would have
        // produced a.jsonl.tmp — check the rename target did not linger there)
        assert!(
            !dir.join("a.jsonl.tmp").exists(),
            "with_extension naming would collide"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_body_is_decoded_so_scrub_can_match_secrets() {
        // Regression: the raw chunked framing was handed to broker.scrub(), so
        // a secret split across a chunk boundary ("s3cr" | "3t-secret") was not
        // matched by the substring replace and reached the guest intact. The
        // framing must be decoded first so the secret is contiguous.
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let raw = b"4\r\ns3cr\r\n9\r\n3t-secret\r\n0\r\n\r\n";
        let body = decode_response_body(head, raw).unwrap();
        assert_eq!(body, b"s3cr3t-secret", "chunks must be reassembled");
        // The reassembled body is exactly what scrub() will see.
        assert!(
            String::from_utf8_lossy(&body).contains("s3cr3t-secret"),
            "scrub must be able to match the whole secret"
        );
    }

    #[test]
    fn content_encoded_response_is_refused() {
        // A gzip (or any non-identity) body cannot be scrubbed — the secret is
        // invisible to the substring replace. Fail closed instead of returning
        // bytes we cannot sanitize.
        for enc in ["gzip", "deflate", "br", "GZIP", "gzip, br"] {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {enc}\r\n\r\n");
            let raw = b"\x1f\x8b secret-in-here";
            assert!(
                decode_response_body(head.as_bytes(), raw).is_err(),
                "content-encoding {enc} must be refused"
            );
        }
        // identity (or absent) is fine.
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\n";
        assert!(decode_response_body(head, b"plain").is_ok());
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(decode_response_body(head, b"plain").unwrap(), b"plain");
    }

    #[test]
    fn malformed_chunked_body_is_rejected() {
        // Fail closed: bad framing must error, not return partial bytes.
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let bad: &[&[u8]] = &[
            b"4\r\ns3cr\r\n",            // truncated: no terminator
            b"zz\r\ns3cr\r\n0\r\n\r\n",  // non-hex size
            b"20\r\nshort\r\n0\r\n\r\n", // size larger than payload
        ];
        for raw in bad {
            assert!(
                decode_response_body(head, raw).is_err(),
                "malformed chunked body must be rejected: {raw:?}"
            );
        }
    }

    #[test]
    fn header_value_is_case_insensitive() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nX-Other: 1\r\n\r\n";
        assert_eq!(
            header_value(head, "content-encoding").as_deref(),
            Some(" gzip")
        );
        assert_eq!(
            header_value(head, "CONTENT-ENCODING").as_deref(),
            Some(" gzip")
        );
        assert_eq!(header_value(head, "missing").as_deref(), None);
    }

    #[test]
    fn destination_names_expand_both_alias_and_upstream_spellings() {
        // A gate or credential binding written with the alias (`registry`,
        // `github`) must match a request spelled with the upstream hostname
        // (`registry.npmjs.org`, `api.github.com`) — which is exactly the
        // spelling policy allows via a `host:` rule. Otherwise the upstream
        // spelling dodges the gate.
        let p = sample();

        // Upstream spelling -> includes the alias.
        let names = destination_names(&p, "registry.npmjs.org");
        assert!(
            names.iter().any(|n| n == "registry"),
            "upstream spelling must expand to the alias: {names:?}"
        );

        // Alias spelling -> includes the upstream and sibling aliases.
        let names = destination_names(&p, "github");
        assert!(names.iter().any(|n| n == "api.github.com"), "{names:?}");
        assert!(names.iter().any(|n| n == "github.internal"), "{names:?}");

        // Upstream spelling of an aliased host -> includes the alias too.
        let names = destination_names(&p, "api.github.com");
        assert!(
            names.iter().any(|n| n == "github"),
            "api.github.com must expand to the github alias: {names:?}"
        );

        // A look-alike host is a different destination and must not expand
        // into the real one's names.
        let names = destination_names(&p, "github.evil.com");
        assert!(
            !names.iter().any(|n| n == "api.github.com"),
            "look-alike must not expand to the real upstream: {names:?}"
        );
    }
}

#[cfg(test)]
mod response_parsing_tests {
    use super::*;

    // Regression: a status-less head must not hide its first header line.
    // header_values used to `.skip(1)` unconditionally, so a hostile
    // upstream could put Content-Encoding / Transfer-Encoding on line 0,
    // invisible to the scrub gate.
    #[test]
    fn status_less_head_does_not_hide_first_header() {
        let head = b"Content-Encoding: gzip\r\n\r\n";
        assert_eq!(header_values(head, "content-encoding"), vec![" gzip"]);
        let head = b"Transfer-Encoding: chunked\r\n\r\n";
        assert_eq!(header_values(head, "transfer-encoding"), vec![" chunked"]);
        // Such a head has no parseable status line, so fetch() refuses it.
        assert_eq!(parse_status(head), None);
    }

    // A header line that is not a status line is never skipped, even when it
    // contains something status-line-shaped (a numeric second token).
    #[test]
    fn header_line_with_numeric_token_is_not_a_status_line() {
        let head = b"X-Error: 404\r\nContent-Encoding: gzip\r\n\r\n";
        assert_eq!(parse_status(head), None);
        assert_eq!(header_values(head, "x-error"), vec![" 404"]);
        assert_eq!(header_values(head, "content-encoding"), vec![" gzip"]);
    }

    // Regression: with the header visible, a compressed body is refused —
    // never handed to the guest un-decoded where scrub cannot see inside it.
    #[test]
    fn gzip_body_is_refused() {
        let head = b"Content-Encoding: gzip\r\n\r\n";
        let raw: &[u8] = b"\x1f\x8b fake-gzip-with-secret";
        let r = decode_response_body(head, raw);
        assert!(r.is_err(), "gzip body must be refused: {r:?}");
    }

    // Regression: chunk framing is decoded, so a secret split across chunk
    // boundaries becomes contiguous for scrub — or the framing is refused.
    // It is never passed through raw.
    #[test]
    fn chunked_body_is_decoded_secret_becomes_contiguous() {
        let head = b"Transfer-Encoding: chunked\r\n\r\n";
        let raw = b"4\r\ns3cr\r\n9\r\n3t-secret\r\n0\r\n\r\n";
        let r = decode_response_body(head, raw);
        let body = r.expect("valid chunked body must decode");
        assert_eq!(std::str::from_utf8(&body).unwrap(), "s3cr3t-secret");
    }

    // A normal response still parses: the status line is skipped, the
    // headers after it are found.
    #[test]
    fn normal_head_still_parses() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nX-A: 1\r\n\r\n";
        assert_eq!(parse_status(head), Some(200));
        assert_eq!(header_values(head, "content-encoding"), vec![" identity"]);
        assert_eq!(header_values(head, "x-a"), vec![" 1"]);
    }

    // Regression: a chunk size near usize::MAX must fail closed. It used to
    // wrap the `pos + size` bounds check and panic on the slice — a remote
    // DoS of the egress chokepoint.
    #[test]
    fn chunk_size_overflow_fails_closed() {
        let raw = b"1\r\nA\r\nffffffffffffffff\r\nBBBBBBBBBBBBBBBBBB\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), None);
    }

    // Chunk sizes are HEXDIG: a leading '+' (which from_str_radix accepts)
    // is not a legal size and must be refused.
    #[test]
    fn plus_sign_chunk_size_refused() {
        let raw = b"+f\r\nAAAA\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), None);
    }

    // A size that would read past the body fails closed.
    #[test]
    fn chunk_size_past_body_refused() {
        let raw = b"5\r\nabc\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw), None);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    /// The egress budget must bite DURING the response, not after it: the old
    /// read loop buffered until connection close and only then let
    /// charge_bytes discover the overrun — unbounded memory and an unbounded
    /// damage window.
    #[test]
    fn read_capped_stops_at_the_cap() {
        let deadline = Instant::now() + Duration::from_secs(30);
        // Under the cap: the whole response arrives.
        let mut s = std::io::Cursor::new(vec![0u8; 100_000]);
        assert_eq!(
            read_capped(&mut s, 200_000, deadline).unwrap().len(),
            100_000
        );

        // Over the cap: denied, and the stream is NOT drained — the bound
        // bites during the transfer.
        let mut s = std::io::Cursor::new(vec![0u8; 100_000]);
        let err = read_capped(&mut s, 10_000, deadline).unwrap_err();
        assert!(matches!(err, ProxyError::Budget(_)), "{err:?}");
        assert!(
            s.position() <= 10_000 + 4096,
            "read must stop at the cap, read {} bytes",
            s.position()
        );
    }

    /// Budget counters come from a JSON budget file and can carry arbitrary
    /// values: `*b + bytes` wraps past u64::MAX and slides UNDER the limit,
    /// waving the charge through. Saturating math denies instead.
    #[test]
    fn budget_charge_cannot_wrap_around() {
        let d = "github";
        let mut b = Budgets {
            bytes: [(d.to_string(), u64::MAX - 5)].into(),
            requests: [(d.to_string(), 0)].into(),
            persist_path: None,
        };
        assert!(!b.check(d, 10, 1000, 100).unwrap());
        assert!(!b.charge_bytes(d, 10, 1000).unwrap());
        // Normal charges still work.
        let mut b = Budgets::default();
        assert!(b.check(d, 10, 1000, 100).unwrap());
        assert!(b.charge_bytes(d, 10, 1000).unwrap());
        assert_eq!(b.used_bytes(d), 20);
    }
}

#[cfg(test)]
mod budget_store_tests {
    use super::*;

    /// The budget store is a damage bound: a store that exists but cannot be
    /// parsed must be an ERROR, never a silent reset to zeroed (unbounded)
    /// counters. The CLI call sites propagate this Err and refuse to run.
    #[test]
    fn corrupt_budget_store_is_an_error_not_a_reset() {
        let dir = std::env::temp_dir().join(format!(
            "tc-budget-corrupt-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.jsonl.budget");
        std::fs::write(&path, b"{not json at all}").unwrap();
        assert!(
            Budgets::with_path(&path).is_err(),
            "an unparseable budget store must error"
        );
        // A missing file is fine: fresh state (no accumulated damage to lose).
        let missing = dir.join("never-wrote.budget");
        assert!(Budgets::with_path(&missing).is_ok());
        // A valid store loads its counters (the accumulated damage survives).
        let good = dir.join("good.budget");
        let mut b = Budgets::default();
        b.bytes.insert("github".into(), 1234);
        b.persist_path = Some(good.clone());
        b.save().unwrap();
        let loaded = Budgets::with_path(&good).unwrap();
        assert_eq!(loaded.bytes.get("github"), Some(&1234));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn budget_default_is_empty() {
        let b = super::Budgets::default();
        assert!(b.bytes.is_empty(), "default budget has no entries");
        assert!(
            b.requests.is_empty(),
            "default budget has no request entries"
        );
        assert!(
            b.persist_path.is_none(),
            "default budget has no persist path"
        );
    }

    #[test]
    fn budget_accumulates_across_hosts() {
        let mut b = super::Budgets::default();
        b.bytes.insert("host1".into(), 100);
        b.bytes.insert("host2".into(), 200);
        b.requests.insert("host1".into(), 5);
        b.requests.insert("host2".into(), 10);

        assert_eq!(b.bytes.get("host1"), Some(&100));
        assert_eq!(b.bytes.get("host2"), Some(&200));
        assert_eq!(b.requests.get("host1"), Some(&5));
        assert_eq!(b.requests.get("host2"), Some(&10));
        assert_eq!(b.bytes.len(), 2);
        assert_eq!(b.requests.len(), 2);
    }

    #[test]
    fn budget_charge_at_exact_boundary() {
        let mut b = Budgets::default();
        assert!(b.charge_bytes("host1", 100, 100).unwrap());
        assert!(!b.charge_bytes("host1", 1, 100).unwrap());
        assert_eq!(b.used_bytes("host1"), 100);
    }

    #[test]
    fn budget_charge_zero_bytes() {
        let mut b = Budgets::default();
        assert!(b.charge_bytes("host1", 0, 100).unwrap());
        assert!(b.charge_bytes("host1", 0, 0).unwrap());
        assert_eq!(b.used_bytes("host1"), 0);
    }

    #[test]
    fn budget_zero_max_rejects_nonzero() {
        let mut b = Budgets::default();
        assert!(b.charge_bytes("host1", 0, 0).unwrap());
        assert!(!b.charge_bytes("host1", 1, 0).unwrap());
    }

    #[test]
    fn budget_check_tracks_bytes_and_requests() {
        let mut b = Budgets::default();
        assert!(b.check("host1", 100, 1000, 10).unwrap());
        assert_eq!(b.used_bytes("host1"), 100);
        assert!(b.check("host1", 100, 1000, 10).unwrap());
        assert_eq!(b.used_bytes("host1"), 200);
        assert!(!b.check("host1", 900, 1000, 10).unwrap());
        assert_eq!(b.used_bytes("host1"), 200);
    }

    #[test]
    fn budget_request_limit_exceeded() {
        let mut b = Budgets::default();
        assert!(b.check("host1", 1, 1000, 1).unwrap());
        assert!(!b.check("host1", 1, 1000, 1).unwrap());
    }

    #[test]
    fn budget_separate_per_destination() {
        let mut b = Budgets::default();
        assert!(b.charge_bytes("host1", 500, 1000).unwrap());
        assert!(b.charge_bytes("host2", 500, 1000).unwrap());
        assert_eq!(b.used_bytes("host1"), 500);
        assert_eq!(b.used_bytes("host2"), 500);
        assert!(!b.charge_bytes("host1", 501, 1000).unwrap());
        assert!(b.charge_bytes("host2", 1, 1000).unwrap());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use toolcage_policy::load_yaml;

    fn sample() -> Policy {
        load_yaml(include_str!("../../../schemas/policy-v0.yaml")).unwrap()
    }

    #[test]
    fn prx01_validate_response_head_rejects_smuggling_obs_fold_and_1xx() {
        assert_eq!(
            validate_response_head(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain").unwrap(),
            200
        );
        assert_eq!(validate_response_head(b"HTTP/1.0 204").unwrap(), 204);
        assert_eq!(validate_response_head(b"HTTP/1.1 599 Custom").unwrap(), 599);

        let rejected: &[&[u8]] = &[
            b"HTTP/1.1 100 Continue",
            b"HTTP/1.1 101 Switching Protocols",
            b"HTTP/2 200 OK",
            b"HTTP/1.1 200 OK\nContent-Encoding: gzip",
            b"HTTP/1.1 200 OK\r\nX-A: 1\nContent-Encoding: gzip",
            b"HTTP/1.1 200 OK\r\nX-A: 1\rContent-Encoding: gzip",
            b"HTTP/1.1 200 OK\r\nX-A: 1\r\n folded",
            b"HTTP/1.1 200 OK\r\nX-A: 1\r\n\tfolded",
            b"HTTP/1.1 200 OK\r\nBad Header: 1",
            b"HTTP/1.1 200 OK\r\n: no-name",
            b"HTTP/1.1 200 OK\r\nNoColonLine",
            b"",
        ];
        for head in rejected {
            assert!(
                validate_response_head(head).is_err(),
                "head must be rejected: {head:?}"
            );
        }

        // Bare LF smuggling rejected by parse_status, header_values, and decode_response_body.
        let bare_lf_status = b"HTTP/1.1 200 OK\nContent-Encoding: gzip\r\n\r\n";
        assert_eq!(parse_status(bare_lf_status), None);
        assert_eq!(parse_status(b"HTTP/1.1 100 Continue\r\n\r\n"), None);
        let bare_lf_hdr = b"HTTP/1.1 200 OK\r\nX-A: 1\nContent-Encoding: gzip\r\n\r\n";
        assert!(header_values(bare_lf_hdr, "x-a").is_empty());
        assert!(decode_response_body(bare_lf_hdr, b"body").is_err());
    }

    #[test]
    fn prx05_decode_chunked_enforces_exact_crlf_and_trailer_termination() {
        // Garbage bytes between chunk payload and CRLF must be rejected.
        assert_eq!(decode_chunked(b"4\r\ns3crXX\r\n0\r\n\r\n"), None);
        // Terminating zero-chunk without final CRLF must be rejected.
        assert_eq!(decode_chunked(b"4\r\ns3cr\r\n0\r\n"), None);
        // Unterminated trailer block must be rejected.
        assert_eq!(decode_chunked(b"4\r\ns3cr\r\n0\r\nX-Trailer: 1\r\n"), None);
        // Properly terminated trailer block is accepted.
        assert_eq!(
            decode_chunked(b"4\r\ns3cr\r\n0\r\nX-Trailer: 1\r\n\r\n"),
            Some(b"s3cr".to_vec())
        );
    }

    #[test]
    fn prx02_ipv4_ipv6_blocking_and_dual_stack_resolution() {
        // RFC 2544 benchmarking 198.18.0.0/15 and RFC 6890 192.0.0.0/24.
        assert!(is_blocked_ip(&"198.18.0.1".parse().unwrap()));
        assert!(is_blocked_ip(&"198.19.255.254".parse().unwrap()));
        assert!(!is_blocked_ip(&"198.20.0.1".parse().unwrap()));
        assert!(is_blocked_ip(&"192.0.0.1".parse().unwrap()));
        assert!(!is_blocked_ip(&"192.0.1.1".parse().unwrap()));

        // IPv6 blocked ranges.
        for addr in [
            "::1",
            "::",
            "fd00:ec2::254",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::169.254.169.254",
            "2001:db8::1",
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            let v6: Ipv6Addr = addr.parse().unwrap();
            assert!(is_blocked_v6(&v6), "{addr} must be blocked");
        }

        // Global unicast IPv6 allowed; dual-stack prefers allowed IPv4.
        let pub_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let pub_v4: IpAddr = "104.16.25.34".parse().unwrap();
        let blocked_v6: IpAddr = "fd00:ec2::254".parse().unwrap();
        let blocked_v4: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(!is_blocked_ip(&pub_v6));
        assert_eq!(
            select_allowed_ip("registry.npmjs.org", &[pub_v6, pub_v4]).unwrap(),
            pub_v4
        );
        assert!(matches!(
            select_allowed_ip("evil.test", &[blocked_v6, pub_v4]),
            Err(ProxyError::BlockedIp(_))
        ));
        assert!(matches!(
            select_allowed_ip("evil.test", &[pub_v6, blocked_v4]),
            Err(ProxyError::BlockedIp(_))
        ));
    }

    #[test]
    fn prx03_destination_names_and_budget_key_canonicalize_scheme_and_port() {
        let p = sample();
        let names = destination_names(&p, "https://api.github.com:443");
        assert!(names.iter().any(|n| n == "api.github.com"), "{names:?}");
        assert!(names.iter().any(|n| n == "github"), "{names:?}");
        assert!(names.iter().any(|n| n == "github.internal"), "{names:?}");

        let alias_names = destination_names(&p, "https://github:443");
        assert!(
            alias_names.iter().any(|n| n == "api.github.com"),
            "{alias_names:?}"
        );
        assert!(alias_names.iter().any(|n| n == "github"), "{alias_names:?}");

        assert_eq!(budget_key("github"), "api.github.com");
        assert_eq!(budget_key("github.internal"), "api.github.com");
        assert_eq!(budget_key("API.GITHUB.COM"), "api.github.com");
        assert_eq!(budget_key("https://api.github.com:443"), "api.github.com");
        assert_eq!(budget_key("https://github:443"), "api.github.com");
        assert_eq!(budget_key("registry"), "registry.npmjs.org");
        assert_eq!(budget_key("http://example.com:8080"), "example.com");
    }

    #[test]
    fn prx04_budget_checked_add_rollback_and_cross_instance_reload() {
        // u64::MAX bounds must never wrap or panic.
        let mut b = Budgets {
            bytes: [("h".to_string(), u64::MAX - 5)].into(),
            requests: [("h".to_string(), u64::MAX)].into(),
            persist_path: None,
        };
        assert!(!b.check("h", 10, u64::MAX, u64::MAX).unwrap());
        assert!(!b.charge_bytes("h", 10, u64::MAX).unwrap());
        assert!(!b.check("h", 0, u64::MAX, u64::MAX).unwrap());

        // Persist failure rolls back in-memory state.
        let missing_parent = std::env::temp_dir()
            .join(format!("tc-no-such-dir-{}", std::process::id()))
            .join("sub")
            .join("budgets.json");
        let mut b_err = Budgets {
            bytes: HashMap::new(),
            requests: HashMap::new(),
            persist_path: Some(missing_parent),
        };
        assert!(b_err.check("h", 10, 1000, 10).is_err());
        assert_eq!(b_err.used_bytes("h"), 0);
        assert!(!b_err.requests.contains_key("h"));
        assert!(b_err.charge_bytes("h", 10, 1000).is_err());
        assert_eq!(b_err.used_bytes("h"), 0);

        // When lock succeeds but save fails (read-only dir, non-root), check and
        // charge_bytes must roll back in-memory counters.
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = std::env::temp_dir().join(format!(
                "tc-budget-ro-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&ro_dir);
            std::fs::create_dir_all(&ro_dir).unwrap();
            let ro_path = ro_dir.join("budgets.json");
            let ro_lock = ro_dir.join("budgets.json.lock");
            std::fs::write(&ro_lock, b"").unwrap();
            std::fs::set_permissions(&ro_lock, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            let mut b_ro = Budgets::with_path(&ro_path).unwrap();
            assert!(b_ro.check("h", 42, 1000, 10).is_err());
            assert_eq!(b_ro.used_bytes("h"), 0);
            assert!(!b_ro.requests.contains_key("h"));
            assert!(b_ro.charge_bytes("h", 42, 1000).is_err());
            assert_eq!(b_ro.used_bytes("h"), 0);
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let _ = std::fs::remove_dir_all(&ro_dir);
        }

        // Two instances sharing a store serialize via flock + reload_from_disk.
        let dir = std::env::temp_dir().join(format!(
            "tc-budget-flock-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("budgets.json");
        let mut b1 = Budgets::with_path(&path).unwrap();
        let mut b2 = Budgets::with_path(&path).unwrap();
        assert!(b1.check("api.github.com", 600, 1000, 10).unwrap());
        assert!(!b2.check("api.github.com", 500, 1000, 10).unwrap());
        assert!(b2.check("api.github.com", 400, 1000, 10).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Debug)]
    struct SlowStream {
        delay: Duration,
    }

    impl Read for SlowStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.delay);
            buf[0] = b'x';
            Ok(1)
        }
    }

    impl Write for SlowStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl IoStream for SlowStream {}

    #[test]
    fn prx06_read_capped_enforces_overall_deadline() {
        let mut s = SlowStream {
            delay: Duration::from_millis(20),
        };
        let deadline = Instant::now() + Duration::from_millis(50);
        let err = read_capped(&mut s, 1024 * 1024, deadline).unwrap_err();
        match err {
            ProxyError::Io(msg) => assert!(
                msg.contains("deadline exceeded"),
                "expected deadline error, got: {msg}"
            ),
            other => panic!("expected ProxyError::Io deadline error, got: {other:?}"),
        }
    }
}
