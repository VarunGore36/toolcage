//! Credential broker v1: secrets live in host, encrypted at rest, injected at proxy only.
//! Guest holds `secret:name` placeholders. Log holds stable ids, never values.
//!
//! REVIEW (I2):
//! - inject() binds (name, use_with alias, method, path). Mismatched dest returns
//!   None — the proxy must treat None as no-auth, never fall back to a literal
//!   or env value. New fields (paths/expiry) must default-deny when absent.
//! - inject() also enforces expires_at — expired credentials return None.
//! - scrub() replaces every known value with [REDACTED] before guest-visible
//!   output. Substring replace can miss encoded forms (base64/URL-encoded);
//!   treat scrub as defense-in-depth, not the boundary — the boundary is never
//!   placing values guest-side in the first place.
//! - log_id() is `cred:name`: safe to audit. Never log Credential.value, not
//!   even at debug/trace. Credential has a manual redacting Debug impl — do
//!   not re-add a derived Debug or log `.value` anywhere.
//! - Storage is in-memory HashMap with encrypted-at-rest persist/load/rotate.
//!   Master key (32 bytes hex) from TOOLCAGE_BROKER_KEY env var or key file.
//!   Rotation re-encrypts all credentials immediately.
//! - Canary plant_canary() uses time-nanos suffix: unique per test run, good
//!   for I2 scans (grep guest mem/files for canary must find 0 hits).
//!
//! Encryption: XChaCha20-Poly1305 with random 24-byte nonces (random nonces
//! are safe with 192-bit nonce space). Associated data = credential name
//! (binding ciphertext to its identity). Master key = 32 bytes.

use chacha20poly1305::aead::{array::Array, Aead, Generate, KeyInit, Nonce, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const MASTER_KEY_LEN: usize = 32; // bytes

/// A credential held in memory as plaintext (needed for inject).
/// `encrypted_value` is set only when loaded from disk for rotation.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credential {
    pub name: String,
    pub use_with: String,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub expires_at: Option<u64>, // epoch seconds; None = unbounded
    pub value: String,           // plaintext — zeroized on drop via Drop impl
    pub encrypted_value: Option<Vec<u8>>, // set when loaded from disk (nonce||ct)
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Manual Debug to never print the secret value.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("use_with", &self.use_with)
            .field("methods", &self.methods)
            .field("paths", &self.paths)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Serializable credential for at-rest storage (encrypted).
/// `encrypted_value` = base64(nonce || ciphertext), nonce is 24 bytes prepended.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCredential {
    pub name: String,
    pub use_with: String,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub expires_at: Option<u64>,
    pub encrypted_value: String, // base64(nonce || ciphertext)
}

/// Canonical AEAD associated data binding a credential's identity and scope
/// (`name`, `use_with`, `methods`, `paths`, `expires_at`) to its ciphertext.
/// Without this, an attacker with write access to the store file can edit
/// `use_with` or swap ciphertexts across credentials without the master key.
fn credential_aad(
    name: &str,
    use_with: &str,
    methods: &[String],
    paths: &[String],
    expires_at: Option<u64>,
) -> Vec<u8> {
    let mut aad = Vec::new();
    let push_lp = |buf: &mut Vec<u8>, s: &[u8]| {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s);
    };
    push_lp(&mut aad, b"toolcage-broker-aad-v1");
    push_lp(&mut aad, name.as_bytes());
    push_lp(&mut aad, use_with.as_bytes());
    aad.extend_from_slice(&(methods.len() as u64).to_le_bytes());
    for m in methods {
        push_lp(&mut aad, m.as_bytes());
    }
    aad.extend_from_slice(&(paths.len() as u64).to_le_bytes());
    for p in paths {
        push_lp(&mut aad, p.as_bytes());
    }
    match expires_at {
        None => aad.push(0),
        Some(ts) => {
            aad.push(1);
            aad.extend_from_slice(&ts.to_le_bytes());
        }
    }
    aad
}

/// Master key holder: 32 bytes, zeroized on drop.
pub struct MasterKey([u8; MASTER_KEY_LEN]);

impl MasterKey {
    pub fn from_hex(hex: &str) -> anyhow::Result<Self> {
        let bytes = Zeroizing::new(hex_decode(hex)?);
        anyhow::ensure!(
            bytes.len() == MASTER_KEY_LEN,
            "master key must be 32 bytes (64 hex chars)"
        );
        let mut k = [0u8; MASTER_KEY_LEN];
        k.copy_from_slice(&bytes);
        Ok(Self(k))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Broker: secrets in memory as plaintext, encrypted at rest.
pub struct Broker {
    creds: HashMap<String, Credential>,
    master_key: Option<MasterKey>,
}

impl Default for Broker {
    fn default() -> Self {
        Self::new()
    }
}

impl Broker {
    pub fn new() -> Self {
        Self {
            creds: HashMap::new(),
            master_key: None,
        }
    }

    /// Load broker from disk: decrypt all credentials with master key.
    /// Master key from env `TOOLCAGE_BROKER_KEY` or file `TOOLCAGE_BROKER_KEY_FILE`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let key = load_master_key()?;
        let data = fs::read(path).map_err(|e| anyhow::anyhow!("io: {e}"))?;
        let encrypted: Vec<EncryptedCredential> =
            serde_json::from_slice(&data).map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
            .map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
        let mut creds = HashMap::new();
        for ec in encrypted {
            let combined =
                base64_decode(&ec.encrypted_value).map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
            anyhow::ensure!(combined.len() >= 24, "decrypt: combined too short");
            let (nonce_bytes, ct) = combined.split_at(24);
            let nonce: Nonce<XChaCha20Poly1305> = Array::try_from(nonce_bytes).unwrap();
            let aad = credential_aad(
                &ec.name,
                &ec.use_with,
                &ec.methods,
                &ec.paths,
                ec.expires_at,
            );
            let pt = cipher
                .decrypt(&nonce, Payload { msg: ct, aad: &aad })
                .map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
            let value = match String::from_utf8(pt) {
                Ok(s) => s,
                Err(e) => {
                    let msg = e.to_string();
                    let mut raw = e.into_bytes();
                    raw.zeroize();
                    return Err(anyhow::anyhow!("decrypt: {msg}"));
                }
            };
            creds.insert(
                ec.name.clone(),
                Credential {
                    name: ec.name,
                    use_with: ec.use_with,
                    methods: ec.methods,
                    paths: ec.paths,
                    expires_at: ec.expires_at,
                    value,
                    encrypted_value: Some(combined.to_vec()),
                },
            );
        }
        Ok(Self {
            creds,
            master_key: Some(key),
        })
    }

    /// Save broker to disk: encrypt all credentials with master key.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let key = self
            .master_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no master key set"))?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
            .map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;
        let mut encrypted = Vec::new();
        for c in self.creds.values() {
            let nonce = Nonce::<XChaCha20Poly1305>::generate();
            let pt = c.value.as_bytes();
            let aad = credential_aad(&c.name, &c.use_with, &c.methods, &c.paths, c.expires_at);
            let ct = cipher
                .encrypt(&nonce, Payload { msg: pt, aad: &aad })
                .map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;
            let mut combined = nonce.to_vec();
            combined.extend_from_slice(&ct);
            encrypted.push(EncryptedCredential {
                name: c.name.clone(),
                use_with: c.use_with.clone(),
                methods: c.methods.clone(),
                paths: c.paths.clone(),
                expires_at: c.expires_at,
                encrypted_value: base64_encode(&combined),
            });
        }
        let data =
            serde_json::to_vec_pretty(&encrypted).map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;
        // Atomic write (BKR-2 / BRK-02): unique sibling temp file opened with
        // create_new + 0600, fsynced, renamed atomically, and parent dir fsynced.
        write_atomic_secure(path, &data)?;
        Ok(())
    }

    /// Rotate master key: re-encrypt every credential IN THE STORE with the
    /// new key, atomically replace the file, then swap the in-memory key.
    ///
    /// This used to be a no-op on the store: it swapped the in-memory key and
    /// cleared the ciphertext caches, leaving the file encrypted under the OLD
    /// key. The old key kept decrypting the store forever, and an operator who
    /// retired the old key after "rotating" destroyed access to it.
    ///
    /// Rotation applies to an existing store; it never creates one (materializing
    /// plaintext secrets to a new file is not a rotation decision).
    pub fn rotate(&mut self, path: &Path, new_key_hex: &str) -> anyhow::Result<()> {
        let new_key = MasterKey::from_hex(new_key_hex)?;
        anyhow::ensure!(path.exists(), "no broker store at {}", path.display());
        let old = self
            .master_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no master key set"))?;
        let old_cipher = XChaCha20Poly1305::new_from_slice(old.as_bytes())
            .map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
        let new_cipher = XChaCha20Poly1305::new_from_slice(new_key.as_bytes())
            .map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;
        let data = fs::read(path).map_err(|e| anyhow::anyhow!("io: {e}"))?;
        let entries: Vec<EncryptedCredential> =
            serde_json::from_slice(&data).map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
        let mut rotated = Vec::new();
        for mut ec in entries {
            let combined =
                base64_decode(&ec.encrypted_value).map_err(|e| anyhow::anyhow!("decrypt: {e}"))?;
            anyhow::ensure!(combined.len() >= 24, "decrypt: combined too short");
            let (nonce_bytes, ct) = combined.split_at(24);
            let nonce: Nonce<XChaCha20Poly1305> = Array::try_from(nonce_bytes).unwrap();
            let aad = credential_aad(
                &ec.name,
                &ec.use_with,
                &ec.methods,
                &ec.paths,
                ec.expires_at,
            );
            // Every entry must actually decrypt under the current key: a
            // rotation that cannot read the store must not rewrite it.
            let pt = Zeroizing::new(
                old_cipher
                    .decrypt(&nonce, Payload { msg: ct, aad: &aad })
                    .map_err(|e| anyhow::anyhow!("decrypt: {e}"))?,
            );
            let nonce = Nonce::<XChaCha20Poly1305>::generate();
            let ct = new_cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: pt.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;
            let mut combined = nonce.to_vec();
            combined.extend_from_slice(&ct);
            ec.encrypted_value = base64_encode(&combined);
            rotated.push(ec);
        }
        let data =
            serde_json::to_vec_pretty(&rotated).map_err(|e| anyhow::anyhow!("encrypt: {e}"))?;
        // Atomic replace (BRK-02): unique 0600 create_new temp sibling, fsync,
        // rename, and parent dir fsync.
        write_atomic_secure(path, &data)?;
        self.master_key = Some(new_key);
        for c in self.creds.values_mut() {
            c.encrypted_value = None;
        }
        Ok(())
    }

    /// Set master key from hex (for programmatic use / tests).
    pub fn set_master_key(&mut self, key_hex: &str) -> anyhow::Result<()> {
        self.master_key = Some(MasterKey::from_hex(key_hex)?);
        Ok(())
    }

    pub fn insert(&mut self, c: Credential) {
        self.creds.insert(c.name.clone(), c);
    }

    pub fn from_policy_rules(rules: &[(String, String)], values: &HashMap<String, String>) -> Self {
        let mut b = Self::new();
        for (name, use_with) in rules {
            if let Some(v) = values.get(name) {
                b.insert(Credential {
                    name: name.clone(),
                    value: v.clone(),
                    use_with: use_with.clone(),
                    methods: vec![],
                    paths: vec![],
                    expires_at: None,
                    encrypted_value: None,
                });
            }
        }
        b
    }

    /// Returns the secret value ONLY if dest/method/path are allowed AND not expired.
    /// Caller (proxy) attaches it upstream; it never goes to the guest.
    /// Empty methods/paths on a credential means "no constraint on that axis".
    pub fn inject(&self, name: &str, dest_alias: &str, method: &str, path: &str) -> Option<&str> {
        let c = self.creds.get(name)?;
        // An empty credential authorizes nothing: returning it would attach an
        // empty Authorization header and pass every binding check below.
        if c.value.is_empty() {
            return None;
        }
        if !c.use_with.eq_ignore_ascii_case(dest_alias) {
            return None;
        }
        if !c.methods.is_empty() && !c.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
            return None;
        }
        if !c.paths.is_empty() {
            if !path_is_clean_cred(path) {
                return None;
            }
            let path_only = path.split('?').next().unwrap_or(path);
            if !c.paths.iter().any(|p| path_match_cred(p, path_only)) {
                return None;
            }
        }
        // Expiry check (fail-closed).
        if let Some(exp) = c.expires_at {
            // A pre-epoch clock must deny, not panic: u64::MAX makes
            // now > exp hold for every finite expiry, so the credential
            // reads as expired on a broken clock — the safe direction for
            // the credential-injection path.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(u64::MAX);
            if now > exp {
                return None;
            }
        }
        Some(&c.value)
    }

    /// Stable log identifier — never the value.
    pub fn log_id(name: &str) -> String {
        format!("cred:{name}")
    }

    /// Scrub upstream responses: strip any known secret before guest sees it.
    /// Replace every known credential value with `[REDACTED]` before anything
    /// guest-visible.
    ///
    /// Redaction covers the UNION of every secret occurrence, merged into
    /// spans. The old per-credential `body.replace(value, ...)` ran in HashMap
    /// order: when one value contained or overlapped another (rotated tokens,
    /// canary variants), whichever ran first SPLIT the other secret and left
    /// its tail — or its head — in the guest-visible output. Finding every
    /// occurrence up front and redacting merged spans leaves no byte of any
    /// secret occurrence in the result, whatever the overlap pattern or map
    /// order.
    pub fn scrub(&self, body: &str) -> String {
        if self.creds.is_empty() || body.is_empty() {
            return body.to_string();
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for v in self
            .creds
            .values()
            .map(|c| c.value.as_str())
            .filter(|v| !v.is_empty())
        {
            // Every occurrence, including self-overlapping ones ("aaaa" in
            // "aaaaa"): step one char after each hit instead of skipping past
            // the match.
            let mut start = 0;
            while start < body.len() {
                let Some(off) = body[start..].find(v) else {
                    break;
                };
                let s = start + off;
                spans.push((s, s + v.len()));
                // The char always exists here (v is non-empty and was found
                // at s), but the fallback removes the panic path entirely.
                start = s + body[s..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            }
        }
        if spans.is_empty() {
            return body.to_string();
        }
        spans.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
        for (s, e) in spans {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        let mut out = String::with_capacity(body.len());
        let mut pos = 0;
        for (s, e) in merged {
            out.push_str(&body[pos..s]);
            out.push_str("[REDACTED]");
            pos = e;
        }
        out.push_str(&body[pos..]);
        out
    }

    /// Canary for I2 tests: unique value that must never appear guest-side.
    pub fn plant_canary(&mut self, name: &str) -> String {
        let v = format!("CANARY-{}-{}", name, rand_suffix());
        self.insert(Credential {
            name: name.into(),
            value: v.clone(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec![],
            expires_at: None,
            encrypted_value: None,
        });
        v
    }
}

/// Atomically and durably write `data` to `path` via a unique `create_new`
/// sibling temp file `<path>.tmp.<pid>.<nonce>` with mode `0600`, fsyncing
/// both the temp file and the parent directory. Cleans up the temp file on
/// write or rename error.
fn write_atomic_secure(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let pid = std::process::id();
    let nonce = rand_suffix();
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(format!(".tmp.{pid}.{nonce}"));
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
        f.write_all(data).map_err(|e| anyhow::anyhow!("io: {e}"))?;
        f.sync_all().map_err(|e| anyhow::anyhow!("fsync: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| anyhow::anyhow!("io: {e}"))?;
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

/// Load master key from a file path, enforcing `0600` (no group/other bits) on
/// Unix and zeroizing the read buffer on drop.
fn load_master_key_from_file(path: &Path) -> anyhow::Result<MasterKey> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| anyhow::anyhow!("io: {e}"))?
            .permissions()
            .mode();
        anyhow::ensure!(
            mode & 0o077 == 0,
            "key file {} has overly permissive mode {:04o}; must be 0600 or stricter",
            path.display(),
            mode & 0o777
        );
    }
    let hex = Zeroizing::new(fs::read_to_string(path).map_err(|e| anyhow::anyhow!("io: {e}"))?);
    MasterKey::from_hex(hex.trim())
}

/// Load master key from env var or key file.
fn load_master_key() -> anyhow::Result<MasterKey> {
    if let Ok(hex) = std::env::var("TOOLCAGE_BROKER_KEY") {
        let hex = Zeroizing::new(hex);
        return MasterKey::from_hex(&hex);
    }
    if let Ok(path) = std::env::var("TOOLCAGE_BROKER_KEY_FILE") {
        return load_master_key_from_file(Path::new(&path));
    }
    Err(anyhow::anyhow!(
        "master key not set: set TOOLCAGE_BROKER_KEY or TOOLCAGE_BROKER_KEY_FILE"
    ))
}

fn base64_encode(b: &[u8]) -> String {
    BASE64.encode(b)
}

fn base64_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    BASE64.decode(s).map_err(|e| anyhow::anyhow!(e))
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(s.len().is_multiple_of(2), "odd hex length");
    // Strict hex digits only, decoded in a single byte-level pass: rejects
    // multi-byte UTF-8 and sign-prefixed strings ("+a") without str slicing.
    let mut out = Vec::with_capacity(s.len() / 2);
    for &[hi_b, lo_b] in s.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b).ok_or_else(|| anyhow::anyhow!("invalid hex digit"))?;
        let lo = hex_nibble(lo_b).ok_or_else(|| anyhow::anyhow!("invalid hex digit"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

mod base64_engine {
    pub use base64::engine::general_purpose::STANDARD as BASE64;
}
use base64::Engine as _;
use base64_engine::BASE64;

fn rand_suffix() -> String {
    // OsRng, not the wall clock: uniqueness per canary plant, and no unwrap
    // on a broken clock (a pre-epoch RTC panicked the canary path). The
    // nonce generator is already in scope via the AEAD imports.
    let n = Nonce::<XChaCha20Poly1305>::generate();
    let mut s = String::with_capacity(12);
    for b in n.iter().take(6) {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Verify that a request target path is clean before matching a path-scoped
/// credential (BRK-01): prevents dot-segment traversal (`/repos/acme/../evil`),
/// path-parameter dot tricks (`/repos/acme/..;a/evil`), percent-encoded
/// traversal/separators (`%2e`, `%2f`, `%5c`), scheme-relative targets (`//`),
/// backslashes, fragments, and control/whitespace characters.
fn path_is_clean_cred(p: &str) -> bool {
    if !p.starts_with('/') || p.starts_with("//") {
        return false;
    }
    if !p
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'\\' | b'"' | b'<' | b'#'))
    {
        return false;
    }
    let path_only = p.split('?').next().unwrap_or(p);
    let lower = path_only.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    for seg in path_only.split('/') {
        let base = seg.split(';').next().unwrap_or(seg);
        if base == "." || base == ".." {
            return false;
        }
    }
    true
}

/// Trailing-`/**` match only (same semantics as policy paths): exact or under prefix.
fn path_match_cred(pattern: &str, path: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/**") {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        pattern == path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inject_only_for_bound_dest() {
        let mut b = Broker::new();
        b.insert(Credential {
            name: "github_token".into(),
            value: "s3cr3t".into(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec![],
            expires_at: None,
            encrypted_value: None,
        });
        assert_eq!(
            b.inject("github_token", "github", "GET", "/"),
            Some("s3cr3t")
        );
        assert_eq!(b.inject("github_token", "evil", "GET", "/"), None);
        // Path-bound credential denies outside its prefix.
        b.insert(Credential {
            name: "scoped".into(),
            value: "v".into(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec!["/repos/acme/**".into()],
            expires_at: None,
            encrypted_value: None,
        });
        assert_eq!(
            b.inject("scoped", "github", "GET", "/repos/acme/app"),
            Some("v")
        );
        assert_eq!(b.inject("scoped", "github", "GET", "/repos/evil"), None);
        // Scrub strips echo
        assert_eq!(b.scrub("token=s3cr3t ok"), "token=[REDACTED] ok");
        // Log id leaks nothing
        assert!(!Broker::log_id("github_token").contains("s3cr3t"));
    }

    #[test]
    fn inject_expired_denied() {
        let mut b = Broker::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        b.insert(Credential {
            name: "expired".into(),
            value: "v".into(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec![],
            expires_at: Some(now - 1), // expired yesterday
            encrypted_value: None,
        });
        assert_eq!(b.inject("expired", "github", "GET", "/"), None);
    }

    #[test]
    fn encrypt_save_load_roundtrip() {
        let mut b = Broker::new();
        b.set_master_key("0000000000000000000000000000000000000000000000000000000000000000")
            .unwrap();
        b.insert(Credential {
            name: "gh".into(),
            value: "supersecret".into(),
            use_with: "github".into(),
            methods: vec!["GET".into()],
            paths: vec!["/repos/acme/**".into()],
            expires_at: None,
            encrypted_value: None,
        });
        let dir = std::env::temp_dir().join(format!("tc-broker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.json");
        b.save(&path).unwrap();

        // Load fresh broker from disk.
        let prev_key = std::env::var("TOOLCAGE_BROKER_KEY").ok();
        std::env::set_var(
            "TOOLCAGE_BROKER_KEY",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        let b2 = Broker::load(&path).unwrap();
        assert_eq!(
            b2.inject("gh", "github", "GET", "/repos/acme/app"),
            Some("supersecret")
        );
        assert!(b2.inject("gh", "evil", "GET", "/").is_none()); // dest mismatch
        assert!(b2.inject("gh", "github", "POST", "/").is_none()); // method mismatch
                                                                   // Restore previous env var
        match prev_key {
            Some(k) => std::env::set_var("TOOLCAGE_BROKER_KEY", k),
            None => std::env::remove_var("TOOLCAGE_BROKER_KEY"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotate_reencrypts() {
        let key_a = "1111111111111111111111111111111111111111111111111111111111111111";
        let key_b = "2222222222222222222222222222222222222222222222222222222222222222";
        let mut b = Broker::new();
        b.set_master_key(key_a).unwrap();
        b.insert(Credential {
            name: "gh".into(),
            value: "v1".into(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec![],
            expires_at: None,
            encrypted_value: None,
        });
        assert_eq!(b.inject("gh", "github", "GET", "/"), Some("v1"));
        let dir = std::env::temp_dir().join(format!("tc-broker-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.json");
        b.save(&path).unwrap();

        // Rotate to the new key: the STORE must be re-encrypted, not just the
        // in-memory key swapped (the old code left the file under key A).
        b.rotate(&path, key_b).unwrap();
        assert_eq!(b.inject("gh", "github", "GET", "/"), Some("v1"));

        // Inspect the store's actual ciphertext with raw AEAD — no env vars,
        // no load() indirection: key B must decrypt, key A must not.
        let data = std::fs::read(&path).unwrap();
        let entries: Vec<EncryptedCredential> = serde_json::from_slice(&data).unwrap();
        assert_eq!(entries.len(), 1);
        let combined = base64_decode(&entries[0].encrypted_value).unwrap();
        let (nonce_bytes, ct) = combined.split_at(24);
        let nonce: Nonce<XChaCha20Poly1305> = Array::try_from(nonce_bytes).unwrap();
        let aad = credential_aad(
            &entries[0].name,
            &entries[0].use_with,
            &entries[0].methods,
            &entries[0].paths,
            entries[0].expires_at,
        );
        let cipher_b = XChaCha20Poly1305::new_from_slice(&hex_decode(key_b).unwrap()).unwrap();
        let pt = cipher_b
            .decrypt(&nonce, Payload { msg: ct, aad: &aad })
            .unwrap();
        assert_eq!(pt, b"v1".to_vec(), "new key must read the rotated store");
        let cipher_a = XChaCha20Poly1305::new_from_slice(&hex_decode(key_a).unwrap()).unwrap();
        assert!(
            cipher_a
                .decrypt(&nonce, Payload { msg: ct, aad: &aad })
                .is_err(),
            "the old key must no longer decrypt the store"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_credential_authorizes_nothing() {
        // An empty value used to inject as Some("") — an empty Authorization
        // header went upstream and every binding check passed.
        let mut b = Broker::new();
        b.insert(Credential {
            name: "gh".into(),
            value: String::default(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec![],
            expires_at: None,
            encrypted_value: None,
        });
        assert_eq!(b.inject("gh", "github", "GET", "/"), None);
        // A real value still injects.
        let mut b = Broker::new();
        b.insert(Credential {
            name: "gh".into(),
            value: "v1".into(),
            use_with: "github".into(),
            methods: vec![],
            paths: vec![],
            expires_at: None,
            encrypted_value: None,
        });
        assert_eq!(b.inject("gh", "github", "GET", "/"), Some("v1"));
    }

    #[test]
    fn canary_never_in_guest_output() {
        let mut b = Broker::new();
        let canary = b.plant_canary("test_tok");
        let guest_output = "using secret:test_tok via proxy";
        assert!(!guest_output.contains(&canary));
        let echoed = format!("echo {canary}");
        assert!(!b.scrub(&echoed).contains(&canary));
    }

    #[test]
    fn hex_decode_rejects_hostile_input_without_panicking() {
        // A crafted non-ASCII string must error, not abort the process:
        // byte-slicing `s[i..i+2]` used to land inside a multi-byte char and
        // panic ("aéb" has an even byte length and passes the length check).
        assert!(hex_decode("a\u{e9}b").is_err());
        assert!(hex_decode("\u{e9}\u{e9}").is_err());
        // Sign-prefixed "digits" are not hex — from_str_radix accepted "+a".
        assert!(hex_decode("+abc").is_err());
        assert!(hex_decode("-abc").is_err());
        // Well-formed hex still decodes.
        assert_eq!(hex_decode("00ff").unwrap(), vec![0x00, 0xff]);
    }
}

#[cfg(test)]
mod scrub_tests {
    use super::*;

    fn broker_with(values: &[&str]) -> Broker {
        let mut b = Broker::new();
        for (i, v) in values.iter().enumerate() {
            b.insert(Credential {
                name: format!("c{i}"),
                value: (*v).into(),
                use_with: "github".into(),
                methods: vec![],
                paths: vec![],
                expires_at: None,
                encrypted_value: None,
            });
        }
        b
    }

    /// scrub() must leave no byte of any secret occurrence in the output.
    /// The old per-credential `replace` ran in HashMap order, so when secrets
    /// overlapped the first redaction split the second one and left its tail
    /// (or head) in guest-visible output.
    #[test]
    fn scrub_leaves_no_fragment_of_overlapping_secrets() {
        // Crossing secrets: whichever one the old loop replaced first, a
        // fragment of the other survived — this case is flip-red in BOTH map
        // orders.
        let a = "aaaaaaaaaa1111";
        let b = "1111bbbbbbbbbb";
        let body = format!("{a}{b}");
        assert_eq!(broker_with(&[a, b]).scrub(&body), "[REDACTED]");

        // Containment (rotated token: the old value is a prefix of the new):
        // replacing the short one first used to leave the long one's tail.
        let b2 = broker_with(&["tok-1234", "tok-12345678"]);
        assert_eq!(b2.scrub("echo tok-12345678 end"), "echo [REDACTED] end");
        assert_eq!(b2.scrub("tok-12345678"), "[REDACTED]");
        assert_eq!(b2.scrub("tok-1234"), "[REDACTED]");

        // Self-overlapping occurrences of one value merge into one span.
        assert_eq!(broker_with(&["aaaa"]).scrub("aaaaa"), "[REDACTED]");

        // Clean output passes through untouched; unrelated text survives.
        let b3 = broker_with(&["tok-1234"]);
        assert_eq!(b3.scrub("nothing here"), "nothing here");
        assert_eq!(b3.scrub("token=tok-1234 ok"), "token=[REDACTED] ok");
    }

    #[test]
    fn credential_inject_and_scrub() {
        let mut b = Broker::new();
        b.insert(Credential {
            name: "gh-token".into(),
            value: "ghp_secret123".into(),
            use_with: "github".into(),
            methods: vec!["POST".into()],
            paths: vec![],
            expires_at: None,
            encrypted_value: None,
        });
        // Inject returns the secret value (empty paths match all)
        let val = b.inject("gh-token", "github", "POST", "/repos/acme/app/issues/1");
        assert_eq!(val, Some("ghp_secret123"));
        // Unknown name returns None
        assert_eq!(b.inject("nonexistent", "github", "POST", "/x"), None);
        // Scrub removes the secret from output
        assert_eq!(b.scrub("token=ghp_secret123"), "token=[REDACTED]");
    }
}

#[test]
fn credential_inject_method_binding() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "gh-token".into(),
        value: "secret".into(),
        use_with: "github".into(),
        methods: vec!["POST".into()],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    // POST is allowed
    assert_eq!(
        b.inject("gh-token", "github", "POST", "/repos/acme"),
        Some("secret")
    );
    // GET is not allowed (method binding)
    assert_eq!(b.inject("gh-token", "github", "GET", "/repos/acme"), None);
    // Wrong destination is not allowed
    assert_eq!(b.inject("gh-token", "evil", "POST", "/repos/acme"), None);
}

#[test]
fn credential_inject_path_binding() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "scoped".into(),
        value: "v".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec!["/repos/acme/**".into()],
        expires_at: None,
        encrypted_value: None,
    });
    // Under /repos/acme is allowed
    assert_eq!(
        b.inject("scoped", "github", "GET", "/repos/acme/app/issues/1"),
        Some("v")
    );
    // Outside /repos/acme is not allowed
    assert_eq!(b.inject("scoped", "github", "GET", "/repos/evil/app"), None);
    // /repos/acme itself is allowed (prefix match)
    assert_eq!(
        b.inject("scoped", "github", "GET", "/repos/acme"),
        Some("v")
    );
}

#[test]
fn credential_expire_check() {
    let mut b = Broker::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Expired credential
    b.insert(Credential {
        name: "expired".into(),
        value: "v".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: Some(now - 1),
        encrypted_value: None,
    });
    assert_eq!(b.inject("expired", "github", "GET", "/"), None);
    // Unexpired credential (expires_at = None means unbounded)
    b.insert(Credential {
        name: "unbounded".into(),
        value: "v".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    assert_eq!(b.inject("unbounded", "github", "GET", "/"), Some("v"));
    // Future expiry is valid
    b.insert(Credential {
        name: "future".into(),
        value: "v".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: Some(now + 3600),
        encrypted_value: None,
    });
    assert_eq!(b.inject("future", "github", "GET", "/"), Some("v"));
}

#[test]
fn credential_rotate_reencrypts() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "gh-token".into(),
        value: "old-secret".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    // Save with old key
    let dir = std::env::temp_dir().join(format!("tc-broker-rotate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("broker.json");
    let old_key = "0000000000000000000000000000000000000000000000000000000000000000";
    b.set_master_key(old_key).unwrap();
    b.save(&path).unwrap();

    // Load with old key (from env var)
    let prev_key = std::env::var("TOOLCAGE_BROKER_KEY").ok();
    std::env::set_var("TOOLCAGE_BROKER_KEY", old_key);
    let mut b2 = Broker::load(&path).unwrap();
    assert_eq!(
        b2.inject("gh-token", "github", "GET", "/"),
        Some("old-secret")
    );

    // Rotate to new key using the proper rotate() function
    let new_key = "1111111111111111111111111111111111111111111111111111111111111111";
    b2.rotate(&path, new_key).unwrap();
    assert_eq!(
        b2.inject("gh-token", "github", "GET", "/"),
        Some("old-secret")
    );

    // Load with new key (from env var)
    std::env::set_var("TOOLCAGE_BROKER_KEY", new_key);
    let b3 = Broker::load(&path).unwrap();
    assert_eq!(
        b3.inject("gh-token", "github", "GET", "/"),
        Some("old-secret")
    );

    // Restore previous env var
    match prev_key {
        Some(k) => std::env::set_var("TOOLCAGE_BROKER_KEY", k),
        None => std::env::remove_var("TOOLCAGE_BROKER_KEY"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn credential_canary_is_unique() {
    let mut b = Broker::new();
    let c1 = b.plant_canary("test");
    let c2 = b.plant_canary("test");
    assert_ne!(c1, c2, "canary must be unique per call");
    assert!(c1.contains("test"), "canary must contain the name prefix");
}

#[test]
fn broker_empty_save_load_roundtrip() {
    let dir = std::env::temp_dir().join(format!("tc-broker-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("broker.json");

    let mut b = Broker::new();
    b.set_master_key("0000000000000000000000000000000000000000000000000000000000000000")
        .unwrap();
    b.save(&path).unwrap();

    let prev_key = std::env::var("TOOLCAGE_BROKER_KEY").ok();
    std::env::set_var(
        "TOOLCAGE_BROKER_KEY",
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    let b2 = Broker::load(&path).unwrap();
    assert!(
        b2.creds.is_empty(),
        "empty broker should have no credentials"
    );
    assert!(b2.inject("nonexistent", "github", "GET", "/").is_none());
    // Restore previous env var
    match prev_key {
        Some(k) => std::env::set_var("TOOLCAGE_BROKER_KEY", k),
        None => std::env::remove_var("TOOLCAGE_BROKER_KEY"),
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn broker_credential_expiry_boundary() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut b = Broker::new();

    // Expired credential (1 second ago) - should be denied
    b.insert(Credential {
        name: "expired".into(),
        value: "secret".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: Some(now - 1),
        encrypted_value: None,
    });
    assert_eq!(
        b.inject("expired", "github", "GET", "/"),
        None,
        "expired credential should be denied"
    );

    // Expiring exactly now - allowed (now > exp is the check, not >=)
    b.insert(Credential {
        name: "expiring".into(),
        value: "secret".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: Some(now),
        encrypted_value: None,
    });
    assert_eq!(
        b.inject("expiring", "github", "GET", "/"),
        Some("secret"),
        "expiring credential at exactly now is allowed (now > exp check)"
    );

    // Unexpired credential (1 second from now) - should be allowed
    b.insert(Credential {
        name: "unexpired".into(),
        value: "secret".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: Some(now + 1),
        encrypted_value: None,
    });
    assert_eq!(
        b.inject("unexpired", "github", "GET", "/"),
        Some("secret"),
        "unexpired credential should be allowed"
    );
}

#[test]
fn broker_scrub_overlapping_secrets_various_lengths() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "short".into(),
        value: "abc".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    b.insert(Credential {
        name: "longer".into(),
        value: "abcdef".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    b.insert(Credential {
        name: "contained".into(),
        value: "def".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });

    // "abcdef" contains "abc" and "def" - all should be redacted
    let result = b.scrub("secret=abcdef end");
    assert_eq!(result, "secret=[REDACTED] end");

    // Just "abc" should be redacted
    let result = b.scrub("value=abc end");
    assert_eq!(result, "value=[REDACTED] end");

    // Just "def" should be redacted
    let result = b.scrub("value=def end");
    assert_eq!(result, "value=[REDACTED] end");
}

#[test]
fn credential_serde_roundtrip() {
    let cred = Credential {
        name: "gh-token".into(),
        value: "ghp_secret123".into(),
        use_with: "github".into(),
        methods: vec!["POST".into()],
        paths: vec!["/repos/acme/**".into()],
        expires_at: Some(9999999999),
        encrypted_value: None,
    };

    let json = serde_json::to_string(&cred).unwrap();
    let reparsed: Credential = serde_json::from_str(&json).unwrap();
    assert_eq!(reparsed.name, "gh-token");
    assert_eq!(reparsed.value, "ghp_secret123");
    assert_eq!(reparsed.use_with, "github");
    assert_eq!(reparsed.methods, vec!["POST".to_string()]);
    assert_eq!(reparsed.paths, vec!["/repos/acme/**".to_string()]);
    assert_eq!(reparsed.expires_at, Some(9999999999));
    assert_eq!(reparsed.encrypted_value, None);
}

#[test]
fn broker_credential_expires_at_none_means_unlimited() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "never-expire".into(),
        value: "secret".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    // Never-expires credential should always be injectable
    assert_eq!(
        b.inject("never-expire", "github", "GET", "/"),
        Some("secret")
    );
}

#[test]
fn broker_inject_unknown_name_returns_none() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "existing".into(),
        value: "secret".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    assert_eq!(b.inject("nonexistent", "github", "GET", "/"), None);
}

#[test]
fn brk01_path_traversal_and_encoded_bypass_rejected_for_scoped_credentials() {
    let mut b = Broker::new();
    b.insert(Credential {
        name: "scoped".into(),
        value: "secret-val".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec!["/repos/acme/**".into()],
        expires_at: None,
        encrypted_value: None,
    });
    // Clean paths (including query strings) match.
    assert_eq!(
        b.inject("scoped", "github", "GET", "/repos/acme/app"),
        Some("secret-val")
    );
    assert_eq!(
        b.inject("scoped", "github", "GET", "/repos/acme?page=1"),
        Some("secret-val")
    );
    assert_eq!(
        b.inject("scoped", "github", "GET", "/repos/acme/app?page=2"),
        Some("secret-val")
    );

    // Traversal, matrix params, encoded slashes/dots, scheme-relative, fragments rejected.
    for bad in [
        "/repos/acme/../evil",
        "/repos/acme/..;x/evil",
        "/repos/acme/./evil",
        "/repos/acme/.;x/evil",
        "/repos/acme/%2e%2e/evil",
        "/repos/acme/%2E%2E/evil",
        "/repos/acme/%2f../evil",
        "/repos/acme/%5c../evil",
        "//evil.com/repos/acme",
        "/repos/acme\\..\\evil",
        "/repos/acme#frag",
        "/repos/acme/app HTTP/1.1",
        "repos/acme/app",
    ] {
        assert_eq!(
            b.inject("scoped", "github", "GET", bad),
            None,
            "path {bad:?} must be rejected"
        );
    }
}

#[test]
fn brk02_save_and_rotate_use_unique_tmp_and_leave_clean_dir() {
    let dir = std::env::temp_dir().join(format!(
        "tc-brk02-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("broker.json");
    // A pre-existing predictable `.tmp` file must not interfere or be clobbered.
    let decoy = dir.join("broker.json.tmp");
    std::fs::write(&decoy, b"decoy").unwrap();

    let key_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let key_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mut b = Broker::new();
    b.set_master_key(key_a).unwrap();
    b.insert(Credential {
        name: "gh".into(),
        value: "tok".into(),
        use_with: "github".into(),
        methods: vec![],
        paths: vec![],
        expires_at: None,
        encrypted_value: None,
    });
    b.save(&path).unwrap();
    assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");

    b.rotate(&path, key_b).unwrap();
    assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // No leftover `.tmp.<pid>.<nonce>` sibling files.
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("broker.json.tmp."))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn brk03_key_file_rejects_group_or_world_readable_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!(
        "tc-brk03-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("master.key");
    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    std::fs::write(&key_path, format!("{key_hex}\n")).unwrap();

    for bad_mode in [0o644, 0o640, 0o604, 0o660, 0o666] {
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            load_master_key_from_file(&key_path).is_err(),
            "mode {bad_mode:04o} must be rejected"
        );
    }

    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mk = load_master_key_from_file(&key_path).unwrap();
    assert_eq!(mk.as_bytes().len(), MASTER_KEY_LEN);
    let _ = std::fs::remove_dir_all(&dir);
}
