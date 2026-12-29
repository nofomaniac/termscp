//! ## Known hosts
//!
//! Verification of SSH server host keys against OpenSSH `known_hosts` files.
//!
//! The verifier reads, in this order:
//!
//! 1. the user known hosts files (`UserKnownHostsFile` from the SSH configuration, by default
//!    `~/.ssh/known_hosts` and `~/.ssh/known_hosts2`);
//! 2. the global known hosts files (`GlobalKnownHostsFile`, by default
//!    `/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2` on Unix,
//!    `%ProgramData%\ssh\ssh_known_hosts` on Windows);
//! 3. termscp's own `known_hosts` file, in the termscp configuration directory, unless
//!    `UserKnownHostsFile` is `none` (or `/dev/null`): then host keys are not remembered.
//!
//! The OpenSSH files are only read; keys accepted by the user in termscp are written to
//! termscp's file only.
//!
//! Decisions:
//!
//! - known host, matching key: accept;
//! - known host, different key (of the same type or, when only keys of other types are
//!   recorded, of another type) or a revoked key: reject whatever `StrictHostKeyChecking` is,
//!   without any way to bypass the check from the UI;
//! - unknown host: depends on `StrictHostKeyChecking` from the SSH configuration: `yes` rejects,
//!   `no` accepts (with a warning in the log), `accept-new` accepts and stores the key, `ask` (the
//!   default) rejects the connection and leaves an [`UnknownHostKey`] in the [`HostKeyPrompt`], so
//!   that the UI can ask the user and connect again.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit as _, Mac as _};
use remotefs_ssh::{HostKeyDecision, HostKeyTarget, HostKeyVerifier, PublicKeyOrCertificate};
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Certificate, HashAlg, PublicKey};
use sha1::Sha1;
use ssh2_config::{ParseRule, SshConfig};
use wildmatch::WildMatch;

/// Name of termscp's known hosts file, in the configuration directory.
pub const KNOWN_HOSTS_FILE_NAME: &str = "known_hosts";

/// `StrictHostKeyChecking` option of the SSH configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StrictHostKeyChecking {
    /// Never accept unknown hosts.
    Yes,
    /// Ask the user (default).
    #[default]
    Ask,
    /// Accept and store keys of unknown hosts; changed keys are still rejected.
    AcceptNew,
    /// Accept unknown hosts without storing their keys; changed keys are still rejected.
    No,
}

impl StrictHostKeyChecking {
    /// Parse the value of the `StrictHostKeyChecking` option.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" => Some(Self::Yes),
            "ask" => Some(Self::Ask),
            "accept-new" => Some(Self::AcceptNew),
            "no" | "off" | "false" => Some(Self::No),
            _ => None,
        }
    }
}

/// A line of a known hosts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostLine {
    pub path: PathBuf,
    /// Line number, starting from 1.
    pub line: usize,
}

impl fmt::Display for KnownHostLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, line {}", self.path.display(), self.line)
    }
}

/// A key recorded for a host in a known hosts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownKey {
    pub location: KnownHostLine,
    pub algorithm: String,
    pub fingerprint: String,
}

/// Result of the lookup of a host key in the known hosts files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// The key (or the CA which signed the host certificate) is recorded for the host.
    Trusted(KnownHostLine),
    /// No key of this type is recorded for the host; `other_keys` lists the keys of other
    /// types recorded for the host, if any.
    Unknown { other_keys: Vec<KnownKey> },
    /// A different key of the same type is recorded for the host.
    Changed { known: Vec<KnownKey> },
    /// The key is marked as `@revoked`.
    Revoked(KnownHostLine),
    /// The host certificate is signed by a trusted CA, but it is not valid for this host.
    InvalidCertificate(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Marker {
    None,
    CertAuthority,
    Revoked,
}

/// A parsed known hosts entry.
#[derive(Debug)]
struct Entry {
    marker: Marker,
    patterns: String,
    key: PublicKey,
    location: KnownHostLine,
}

impl Entry {
    fn known_key(&self) -> KnownKey {
        KnownKey {
            location: self.location.clone(),
            algorithm: self.key.algorithm().as_str().to_string(),
            fingerprint: self.key.fingerprint(HashAlg::Sha256).to_string(),
        }
    }
}

/// A set of known hosts files.
#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    files: Vec<PathBuf>,
}

impl KnownHosts {
    pub fn new(files: Vec<PathBuf>) -> Self {
        Self { files }
    }

    /// Look up the host key presented by `host`:`port`.
    pub fn check(&self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> HostKeyStatus {
        let name = host_port(host, port);
        let entries: Vec<Entry> = self
            .files
            .iter()
            .flat_map(|path| read_entries(path))
            .filter(|entry| patterns_match(&entry.patterns, &name))
            .collect();
        match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => check_key(&entries, key.key_data()),
            PublicKeyOrCertificate::Certificate(cert) => check_certificate(&entries, host, cert),
        }
    }
}

/// Check a plain public key against the entries matching the host.
fn check_key(entries: &[Entry], key: &KeyData) -> HostKeyStatus {
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.marker == Marker::Revoked && entry.key.key_data() == key)
    {
        return HostKeyStatus::Revoked(entry.location.clone());
    }
    let plain: Vec<&Entry> = entries
        .iter()
        .filter(|entry| entry.marker == Marker::None)
        .collect();
    if let Some(entry) = plain.iter().find(|entry| entry.key.key_data() == key) {
        return HostKeyStatus::Trusted(entry.location.clone());
    }
    let (same_type, other_types): (Vec<&Entry>, Vec<&Entry>) = plain
        .into_iter()
        .partition(|entry| entry.key.algorithm() == key.algorithm());
    if same_type.is_empty() {
        HostKeyStatus::Unknown {
            other_keys: other_types.into_iter().map(Entry::known_key).collect(),
        }
    } else {
        HostKeyStatus::Changed {
            known: same_type.into_iter().map(Entry::known_key).collect(),
        }
    }
}

/// Check a host certificate: trusted if signed by a `@cert-authority` for the host and valid,
/// otherwise the certified public key is looked up as a plain key.
fn check_certificate(entries: &[Entry], host: &str, cert: &Certificate) -> HostKeyStatus {
    if let Some(entry) = entries.iter().find(|entry| {
        entry.marker == Marker::Revoked
            && (entry.key.key_data() == cert.public_key()
                || entry.key.key_data() == cert.signature_key())
    }) {
        return HostKeyStatus::Revoked(entry.location.clone());
    }
    if let Some(ca) = entries.iter().find(|entry| {
        entry.marker == Marker::CertAuthority && entry.key.key_data() == cert.signature_key()
    }) {
        return match validate_host_certificate(cert, host) {
            Ok(()) => HostKeyStatus::Trusted(ca.location.clone()),
            Err(reason) => HostKeyStatus::InvalidCertificate(reason),
        };
    }
    check_key(entries, cert.public_key())
}

/// Validate a host certificate signed by a trusted CA.
fn validate_host_certificate(cert: &Certificate, host: &str) -> Result<(), String> {
    if cert.cert_type() != CertType::Host {
        return Err("the certificate is not a host certificate".to_string());
    }
    if !cert
        .valid_principals()
        .iter()
        .any(|principal| principal.eq_ignore_ascii_case(host))
    {
        return Err(format!("the certificate is not valid for host '{host}'"));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    let ca_fingerprint = cert.signature_key().fingerprint(HashAlg::Sha256);
    cert.validate_at(now, [&ca_fingerprint])
        .map_err(|err| format!("the certificate is not valid: {err}"))
}

/// Name of the host as written in known hosts files: `host` for port 22, `[host]:port` otherwise.
fn host_port(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

/// Match a comma-separated list of host patterns (plain, wildcards, negated or hashed).
fn patterns_match(patterns: &str, name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns.split(',') {
        if let Some(hashed) = pattern.strip_prefix("|1|") {
            matched |= hashed_host_matches(hashed, name);
            continue;
        }
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(pattern) => (true, pattern),
            None => (false, pattern),
        };
        if WildMatch::new(&pattern.to_ascii_lowercase()).matches(name) {
            if negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

/// Match a hashed host name (`|1|salt|hash`, without the `|1|` prefix).
fn hashed_host_matches(hashed: &str, name: &str) -> bool {
    let Some((salt, hash)) = hashed.split_once('|') else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (B64.decode(salt), B64.decode(hash)) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// Read the entries of a known hosts file; a missing or unreadable file has no entries.
fn read_entries(path: &Path) -> Vec<Entry> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                warn!("Could not read known hosts file {}: {err}", path.display());
            }
            return Vec::new();
        }
    };
    let mut reader = BufReader::new(file);
    let mut entries = Vec::new();
    let mut buffer = Vec::new();
    let mut line_number = 0;
    loop {
        buffer.clear();
        match reader.read_until(b'\n', &mut buffer) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                warn!("Could not read known hosts file {}: {err}", path.display());
                break;
            }
        }
        line_number += 1;
        let line = String::from_utf8_lossy(&buffer);
        if let Some((marker, patterns, key)) = parse_line(&line) {
            entries.push(Entry {
                marker,
                patterns: patterns.to_string(),
                key,
                location: KnownHostLine {
                    path: path.to_path_buf(),
                    line: line_number,
                },
            });
        }
    }
    entries
}

/// Parse a known hosts line: `[marker] patterns key-type base64-key [comment]`.
fn parse_line(line: &str) -> Option<(Marker, &str, PublicKey)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let mut patterns = fields.next()?;
    let marker = match patterns {
        "@cert-authority" => Marker::CertAuthority,
        "@revoked" => Marker::Revoked,
        other if other.starts_with('@') => return None,
        _ => Marker::None,
    };
    if marker != Marker::None {
        patterns = fields.next()?;
    }
    let key_type = fields.next()?;
    let key = fields.next()?;
    match PublicKey::from_openssh(&format!("{key_type} {key}")) {
        Ok(key) => Some((marker, patterns, key)),
        Err(err) => {
            debug!("Skipping known hosts entry with unsupported key: {err}");
            None
        }
    }
}

/// Append `key` for `host`:`port` to the known hosts file at `path`.
///
/// The file is created with mode `0600` on Unix.
pub fn learn_host_key(path: &Path, host: &str, port: u16, key: &PublicKey) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = open_private_append(path)?;
    let mut needs_newline = false;
    if file.seek(SeekFrom::End(-1)).is_ok() {
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        needs_newline = last[0] != b'\n';
    }
    let key = PublicKey::from(key.key_data().clone())
        .to_openssh()
        .map_err(io::Error::other)?;
    let mut line = String::new();
    if needs_newline {
        line.push('\n');
    }
    line.push_str(&host_port(host, port));
    line.push(' ');
    line.push_str(&key);
    line.push('\n');
    file.write_all(line.as_bytes())?;
    file.flush()
}

/// Open `path` for appending, creating it readable and writable only by the owner.
fn open_private_append(path: &Path) -> io::Result<File> {
    // NOTE: not `crate::utils::fs_secure::create_private_file`: it truncates, while trusted
    // keys must be appended. Permissions are enforced on every open instead.
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Host key of an unknown host, waiting for the user's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownHostKey {
    /// Host name the key is recorded for.
    pub host: String,
    pub port: u16,
    /// Whether the host is a `ProxyJump` hop.
    pub jump_host: bool,
    /// Key algorithm, e.g. `ssh-ed25519`.
    pub algorithm: String,
    /// SHA256 fingerprint of the key, e.g. `SHA256:...`.
    pub fingerprint: String,
    key: PublicKey,
    file: PathBuf,
}

impl UnknownHostKey {
    /// Name of the host as `host` or `host:port`.
    pub fn address(&self) -> String {
        if self.port == 22 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// termscp's known hosts file, where the key is stored by [`Self::trust`].
    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Store the key in termscp's known hosts file.
    pub fn trust(&self) -> io::Result<()> {
        learn_host_key(&self.file, &self.host, self.port, &self.key)
    }
}

/// Shared slot for the host key of an unknown host, set by the verifier when a connection is
/// rejected because the host is unknown, and taken by the UI to ask the user.
#[derive(Debug, Clone, Default)]
pub struct HostKeyPrompt(Arc<Mutex<Option<UnknownHostKey>>>);

impl HostKeyPrompt {
    /// Take the pending unknown host key, if any.
    pub fn take(&self) -> Option<UnknownHostKey> {
        self.0.lock().ok().and_then(|mut pending| pending.take())
    }

    /// Discard the pending unknown host key, if any.
    pub fn clear(&self) {
        let _ = self.take();
    }

    fn set(&self, unknown: UnknownHostKey) {
        if let Ok(mut pending) = self.0.lock() {
            *pending = Some(unknown);
        }
    }
}

/// Host key policy for a host, from the SSH configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HostPolicy {
    strict: StrictHostKeyChecking,
    /// Known hosts files to read
    files: Vec<PathBuf>,
    /// termscp's known hosts file, if keys can be remembered for the host
    termscp_file: Option<PathBuf>,
}

/// [`HostKeyVerifier`] checking host keys against the known hosts files.
pub struct KnownHostsVerifier {
    ssh_config: Option<SshConfig>,
    home: Option<PathBuf>,
    termscp_file: Option<PathBuf>,
    prompt: HostKeyPrompt,
}

impl KnownHostsVerifier {
    /// Create a verifier.
    ///
    /// - `ssh_config`: path of the SSH configuration file, to read `StrictHostKeyChecking`,
    ///   `UserKnownHostsFile` and `GlobalKnownHostsFile`;
    /// - `termscp_file`: termscp's known hosts file;
    /// - `prompt`: slot where unknown host keys are left for the UI.
    pub fn new(
        ssh_config: Option<&Path>,
        termscp_file: Option<PathBuf>,
        prompt: HostKeyPrompt,
    ) -> Self {
        Self {
            ssh_config: ssh_config.and_then(parse_ssh_config),
            home: dirs::home_dir(),
            termscp_file,
            prompt,
        }
    }

    /// Decide whether to accept `key` presented by `target`.
    fn decide(&self, target: &HostKeyTarget<'_>, key: &PublicKeyOrCertificate) -> HostKeyDecision {
        let policy = self.policy(target);
        let status = KnownHosts::new(policy.files).check(target.host, target.port, key);
        let presented = presented_key(key);
        let name = host_port(target.host, target.port);
        let algorithm = presented.algorithm().as_str().to_string();
        let fingerprint = presented.fingerprint(HashAlg::Sha256).to_string();
        match status {
            HostKeyStatus::Trusted(location) => {
                debug!("Host key of {name} found in {location}");
                HostKeyDecision::Accept
            }
            HostKeyStatus::Revoked(location) => HostKeyDecision::Reject(format!(
                "the {algorithm} host key of {name} ({fingerprint}) is marked as revoked in {location}"
            )),
            HostKeyStatus::InvalidCertificate(reason) => HostKeyDecision::Reject(format!(
                "the host certificate presented by {name} was rejected: {reason}"
            )),
            HostKeyStatus::Changed { known } => HostKeyDecision::Reject(changed_key_message(
                &name,
                &algorithm,
                &fingerprint,
                &known,
            )),
            // The host is known, but with keys of other types only: this is treated like a
            // changed key, whatever the policy, so that it can't be used to bypass the check.
            HostKeyStatus::Unknown { other_keys } if !other_keys.is_empty() => {
                HostKeyDecision::Reject(key_type_mismatch_message(
                    &name,
                    &algorithm,
                    &fingerprint,
                    &other_keys,
                    target,
                ))
            }
            HostKeyStatus::Unknown { .. } => {
                self.decide_unknown(target, policy.strict, policy.termscp_file, presented)
            }
        }
    }

    /// Decide for a host without any recorded key.
    fn decide_unknown(
        &self,
        target: &HostKeyTarget<'_>,
        strict: StrictHostKeyChecking,
        termscp_file: Option<PathBuf>,
        key: PublicKey,
    ) -> HostKeyDecision {
        let name = host_port(target.host, target.port);
        let algorithm = key.algorithm().as_str().to_string();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        match (strict, termscp_file.as_ref()) {
            (StrictHostKeyChecking::No, _) => {
                warn!(
                    "Accepting unknown {algorithm} host key {fingerprint} of {name}: StrictHostKeyChecking is disabled"
                );
                HostKeyDecision::Accept
            }
            (StrictHostKeyChecking::AcceptNew, Some(file)) => {
                match learn_host_key(file, target.host, target.port, &key) {
                    Ok(()) => info!(
                        "Added {algorithm} host key {fingerprint} of {name} to {}",
                        file.display()
                    ),
                    Err(err) => warn!(
                        "Could not add host key of {name} to {}: {err}",
                        file.display()
                    ),
                }
                HostKeyDecision::Accept
            }
            (StrictHostKeyChecking::Yes, _) => HostKeyDecision::Reject(format!(
                "no host key is known for {name} and StrictHostKeyChecking is enabled ({algorithm} key fingerprint is {fingerprint})"
            )),
            (_, None) => HostKeyDecision::Reject(format!(
                "no host key is known for {name} ({algorithm} key fingerprint is {fingerprint}) and termscp can't store it \
                 (UserKnownHostsFile is disabled or termscp has no configuration directory)"
            )),
            (_, Some(file)) => {
                self.prompt.set(UnknownHostKey {
                    host: target.host.to_string(),
                    port: target.port,
                    jump_host: target.jump_host,
                    algorithm: algorithm.clone(),
                    fingerprint: fingerprint.clone(),
                    key,
                    file: file.clone(),
                });
                HostKeyDecision::Reject(format!(
                    "the authenticity of host {name} can't be established ({algorithm} key fingerprint is {fingerprint})"
                ))
            }
        }
    }

    /// Resolve the policy for `target` from the SSH configuration.
    fn policy(&self, target: &HostKeyTarget<'_>) -> HostPolicy {
        let params = self
            .ssh_config
            .as_ref()
            .map(|config| config.query(target.config_host));
        let option = |name: &str| -> Option<Vec<String>> {
            params.as_ref().and_then(|params| {
                params
                    .unsupported_fields
                    .get(name)
                    .or_else(|| params.ignored_fields.get(name))
                    .cloned()
            })
        };
        let strict = option("stricthostkeychecking")
            .and_then(|args| {
                args.first()
                    .and_then(|arg| StrictHostKeyChecking::parse(arg))
            })
            .unwrap_or_default();
        let user_files_option = option("userknownhostsfile");
        // `UserKnownHostsFile none` (or /dev/null) means that the user doesn't want host keys
        // to be remembered: termscp's own file is then neither read nor written.
        let remember_keys = !user_files_option
            .as_deref()
            .is_some_and(user_known_hosts_disabled);
        let user_files = match user_files_option {
            Some(args) => self.expand_files(&args, target),
            None => self
                .home
                .as_ref()
                .map(|home| {
                    vec![
                        home.join(".ssh").join("known_hosts"),
                        home.join(".ssh").join("known_hosts2"),
                    ]
                })
                .unwrap_or_default(),
        };
        let global_files = match option("globalknownhostsfile") {
            Some(args) => self.expand_files(&args, target),
            None => default_global_files(),
        };
        let termscp_file = self.termscp_file.clone().filter(|_| remember_keys);
        let mut files = user_files;
        files.extend(global_files);
        files.extend(termscp_file.clone());
        HostPolicy {
            strict,
            files,
            termscp_file,
        }
    }

    /// Expand the arguments of `UserKnownHostsFile` / `GlobalKnownHostsFile`.
    fn expand_files(&self, args: &[String], target: &HostKeyTarget<'_>) -> Vec<PathBuf> {
        if args.len() == 1 && args[0].eq_ignore_ascii_case("none") {
            return Vec::new();
        }
        args.iter()
            .flat_map(|arg| arg.split_whitespace())
            .filter_map(|arg| expand_path(arg, self.home.as_deref(), target))
            .collect()
    }
}

impl HostKeyVerifier for KnownHostsVerifier {
    fn verify(&self, target: &HostKeyTarget<'_>, key: &PublicKeyOrCertificate) -> HostKeyDecision {
        self.decide(target, key)
    }
}

/// The public key presented by the server (the certified key for certificates).
fn presented_key(key: &PublicKeyOrCertificate) -> PublicKey {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => PublicKey::from(key.key_data().clone()),
        PublicKeyOrCertificate::Certificate(cert) => PublicKey::from(cert.public_key().clone()),
    }
}

fn changed_key_message(
    name: &str,
    algorithm: &str,
    fingerprint: &str,
    known: &[KnownKey],
) -> String {
    let recorded = known
        .iter()
        .map(|key| format!("{} in {}", key.fingerprint, key.location))
        .collect::<Vec<String>>()
        .join("; ");
    let lines = known
        .iter()
        .map(|key| key.location.to_string())
        .collect::<Vec<String>>()
        .join("; ");
    format!(
        "WARNING: the host key of {name} has changed! The server presented the {algorithm} key {fingerprint}, \
         but the recorded key is {recorded}. Someone could be intercepting the connection \
         (man-in-the-middle attack), or the host key has been replaced. The connection was aborted. \
         If you are sure the new key is legitimate, remove the old key ({lines}) and connect again."
    )
}

/// Message for a host known only with keys of other types than the presented one.
fn key_type_mismatch_message(
    name: &str,
    algorithm: &str,
    fingerprint: &str,
    known: &[KnownKey],
    target: &HostKeyTarget<'_>,
) -> String {
    let recorded = known
        .iter()
        .map(|key| format!("{} {} in {}", key.algorithm, key.fingerprint, key.location))
        .collect::<Vec<String>>()
        .join("; ");
    format!(
        "WARNING: the server {name} presented a {algorithm} host key ({fingerprint}), but only keys of other \
         types are recorded for this host: {recorded}. Someone could be intercepting the connection \
         (man-in-the-middle attack), or the server negotiated a host key type which is not recorded. \
         The connection was aborted. If you trust the server, verify the {algorithm} fingerprint with \
         the server administrator, then add the key to your known_hosts (for example with \
         `ssh-keyscan -p {port} {host}`) and connect again.",
        port = target.port,
        host = target.host,
    )
}

/// Whether the arguments of `UserKnownHostsFile` disable the user known hosts files.
fn user_known_hosts_disabled(args: &[String]) -> bool {
    let mut paths = args
        .iter()
        .flat_map(|arg| arg.split_whitespace())
        .peekable();
    paths.peek().is_some()
        && paths.all(|path| {
            let path = path.trim_matches('"');
            path.eq_ignore_ascii_case("none")
                || path == "/dev/null"
                || path.eq_ignore_ascii_case("nul")
        })
}

#[cfg(unix)]
fn default_global_files() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/etc/ssh/ssh_known_hosts"),
        PathBuf::from("/etc/ssh/ssh_known_hosts2"),
    ]
}

#[cfg(windows)]
fn default_global_files() -> Vec<PathBuf> {
    // OpenSSH for Windows: %ProgramData%\ssh\ssh_known_hosts
    std::env::var_os("PROGRAMDATA")
        .map(|dir| {
            let dir = PathBuf::from(dir).join("ssh");
            vec![dir.join("ssh_known_hosts"), dir.join("ssh_known_hosts2")]
        })
        .unwrap_or_default()
}

#[cfg(not(any(unix, windows)))]
fn default_global_files() -> Vec<PathBuf> {
    Vec::new()
}

/// Expand `~` and the `%d`, `%u`, `%h`, `%p`, `%%` tokens of a known hosts file path.
fn expand_path(raw: &str, home: Option<&Path>, target: &HostKeyTarget<'_>) -> Option<PathBuf> {
    let raw = raw.trim_matches('"');
    let mut expanded = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            expanded.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => expanded.push('%'),
            Some('d') => expanded.push_str(&home?.to_string_lossy()),
            Some('u') => expanded.push_str(&whoami::username().ok()?),
            Some('h') => expanded.push_str(target.host),
            Some('p') => expanded.push_str(&target.port.to_string()),
            Some(other) => {
                warn!("Unsupported token %{other} in known hosts file path '{raw}'");
                return None;
            }
            None => expanded.push('%'),
        }
    }
    if expanded == "~" {
        return home.map(Path::to_path_buf);
    }
    if let Some(rest) = expanded
        .strip_prefix("~/")
        .or_else(|| expanded.strip_prefix("~\\"))
    {
        return home.map(|home| home.join(rest));
    }
    Some(PathBuf::from(expanded))
}

/// Parse the SSH configuration keeping the options unsupported by `ssh2-config`.
fn parse_ssh_config(path: &Path) -> Option<SshConfig> {
    let file = File::open(path)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                debug!("SSH configuration {} not found", path.display());
            } else {
                warn!("Could not open SSH configuration {}: {err}", path.display());
            }
        })
        .ok()?;
    SshConfig::default()
        .parse(
            &mut BufReader::new(file),
            ParseRule::ALLOW_UNKNOWN_FIELDS | ParseRule::ALLOW_UNSUPPORTED_FIELDS,
        )
        .map_err(|err| {
            warn!(
                "Could not parse SSH configuration {}: {err}",
                path.display()
            )
        })
        .ok()
}

#[cfg(test)]
mod tests {

    use pretty_assertions::assert_eq;
    use russh::keys::PrivateKey;
    use tempfile::TempDir;

    use super::*;

    const ED25519_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const ED25519_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G1sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X";
    const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDErJhQxEI0+VvhlXVUyh+vMCm7aXfCA/g633AG8ezD/5EylwchtAr2JCoBWnxn4zV8nI9dMqOgm0jO4IsXpKOjQojv+0VOH7I+cDlBg0tk4hFlvyyS6YviDAfDDln3jYUM+5QNDfQLaZlH2WvcJ3mkDxLVlI9MBX1BAeSmChLxwAvxALp2ncImNQLzDO9eHcig3dtMrEKkzXQowRW5Y7eUzg2+vvVq4H2DOjWwUndvB5sJkhEfTUVE7ID8ZdGJo60kUb/02dZYj+IbkAnMCsqktk0cg/4XFX82hEfRYFeb1arkysFisPU1DOb6QielL/axeTebVplaouYcXY0pFdJt";

    /// Certificate authority used to sign the test host certificates (OpenSSH test key).
    const CA_PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDJ56wnEEIs+S6Q3HSkOG9CL52gyGhiks7nIpjnC7J2oQAAAJC5vJ0Eubyd
BAAAAAtzc2gtZWQyNTUxOQAAACDJ56wnEEIs+S6Q3HSkOG9CL52gyGhiks7nIpjnC7J2oQ
AAAECQinML6DJh4UnRw9JnmYxid2/uokrMij8QHexNdWbGbMnnrCcQQiz5LpDcdKQ4b0Iv
naDIaGKSzucimOcLsnahAAAADXJlbW90ZWZzLXRlc3Q=
-----END OPENSSH PRIVATE KEY-----";

    fn key(openssh: &str) -> PublicKeyOrCertificate {
        PublicKeyOrCertificate::from(PublicKey::from_openssh(openssh).unwrap())
    }

    fn fingerprint(openssh: &str) -> String {
        PublicKey::from_openssh(openssh)
            .unwrap()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }

    fn write_file(dir: &TempDir, name: &str, content: &str) -> PathBuf {
        let path = dir.path().join(name);
        let mut file = File::create(&path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
        path
    }

    /// Hash `name` like `ssh-keygen -H` with the given salt.
    fn hashed(name: &str, salt: &[u8]) -> String {
        let mut mac = Hmac::<Sha1>::new_from_slice(salt).unwrap();
        mac.update(name.as_bytes());
        format!(
            "|1|{}|{}",
            B64.encode(salt),
            B64.encode(mac.finalize().into_bytes())
        )
    }

    fn target<'a>(host: &'a str, port: u16) -> HostKeyTarget<'a> {
        HostKeyTarget::new(host, host, port, false)
    }

    struct Fixture {
        dir: TempDir,
        prompt: HostKeyPrompt,
        termscp_file: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let termscp_file = dir.path().join("termscp").join(KNOWN_HOSTS_FILE_NAME);
            Self {
                dir,
                prompt: HostKeyPrompt::default(),
                termscp_file,
            }
        }

        /// Verifier with `known_hosts` as user file and an optional SSH configuration.
        fn verifier(&self, known_hosts: &str, ssh_config: Option<&str>) -> KnownHostsVerifier {
            let known_hosts = write_file(&self.dir, "known_hosts", known_hosts);
            let config = format!(
                "{}\nHost *\n    UserKnownHostsFile {}\n    GlobalKnownHostsFile none\n",
                ssh_config.unwrap_or_default(),
                known_hosts.display()
            );
            let config = write_file(&self.dir, "ssh_config", &config);
            KnownHostsVerifier {
                ssh_config: parse_ssh_config(&config),
                home: Some(self.dir.path().to_path_buf()),
                termscp_file: Some(self.termscp_file.clone()),
                prompt: self.prompt.clone(),
            }
        }
    }

    #[test]
    fn should_accept_known_host() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(&format!("example.com {ED25519_A}\n"), None);
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert!(fixture.prompt.take().is_none());
    }

    #[test]
    fn should_match_host_case_insensitively_and_in_lists() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("# comment\n\nother.org,Example.COM,10.0.0.1 {ED25519_A} comment\n"),
            None,
        );
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert_eq!(
            verifier.verify(&target("10.0.0.1", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
    }

    #[test]
    fn should_reject_and_prompt_for_unknown_host() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(&format!("other.org {ED25519_A}\n"), None);
        let HostKeyDecision::Reject(reason) =
            verifier.verify(&target("example.com", 22), &key(ED25519_A))
        else {
            panic!("unknown host must be rejected");
        };
        assert!(reason.contains(&fingerprint(ED25519_A)), "{reason}");
        let unknown = fixture.prompt.take().expect("unknown host key expected");
        assert_eq!(unknown.host, "example.com");
        assert_eq!(unknown.port, 22);
        assert_eq!(unknown.algorithm, "ssh-ed25519");
        assert_eq!(unknown.fingerprint, fingerprint(ED25519_A));
        assert!(unknown.fingerprint.starts_with("SHA256:"));
        assert!(!unknown.jump_host);
        assert_eq!(unknown.address(), "example.com");
    }

    #[test]
    fn should_trust_unknown_host_after_user_acceptance() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier("", None);
        assert!(matches!(
            verifier.verify(&target("example.com", 2222), &key(ED25519_A)),
            HostKeyDecision::Reject(_)
        ));
        let unknown = fixture.prompt.take().unwrap();
        assert_eq!(unknown.address(), "example.com:2222");
        unknown.trust().unwrap();

        let content = std::fs::read_to_string(&fixture.termscp_file).unwrap();
        assert_eq!(content, format!("[example.com]:2222 {ED25519_A}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&fixture.termscp_file)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Now the host is known
        assert_eq!(
            verifier.verify(&target("example.com", 2222), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        // but not on the default port
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(_)
        ));
    }

    #[test]
    fn should_reject_changed_key_without_prompt() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("# first line\nexample.com {ED25519_B}\n"),
            Some("Host example.com\n    StrictHostKeyChecking no\n"),
        );
        let HostKeyDecision::Reject(reason) =
            verifier.verify(&target("example.com", 22), &key(ED25519_A))
        else {
            panic!("changed key must be rejected");
        };
        assert!(reason.contains("has changed"), "{reason}");
        assert!(reason.contains(&fingerprint(ED25519_A)), "{reason}");
        assert!(reason.contains(&fingerprint(ED25519_B)), "{reason}");
        assert!(reason.contains("line 2"), "{reason}");
        assert!(
            reason.contains(&fixture.dir.path().join("known_hosts").display().to_string()),
            "{reason}"
        );
        assert!(fixture.prompt.take().is_none());
    }

    #[test]
    fn should_reject_changed_key_in_termscp_file() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier("", None);
        learn_host_key(
            &fixture.termscp_file,
            "example.com",
            22,
            &PublicKey::from_openssh(ED25519_B).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("has changed")
        ));
        assert!(fixture.prompt.take().is_none());
    }

    #[test]
    fn should_match_hashed_entries() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!(
                "{} {ED25519_A}\n{} {ED25519_B}\n",
                hashed("example.com", b"0123456789abcdefghij"),
                hashed("[example.com]:2222", b"salt-for-port-2222!!")
            ),
            None,
        );
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert_eq!(
            verifier.verify(&target("example.com", 2222), &key(ED25519_B)),
            HostKeyDecision::Accept
        );
        // hashed entry with a different key: changed
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_B)),
            HostKeyDecision::Reject(reason) if reason.contains("has changed")
        ));
        // other host: unknown
        assert!(matches!(
            verifier.verify(&target("example.org", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("can't be established")
        ));
    }

    #[test]
    fn should_match_custom_port_entries() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(&format!("[example.com]:2222 {ED25519_A}\n"), None);
        assert_eq!(
            verifier.verify(&target("example.com", 2222), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        // The entry for port 2222 does not apply to port 22
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("can't be established")
        ));
        assert!(fixture.prompt.take().is_some());
    }

    #[test]
    fn should_match_wildcards_and_negations() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("*.example.com,!bad.example.com {ED25519_A}\n"),
            None,
        );
        assert_eq!(
            verifier.verify(&target("www.example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert!(matches!(
            verifier.verify(&target("bad.example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(_)
        ));
    }

    #[test]
    fn should_reject_unknown_host_with_strict_host_key_checking_yes() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            "",
            Some("Host example.com\n    StrictHostKeyChecking yes\n"),
        );
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("StrictHostKeyChecking")
        ));
        assert!(fixture.prompt.take().is_none());
        // other hosts use the default policy (ask)
        assert!(matches!(
            verifier.verify(&target("example.org", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(_)
        ));
        assert!(fixture.prompt.take().is_some());
    }

    #[test]
    fn should_accept_unknown_host_with_strict_host_key_checking_no() {
        let fixture = Fixture::new();
        let verifier =
            fixture.verifier("", Some("Host example.com\n    StrictHostKeyChecking no\n"));
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert!(fixture.prompt.take().is_none());
        // the key is not stored
        assert!(!fixture.termscp_file.exists());
    }

    #[test]
    fn should_store_unknown_host_with_strict_host_key_checking_accept_new() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            "",
            Some("Host example.com\n    StrictHostKeyChecking accept-new\n"),
        );
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert_eq!(
            std::fs::read_to_string(&fixture.termscp_file).unwrap(),
            format!("example.com {ED25519_A}\n")
        );
        // a changed key is still rejected
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_B)),
            HostKeyDecision::Reject(reason) if reason.contains("has changed")
        ));
    }

    #[test]
    fn should_use_config_host_for_policy_lookup() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            "",
            Some("Host myalias\n    HostName 192.0.2.1\n    StrictHostKeyChecking yes\n"),
        );
        let target = HostKeyTarget::new("192.0.2.1", "myalias", 22, true);
        assert!(matches!(
            verifier.verify(&target, &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("StrictHostKeyChecking")
        ));
    }

    #[test]
    fn should_reject_key_of_another_type_whatever_the_policy() {
        for policy in [
            None,
            Some("ask"),
            Some("yes"),
            Some("no"),
            Some("accept-new"),
        ] {
            let fixture = Fixture::new();
            let config = policy
                .map(|policy| format!("Host example.com\n    StrictHostKeyChecking {policy}\n"));
            let verifier = fixture.verifier(
                &format!("# rsa key\nexample.com {RSA}\n"),
                config.as_deref(),
            );
            let HostKeyDecision::Reject(reason) =
                verifier.verify(&target("example.com", 22), &key(ED25519_A))
            else {
                panic!("a key of another type must be rejected ({policy:?})");
            };
            assert!(reason.contains("only keys of other types"), "{reason}");
            assert!(reason.contains("ssh-ed25519"), "{reason}");
            assert!(reason.contains(&fingerprint(ED25519_A)), "{reason}");
            assert!(reason.contains(&fingerprint(RSA)), "{reason}");
            assert!(reason.contains("line 2"), "{reason}");
            assert!(reason.contains("ssh-keyscan -p 22 example.com"), "{reason}");
            // no way to trust it from the UI, nothing stored
            assert!(fixture.prompt.take().is_none(), "{policy:?}");
            assert!(!fixture.termscp_file.exists(), "{policy:?}");
        }
    }

    #[test]
    fn should_reject_changed_key_with_strict_host_key_checking_no_and_accept_new() {
        for policy in ["no", "accept-new"] {
            let fixture = Fixture::new();
            let verifier = fixture.verifier(
                &format!("example.com {ED25519_B}\n"),
                Some(&format!(
                    "Host example.com\n    StrictHostKeyChecking {policy}\n"
                )),
            );
            assert!(matches!(
                verifier.verify(&target("example.com", 22), &key(ED25519_A)),
                HostKeyDecision::Reject(reason) if reason.contains("has changed")
            ));
            assert!(fixture.prompt.take().is_none());
            assert!(!fixture.termscp_file.exists());
        }
    }

    #[test]
    fn should_not_remember_keys_when_user_known_hosts_file_is_none() {
        for value in ["none", "/dev/null"] {
            let fixture = Fixture::new();
            // a key previously trusted in termscp's file is ignored
            learn_host_key(
                &fixture.termscp_file,
                "example.com",
                22,
                &PublicKey::from_openssh(ED25519_A).unwrap(),
            )
            .unwrap();
            let verifier = fixture.verifier(
                "",
                Some(&format!(
                    "Host example.com\n    UserKnownHostsFile {value}\n"
                )),
            );
            assert!(matches!(
                verifier.verify(&target("example.com", 22), &key(ED25519_A)),
                HostKeyDecision::Reject(reason) if reason.contains("can't store it")
            ));
            assert!(fixture.prompt.take().is_none());
        }
        // with StrictHostKeyChecking no, the host is accepted and nothing is stored
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            "",
            Some(
                "Host example.com\n    UserKnownHostsFile /dev/null\n    StrictHostKeyChecking no\n",
            ),
        );
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        assert!(!fixture.termscp_file.exists());
    }

    #[test]
    fn should_detect_disabled_user_known_hosts_files() {
        let args = |values: &[&str]| values.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(user_known_hosts_disabled(&args(&["none"])));
        assert!(user_known_hosts_disabled(&args(&["/dev/null"])));
        assert!(user_known_hosts_disabled(&args(&["NUL"])));
        assert!(!user_known_hosts_disabled(&args(&["~/.ssh/known_hosts"])));
        assert!(!user_known_hosts_disabled(&args(&[
            "/dev/null",
            "~/.ssh/kh"
        ])));
        assert!(!user_known_hosts_disabled(&args(&[])));
    }

    #[test]
    fn should_reject_revoked_key() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("example.com {ED25519_A}\n@revoked * {ED25519_A}\n"),
            None,
        );
        assert!(matches!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("revoked")
        ));
    }

    #[test]
    fn should_skip_malformed_lines() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("garbage\nexample.com ssh-ed25519 not-base64\n@unknown x {ED25519_B}\nexample.com {ED25519_A}\n"),
            None,
        );
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
    }

    #[test]
    fn should_read_default_user_known_hosts_files() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join(".ssh")).unwrap();
        write_file(
            &dir,
            ".ssh/known_hosts2",
            &format!("example.com {ED25519_A}\n"),
        );
        let verifier = KnownHostsVerifier {
            ssh_config: None,
            home: Some(dir.path().to_path_buf()),
            termscp_file: None,
            prompt: HostKeyPrompt::default(),
        };
        assert_eq!(
            verifier.verify(&target("example.com", 22), &key(ED25519_A)),
            HostKeyDecision::Accept
        );
        // without termscp file the unknown key cannot be trusted from the UI
        assert!(matches!(
            verifier.verify(&target("example.org", 22), &key(ED25519_A)),
            HostKeyDecision::Reject(reason) if reason.contains("can't store it")
        ));
        assert!(verifier.prompt.take().is_none());
    }

    #[test]
    fn should_append_newline_when_learning_key() {
        let dir = TempDir::new().unwrap();
        let path = write_file(&dir, "known_hosts", &format!("other.org {ED25519_B}"));
        learn_host_key(
            &path,
            "Example.com",
            22,
            &PublicKey::from_openssh(ED25519_A).unwrap(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("other.org {ED25519_B}\nexample.com {ED25519_A}\n")
        );
    }

    #[test]
    fn should_expand_known_hosts_paths() {
        let home = Path::new("/home/test");
        let target = HostKeyTarget::new("example.com", "alias", 2222, false);
        assert_eq!(
            expand_path("~/.ssh/known_hosts", Some(home), &target),
            Some(PathBuf::from("/home/test/.ssh/known_hosts"))
        );
        assert_eq!(
            expand_path("%d/kh-%h-%p%%", Some(home), &target),
            Some(PathBuf::from("/home/test/kh-example.com-2222%"))
        );
        assert_eq!(expand_path("/x/%C", Some(home), &target), None);
    }

    #[test]
    fn should_parse_strict_host_key_checking() {
        assert_eq!(
            StrictHostKeyChecking::parse("Yes"),
            Some(StrictHostKeyChecking::Yes)
        );
        assert_eq!(
            StrictHostKeyChecking::parse("ask"),
            Some(StrictHostKeyChecking::Ask)
        );
        assert_eq!(
            StrictHostKeyChecking::parse("accept-new"),
            Some(StrictHostKeyChecking::AcceptNew)
        );
        assert_eq!(
            StrictHostKeyChecking::parse("off"),
            Some(StrictHostKeyChecking::No)
        );
        assert_eq!(StrictHostKeyChecking::parse("maybe"), None);
    }

    /// Sign a host certificate for `principals` with the test CA.
    fn host_certificate(cert_type: CertType, principals: &[&str]) -> Certificate {
        use russh::keys::ssh_key::certificate::Builder;

        let ca = PrivateKey::from_openssh(CA_PRIVATE_KEY).unwrap();
        let host_key = PublicKey::from_openssh(ED25519_A).unwrap();
        let mut builder = Builder::new(
            [0u8; 16],
            host_key.key_data().clone(),
            0,
            u64::from(u32::MAX) * 2,
        )
        .unwrap();
        builder.cert_type(cert_type).unwrap();
        for principal in principals {
            builder.valid_principal(*principal).unwrap();
        }
        builder.sign(&ca).unwrap()
    }

    fn ca_public_key() -> String {
        PrivateKey::from_openssh(CA_PRIVATE_KEY)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap()
    }

    #[test]
    fn should_accept_host_certificate_signed_by_trusted_ca() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("@cert-authority *.example.com {}\n", ca_public_key()),
            None,
        );
        let cert = PublicKeyOrCertificate::Certificate(host_certificate(
            CertType::Host,
            &["www.example.com"],
        ));
        assert_eq!(
            verifier.verify(&target("www.example.com", 22), &cert),
            HostKeyDecision::Accept
        );
    }

    #[test]
    fn should_reject_invalid_host_certificate() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(
            &format!("@cert-authority *.example.com {}\n", ca_public_key()),
            None,
        );
        // wrong principal
        let cert = PublicKeyOrCertificate::Certificate(host_certificate(
            CertType::Host,
            &["other.example.com"],
        ));
        assert!(matches!(
            verifier.verify(&target("www.example.com", 22), &cert),
            HostKeyDecision::Reject(reason) if reason.contains("not valid for host")
        ));
        // user certificate
        let cert = PublicKeyOrCertificate::Certificate(host_certificate(
            CertType::User,
            &["www.example.com"],
        ));
        assert!(matches!(
            verifier.verify(&target("www.example.com", 22), &cert),
            HostKeyDecision::Reject(reason) if reason.contains("not a host certificate")
        ));
        assert!(fixture.prompt.take().is_none());
    }

    #[test]
    fn should_check_certified_key_when_ca_is_unknown() {
        let fixture = Fixture::new();
        let verifier = fixture.verifier(&format!("www.example.com {ED25519_A}\n"), None);
        let cert = PublicKeyOrCertificate::Certificate(host_certificate(
            CertType::Host,
            &["www.example.com"],
        ));
        assert_eq!(
            verifier.verify(&target("www.example.com", 22), &cert),
            HostKeyDecision::Accept
        );
    }

    #[test]
    fn should_take_prompt_once() {
        let prompt = HostKeyPrompt::default();
        assert!(prompt.take().is_none());
        prompt.set(UnknownHostKey {
            host: "example.com".to_string(),
            port: 22,
            jump_host: false,
            algorithm: "ssh-ed25519".to_string(),
            fingerprint: fingerprint(ED25519_A),
            key: PublicKey::from_openssh(ED25519_A).unwrap(),
            file: PathBuf::from("/tmp/known_hosts"),
        });
        let shared = prompt.clone();
        assert!(shared.take().is_some());
        assert!(prompt.take().is_none());
        prompt.clear();
    }
}
