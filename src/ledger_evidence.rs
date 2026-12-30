//! Detached signatures for build receipts and signed ledger heads.
//!
//! The site supplies the expected scope and both trust pins separately.
//! OpenSSL handles the private key and all ML-DSA operations. The receipt or
//! signed head remains byte-for-byte readable by existing consumers.

use crate::ledger;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CONTEXT: &str = "context-string:eb-stack/ledger-evidence/v1";
const ALGORITHM: &str = "ML-DSA-65";
const FORMAT: &str = "eb-stack/evidence/1";
const SIGNATURE_LEN: usize = 3309;
const MAX_INPUT: u64 = 8 * 1024 * 1024;
const MAX_KEY: u64 = 64 * 1024;

// RFC 9881, sections 2 and 5. DER SubjectPublicKeyInfo, OID
// 2.16.840.1.101.3.4.3.18, absent parameters and 1952 public key bytes.
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// A request to sign evidence using the owner-only key supplied by the operator.
#[derive(clap::Args, Debug)]
pub struct Sign {
    /// Input, expected scope and destination of the detached signature.
    #[command(flatten)]
    pub evidence: Evidence,
    /// Owner-only ML-DSA-65 PEM file, or - for a private pipe on standard input.
    #[arg(long)]
    pub key: PathBuf,
}

/// Input and independent trust pins for one receipt or log head.
#[derive(clap::Args, Debug)]
pub struct Evidence {
    /// Canonical receipt before the ledger assigns an index and id.
    #[arg(long, required_unless_present = "head", conflicts_with = "head")]
    pub(crate) receipt: Option<PathBuf>,
    /// Signed Ed25519 head to countersign or verify.
    #[arg(long, requires_all = ["log", "ledger_key"])]
    pub(crate) head: Option<PathBuf>,
    /// Complete JSON Lines log under the head.
    #[arg(long, requires = "head")]
    pub(crate) log: Option<PathBuf>,
    /// Pinned Ed25519 publisher key, required for a head.
    #[arg(long, requires = "head")]
    pub(crate) ledger_key: Option<PathBuf>,
    /// Trusted site name, independent of the supplied document.
    #[arg(long)]
    pub(crate) origin: String,
    /// Release identifier recorded in the stack field.
    #[arg(long)]
    pub(crate) tree: String,
    /// Pinned ML-DSA-65 public key for this site and role, in PEM.
    #[arg(long)]
    pub(crate) public_key: PathBuf,
    /// Detached JSON envelope. Signing requires a new file.
    #[arg(long)]
    pub(crate) signature: PathBuf,
    /// Absolute path to a trusted OpenSSL 3.5 or newer executable.
    #[arg(long, default_value = "/usr/bin/openssl")]
    pub(crate) openssl: PathBuf,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    schema: String,
    algorithm: String,
    role: String,
    origin: String,
    tree: String,
    key_sha256: String,
    payload_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    binding: Binding,
    signature: String,
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = input.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "expected a bounded regular file"
    );
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == metadata.len(),
        "input changed size while reading"
    );
    Ok(bytes)
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && rfc9162::from_hex(text).is_some() && text == text.to_ascii_lowercase()
}

/// A staged rollback names a completed exchange and reverses its module
/// hashes. The publisher checks the link to that exact ledger entry.
fn check_rollback(value: &Value) -> Result<()> {
    fn only(object: &Value, keys: &[&str]) -> bool {
        object
            .as_object()
            .is_some_and(|v| v.len() == keys.len() && keys.iter().all(|k| v.contains_key(*k)))
    }
    let build = &value["build"];
    let run = build["run_id"]
        .as_str()
        .context("missing rollback run id")?;
    check_scope(run)?;
    let rel = build["module_file"]
        .as_str()
        .context("missing rollback module file")?;
    let file = &value["modulefile"];
    let path = file["path"]
        .as_str()
        .context("missing rollback module path")?;
    let module = value["module"].as_str().context("missing module")?;
    ensure!(
        build["tool"] == "eb-staged-rebuild"
            && matches!(value["stage"].as_str(), Some("started" | "finished"))
            && value["corrects"].as_str().is_some_and(is_digest)
            && value["reason"] == format!("run {run} was rolled back")
            && only(
                value,
                &[
                    "action",
                    "actor",
                    "build",
                    "corrects",
                    "location",
                    "module",
                    "modulefile",
                    "reason",
                    "stack",
                    "stage",
                    "target",
                    "ts"
                ]
            )
            && only(build, &["event_id", "tool", "module_file", "run_id"])
            && only(file, &["path", "previous_sha256", "sha256"]),
        "expected a staged rollback of a completed record"
    );
    ensure!(
        rel.split('/').all(|p| !matches!(p, "" | "." | ".."))
            && Path::new(path).is_absolute()
            && !path.split('/').any(|p| matches!(p, "." | ".."))
            && Path::new(path).ends_with(rel)
            && Path::new(rel.strip_suffix(".lua").unwrap_or(rel)).ends_with(module)
            && file["previous_sha256"].as_str().is_some_and(is_digest)
            && file
                .get("sha256")
                .is_some_and(|hash| hash.is_null() || hash.as_str().is_some_and(is_digest)),
        "invalid rollback module identity"
    );
    Ok(())
}

fn receipt(path: &Path, tree: &str) -> Result<Vec<u8>> {
    let raw = read(path, MAX_INPUT)?;
    let value: Value = serde_json::from_slice(&raw)?;
    let record = value.as_object().context("receipt must be an object")?;
    ledger::check_fields(record)?;
    ensure!(record["stack"] == tree, "receipt belongs to another tree");
    ensure!(
        ["id", "index", "sig"]
            .iter()
            .all(|key| !record.contains_key(*key)),
        "expected a receipt before ledger indexing"
    );
    match record["action"].as_str() {
        Some("install" | "rebuild-inplace" | "rebuild-bump") => (),
        Some("correction") => check_rollback(&value)?,
        _ => bail!("receipt must describe a build or its staged rollback"),
    }
    let id = value
        .pointer("/build/event_id")
        .and_then(Value::as_str)
        .context("missing build.event_id")?;
    ensure!(is_digest(id), "invalid build.event_id");
    ensure!(
        raw == (ledger::canonical(&value)? + "\n").as_bytes(),
        "expected one canonical receipt and a final line feed"
    );
    Ok(raw)
}

fn head(path: &Path, log: &Path, key: &Path, tree: &str) -> Result<Vec<u8>> {
    let raw = read(path, MAX_KEY)?;
    let signed: ledger::SignedHead = serde_json::from_slice(&raw)?;
    ensure!(
        serde_json::to_value(&signed)? == serde_json::from_slice::<Value>(&raw)?,
        "unexpected head fields"
    );
    signed.check(&ledger::read_public_key(key)?)?;
    let entries = ledger::read_log(log)?;
    ensure!(
        signed.size == entries.len() && signed.extends(&entries),
        "head does not cover this complete log"
    );
    ensure!(
        entries.iter().all(|e| e.record["stack"] == tree),
        "log contains another tree"
    );
    Ok(raw)
}

fn check_scope(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 255
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid evidence scope"
    );
    Ok(())
}

fn fingerprint(bytes: &[u8]) -> String {
    rfc9162::hex(&Sha256::digest(bytes))
}

fn signature_bytes(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.len() == 2 * SIGNATURE_LEN
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid signature encoding"
    );
    (0..text.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&text[n..n + 2], 16).context("invalid signature byte"))
        .collect()
}

fn write_new(path: &Path, envelope: &Envelope) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut tmp, envelope)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .context("publish detached signature without replacing a file")?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn provider(path: &Path) -> Command {
    let mut command = Command::new(path);
    command.env_clear().stdin(Stdio::null());
    command
}

fn public_der(openssl: &Path, pin: &Path) -> Result<Vec<u8>> {
    let key = provider(openssl)
        .args(["pkey", "-pubin", "-in"])
        .arg(pin)
        .args(["-outform", "DER"])
        .output()
        .context("read public key with OpenSSL")?;
    ensure!(
        key.status.success()
            && key.stdout.len() == SPKI_PREFIX.len() + 1952
            && key.stdout.starts_with(SPKI_PREFIX),
        "expected an ML-DSA-65 public key"
    );
    Ok(key.stdout)
}

fn sign(openssl: &Path, message: &Path, key: &Path) -> Result<Vec<u8>> {
    let pipe = key == Path::new("-");
    let credential = if pipe {
        File::from(std::io::stdin().as_fd().try_clone_to_owned()?)
    } else {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(key)
            .context("open signing credential")?
    };
    let meta = credential
        .metadata()
        .context("inspect signing credential")?;
    // SAFETY: geteuid has no preconditions and accesses no caller memory.
    let uid = unsafe { libc::geteuid() };
    let valid_input = if pipe {
        meta.file_type().is_fifo()
    } else {
        meta.is_file() && meta.len() <= MAX_KEY
    };
    ensure!(
        valid_input && meta.uid() == uid && meta.nlink() == 1 && meta.mode() & 0o077 == 0,
        "expected an owner-only, single-link signing credential"
    );
    // Pass the checked descriptor directly to the provider. A piped key never
    // needs a temporary file or a buffer in the ledger process.
    let output = provider(openssl)
        .stdin(Stdio::from(credential))
        .args(["pkeyutl", "-sign", "-inkey", "/dev/stdin", "-in"])
        .arg(message)
        .args(["-pkeyopt", CONTEXT])
        .output()
        .context("start OpenSSL for signing")?;
    ensure!(
        output.status.success() && output.stdout.len() == SIGNATURE_LEN,
        "OpenSSL could not sign with ML-DSA-65"
    );
    Ok(output.stdout)
}

fn verify(openssl: &Path, message: &Path, public: &Path, signature: &Path) -> Result<()> {
    let result = provider(openssl)
        .args(["pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey"])
        .arg(public)
        .arg("-in")
        .arg(message)
        .arg("-sigfile")
        .arg(signature)
        .args(["-pkeyopt", CONTEXT])
        .output()
        .context("start OpenSSL for verification")?;
    ensure!(
        result.status.success(),
        "ML-DSA-65 signature did not verify"
    );
    Ok(())
}

impl Evidence {
    fn input(&self) -> Result<(&'static str, Vec<u8>)> {
        match (&self.receipt, &self.head, &self.log, &self.ledger_key) {
            (Some(path), None, None, None) => Ok(("receipt", receipt(path, &self.tree)?)),
            (None, Some(path), Some(log), Some(key)) => {
                Ok(("head", head(path, log, key, &self.tree)?))
            }
            _ => bail!("supply either a receipt or a head with its log and ledger key"),
        }
    }

    /// Sign with `key` or verify the existing envelope and return its binding as JSON.
    ///
    /// # Errors
    /// Reject a mismatched document, scope or key and any provider or I/O error.
    pub fn run(self, key: Option<&Path>) -> Result<String> {
        use std::os::unix::fs::PermissionsExt;
        check_scope(&self.origin)?;
        check_scope(&self.tree)?;
        ensure!(
            self.openssl.is_absolute(),
            "expected an absolute OpenSSL path"
        );
        let openssl = self.openssl.canonicalize().context("locate OpenSSL")?;
        let (role, bytes) = self.input()?;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        let pin = root.join("pinned.pem");
        fs::write(&pin, read(&self.public_key, MAX_KEY)?)?;
        let der = public_der(&openssl, &pin)?;
        let public = root.join("pinned.der");
        fs::write(&public, &der)?;
        let binding = Binding {
            schema: FORMAT.into(),
            algorithm: ALGORITHM.into(),
            role: role.into(),
            origin: self.origin,
            tree: self.tree,
            key_sha256: fingerprint(&der),
            payload_sha256: fingerprint(&bytes),
        };
        let message = root.join("message");
        let mut file = File::create_new(&message)?;
        writeln!(
            file,
            "{}",
            ledger::canonical(&serde_json::to_value(&binding)?)?
        )?;
        file.write_all(&bytes)?;
        drop(file);

        let signature = if let Some(private) = key {
            sign(&openssl, &message, private)?
        } else {
            let envelope: Envelope = serde_json::from_slice(&read(&self.signature, MAX_KEY)?)?;
            ensure!(
                binding == envelope.binding,
                "evidence binding does not match this input and trust pin"
            );
            signature_bytes(&envelope.signature)?
        };
        let detached = root.join("signature");
        fs::write(&detached, &signature)?;
        verify(&openssl, &message, &public, &detached)?;
        let envelope = Envelope {
            binding,
            signature: rfc9162::hex(&signature),
        };
        if key.is_some() {
            write_new(&self.signature, &envelope)?;
        }
        Ok(serde_json::to_string(&envelope.binding)?)
    }
}
