//! Per-stack software ledger: one append-only JSON Lines file of install,
//! rebuild, retire, move, forward, access, removal, finding, correction and
//! closure events, hashed as an RFC 9162 Merkle log.
//!
//! Each line is the canonical JSON of one record: keys sorted by their UTF-8
//! bytes, no whitespace outside strings, integers only. The leaf of record
//! `N` is [`rfc9162::leaf_hash`] over the bytes of line `N` without its
//! newline. A head is the size and root over the first `size` leaves, signed
//! with Ed25519 under [`DOMAIN`]. An inclusion proof shows one record is in a
//! signed head; a consistency proof shows a later head extends an earlier
//! one, which a rewritten log cannot.
//!
//! The signing key is a path the writer passes on each call. A key inside
//! the log's directory is refused, so the key never travels with the log.
//!
//! Every line is also an entry of the tile log beside the file
//! ([`crate::ledger_tiles`]): `append` writes both, `head` signs both, and
//! `verify` checks that the tile log extends the signed head and holds the
//! same lines.

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The name a head signature covers, so a head of this log is not a head of
/// any other log that signs RFC 9162 heads.
pub const DOMAIN: &str = "eb-stack-ledger-v1";

/// The events a record can carry.
pub const ACTIONS: &[&str] = &[
    "install",
    "rebuild-inplace",
    "rebuild-bump",
    "retire",
    "unretire",
    "move",
    "forward",
    "unforward",
    "access",
    "remove",
    "finding",
    "correction",
    "closure",
];

/// What a `forward` found at the stable path, in `build.old_kind`: nothing,
/// a real directory, or a link.
pub const FORWARD_OLD_KINDS: &[&str] = &["missing", "directory", "link"];

/// Stages of an operation that runs in steps.
pub const STAGES: &[&str] = &["started", "finished", "aborted"];

/// Fields every record carries, each a non-empty string.
const REQUIRED: &[&str] = &[
    "ts", "actor", "stack", "target", "module", "location", "action",
];

/// Fields that name another record by its `id`.
const LINKS: &[&str] = &[
    "supersedes",
    "superseded_by",
    "moved_from",
    "moved_to",
    "corrects",
];

/// Fields with one value from a fixed set: `stage` from [`STAGES`] and
/// `route` from [`crate::ledger_tiles::ROUTES`].
const ENUMERATED: &[&str] = &["stage", "route"];

/// Fields with structured content: free text or an object of references.
/// `build` as an object may carry `inodes_peak`, the most inodes the build
/// tree held on scratch, which `stack footprints` reads; it must be a whole
/// number when present.
const STRUCTURED: &[&str] = &[
    "reason",
    "easyconfig",
    "sources",
    "sbom",
    "modulefile",
    "build",
    "closure",
];

/// Fields the ledger writes: `id` and `index`. `sig` is an optional record
/// signature, kept in the line and left out of `id`.
const DERIVED: &[&str] = &["id", "index", "sig"];

/// The canonical JSON of `value`: object keys sorted by their UTF-8 bytes,
/// no whitespace outside strings, strings escaped as `serde_json` writes
/// them. A number that is not an integer is refused, because two writers
/// can print the same float two ways.
pub fn canonical(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => {
            if number.is_f64() {
                bail!("ledger records hold integers only, not {number}");
            }
            out.push_str(&number.to_string());
        }
        Value::String(text) => out.push_str(&serde_json::to_string(text)?),
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort();
            out.push('{');
            for (at, key) in keys.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical(&map[key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

/// The record `id`: SHA-256 of the canonical JSON of the record without
/// `id` and `sig`. `index` is inside it, so a record moved to another
/// position has another id.
pub fn record_id(record: &Map<String, Value>) -> Result<String> {
    let mut body = record.clone();
    body.remove("id");
    body.remove("sig");
    Ok(sha256_hex(canonical(&Value::Object(body))?.as_bytes()))
}

fn event_id(record: &Map<String, Value>) -> Result<Option<&str>> {
    match record.get("build").and_then(|build| build.get("event_id")) {
        Some(Value::String(id)) if !id.trim().is_empty() => Ok(Some(id)),
        Some(_) => bail!("ledger build.event_id must be a non-empty string"),
        None => Ok(None),
    }
}

/// Check a record's fields against the ledger format. `id` and `index` are
/// not checked here.
pub fn check_fields(record: &Map<String, Value>) -> Result<()> {
    for key in record.keys() {
        let known = REQUIRED.contains(&key.as_str())
            || LINKS.contains(&key.as_str())
            || STRUCTURED.contains(&key.as_str())
            || DERIVED.contains(&key.as_str())
            || ENUMERATED.contains(&key.as_str());
        if !known {
            bail!("unknown ledger field {key:?}");
        }
    }
    for field in REQUIRED {
        match record.get(*field) {
            Some(Value::String(text)) if !text.is_empty() => {}
            Some(_) => bail!("ledger field {field} must be a non-empty string"),
            None => bail!("ledger record has no {field}"),
        }
    }
    let action = record["action"].as_str().unwrap_or_default();
    if !ACTIONS.contains(&action) {
        bail!(
            "ledger action {action:?} is not one of {}",
            ACTIONS.join(", ")
        );
    }
    let ts = record["ts"].as_str().unwrap_or_default();
    let parsed = DateTime::parse_from_rfc3339(ts)
        .with_context(|| format!("ledger ts {ts:?} is not RFC 3339"))?;
    if parsed.offset().local_minus_utc() != 0 {
        bail!("ledger ts {ts:?} is not UTC");
    }
    for field in LINKS
        .iter()
        .copied()
        .chain(ENUMERATED.iter().copied())
        .chain(["sig"])
    {
        if let Some(value) = record.get(field) {
            if value.as_str().is_none_or(|text| text.is_empty()) {
                bail!("ledger field {field} must be a non-empty string");
            }
        }
    }
    if let Some(stage) = record.get("stage").and_then(Value::as_str) {
        if !STAGES.contains(&stage) {
            bail!("ledger stage {stage:?} is not one of {}", STAGES.join(", "));
        }
    }
    if let Some(route) = record.get("route").and_then(Value::as_str) {
        if !crate::ledger_tiles::ROUTES.contains(&route) {
            bail!(
                "ledger route {route:?} is not one of {}",
                crate::ledger_tiles::ROUTES.join(", ")
            );
        }
    }
    if action == "correction" && !record.contains_key("corrects") {
        bail!("a correction record names the record it corrects in corrects");
    }
    if action == "closure" {
        let Some(closure) = record.get("closure").and_then(Value::as_object) else {
            bail!("a closure record requires a closure object");
        };
        for field in ["closure_id", "archive_sha256"] {
            if closure
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(|s| s.is_empty())
            {
                bail!("closure record field closure.{field} must be a non-empty string");
            }
        }
    }
    if let Some(peak) = record
        .get("build")
        .and_then(Value::as_object)
        .and_then(|build| build.get("inodes_peak"))
    {
        if peak.as_u64().is_none() {
            bail!("ledger field build.inodes_peak must be a whole number of inodes, not {peak}");
        }
    }
    if action == "forward" || action == "unforward" {
        check_forward(action, record)?;
    }
    event_id(record)?;
    Ok(())
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Check the `build` object of a `forward` or `unforward` record.
///
/// A forward changes what a stable path `software/NAME/VERSION` leads to.
/// `build.new_target` is the tree the path leads to after a `forward`, and
/// `build.old_target` the text of the link it replaced. `build.old_target`
/// is `null` only when `build.old_kind` says the path was `missing` or a
/// `directory`. An `unforward` carries the `build` of the `forward` it
/// undoes and names that record in `corrects`.
///
/// Optional members are checked when present: `old_kind` is one of
/// [`FORWARD_OLD_KINDS`]; `end_condition` is a string or `null`;
/// `old_tree_sha256` and `new_tree_sha256` are 64 lower-case hex characters
/// or `null`; `abi` is an object whose members are integers, booleans or
/// strings; `consumers` is an object of non-negative integer counts, with an
/// optional `bindings_sha256` of 64 lower-case hex characters.
fn check_forward(action: &str, record: &Map<String, Value>) -> Result<()> {
    let Some(build) = record.get("build").and_then(Value::as_object) else {
        bail!("a {action} record requires a build object");
    };
    match build.get("new_target") {
        Some(Value::String(text)) if !text.is_empty() => {}
        _ => bail!("{action} record field build.new_target must be a non-empty string"),
    }
    let old_kind = match build.get("old_kind") {
        None | Some(Value::Null) => None,
        Some(Value::String(kind)) if FORWARD_OLD_KINDS.contains(&kind.as_str()) => {
            Some(kind.as_str())
        }
        Some(other) => bail!(
            "{action} record field build.old_kind is {other}, not one of {}",
            FORWARD_OLD_KINDS.join(", ")
        ),
    };
    match build.get("old_target") {
        Some(Value::String(text)) if !text.is_empty() => {}
        Some(Value::Null) if matches!(old_kind, Some("missing" | "directory")) => {}
        _ => bail!(
            "{action} record field build.old_target must be a non-empty string, or null \
             when build.old_kind is missing or directory"
        ),
    }
    match build.get("end_condition") {
        None | Some(Value::Null | Value::String(_)) => {}
        Some(other) => {
            bail!("{action} record field build.end_condition must be a string, not {other}")
        }
    }
    for field in ["old_tree_sha256", "new_tree_sha256"] {
        match build.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::String(text)) if is_hex64(text) => {}
            Some(other) => bail!(
                "{action} record field build.{field} must be 64 lower-case hex characters, \
                 not {other}"
            ),
        }
    }
    if let Some(abi) = build.get("abi") {
        let Some(abi) = abi.as_object() else {
            bail!("{action} record field build.abi must be an object, not {abi}");
        };
        for (name, value) in abi {
            let plain = match value {
                Value::Bool(_) | Value::String(_) => true,
                Value::Number(number) => !number.is_f64(),
                _ => false,
            };
            if !plain {
                bail!(
                    "{action} record field build.abi.{name} must be an integer, a boolean \
                     or a string, not {value}"
                );
            }
        }
    }
    if let Some(consumers) = build.get("consumers") {
        let Some(consumers) = consumers.as_object() else {
            bail!("{action} record field build.consumers must be an object, not {consumers}");
        };
        for (name, value) in consumers {
            if name == "bindings_sha256" {
                if !value.as_str().is_some_and(is_hex64) {
                    bail!(
                        "{action} record field build.consumers.bindings_sha256 must be 64 \
                         lower-case hex characters, not {value}"
                    );
                }
            } else if value.as_u64().is_none() {
                bail!(
                    "{action} record field build.consumers.{name} must be a non-negative integer, \
                     not {value}"
                );
            }
        }
    }
    if action == "unforward" && !record.contains_key("corrects") {
        bail!("an unforward record names the forward it undoes in corrects");
    }
    Ok(())
}

/// A link field that does not name an earlier record of the same module and
/// target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkProblem {
    /// Leaf number of the record that carries the link.
    pub index: usize,
    /// The link field, one of `supersedes`, `superseded_by`, `moved_from`,
    /// `moved_to` and `corrects`.
    pub field: String,
    /// The record id the field holds.
    pub names: String,
    /// What is wrong with it.
    pub problem: String,
}

impl LinkProblem {
    /// One line for a report.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "record {} {} {} {}",
            self.index, self.field, self.names, self.problem
        )
    }
}

/// The links of `record`, which is or would be line `index`, that do not
/// name a record of `by_id` that is earlier and of the same module and
/// target.
fn record_link_problems(
    record: &Map<String, Value>,
    index: usize,
    by_id: &std::collections::HashMap<&str, &Entry>,
) -> Vec<LinkProblem> {
    let mut problems = Vec::new();
    for field in LINKS {
        let Some(names) = record.get(*field).and_then(Value::as_str) else {
            continue;
        };
        let problem = match by_id.get(names) {
            None => Some("names no record in this log".to_string()),
            Some(named) if named.index >= index => Some(format!(
                "names record {}, which is not earlier",
                named.index
            )),
            Some(named) => ["module", "target"].iter().find_map(|key| {
                (named.record.get(*key) != record.get(*key)).then(|| {
                    format!(
                        "names record {} of {key} {}, not {}",
                        named.index,
                        named.record.get(*key).unwrap_or(&Value::Null),
                        record.get(*key).unwrap_or(&Value::Null)
                    )
                })
            }),
        };
        if let Some(problem) = problem {
            problems.push(LinkProblem {
                index,
                field: (*field).to_string(),
                names: names.to_string(),
                problem,
            });
        }
    }
    problems
}

/// Every link in `entries` that does not name an earlier record of the same
/// module and target, in log order.
///
/// A link is one of `supersedes`, `superseded_by`, `moved_from`, `moved_to`
/// and `corrects`. `append` refuses a new record with such a link; a log
/// that already holds one still reads, and `verify --links` reports it.
#[must_use]
pub fn link_problems(entries: &[Entry]) -> Vec<LinkProblem> {
    let by_id = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    entries
        .iter()
        .flat_map(|entry| record_link_problems(&entry.record, entry.index, &by_id))
        .collect()
}

/// Refuse `entry`, a record about to follow `earlier`, when one of its links
/// does not name a record of `earlier` with the same module and target.
fn check_new_links(earlier: &[Entry], entry: &Entry) -> Result<()> {
    let by_id = earlier
        .iter()
        .map(|entry| (entry.id.as_str(), entry))
        .collect::<std::collections::HashMap<_, _>>();
    if let Some(problem) = record_link_problems(&entry.record, entry.index, &by_id).first() {
        bail!(
            "ledger field {} {} {}; a link names an earlier record of the same module and target",
            problem.field,
            problem.names,
            problem.problem
        );
    }
    Ok(())
}

/// One line of the log.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Leaf number, which is also the record's `index`.
    pub index: usize,
    /// The record's `id`.
    pub id: String,
    /// The canonical line, without its newline. Its bytes are the leaf.
    pub line: String,
    /// The parsed record.
    pub record: Map<String, Value>,
}

impl Entry {
    /// The RFC 9162 leaf hash of this record.
    #[must_use]
    pub fn leaf(&self) -> [u8; 32] {
        rfc9162::leaf_hash(self.line.as_bytes())
    }

    /// The record's `module`.
    #[must_use]
    pub fn module(&self) -> &str {
        self.record["module"].as_str().unwrap_or_default()
    }
}

/// Parse log text. Every line is checked: it is canonical, its `index` is its
/// line number, its `id` recomputes, its fields are the ledger's, and its
/// `stack` is the stack of the first line.
pub fn parse_log(text: &str) -> Result<Vec<Entry>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = text.strip_suffix('\n') else {
        bail!("the last ledger line has no newline; the log ends in a partial write");
    };
    let mut entries = Vec::new();
    for (index, line) in body.split('\n').enumerate() {
        let entry = parse_line(line, index).with_context(|| format!("ledger line {index}"))?;
        if let Some(first) = entries.first() {
            let first: &Entry = first;
            if first.record["stack"] != entry.record["stack"] {
                bail!(
                    "ledger line {index} is stack {} in a log of stack {}",
                    entry.record["stack"],
                    first.record["stack"]
                );
            }
        }
        entries.push(entry);
    }
    Ok(entries)
}

pub(crate) fn parse_line(line: &str, index: usize) -> Result<Entry> {
    let value: Value = serde_json::from_str(line).context("not JSON")?;
    let Value::Object(record) = value else {
        bail!("not a JSON object");
    };
    check_fields(&record)?;
    if record.get("index").and_then(Value::as_u64) != Some(index as u64) {
        bail!("index is {:?}, not {index}", record.get("index"));
    }
    let id = record_id(&record)?;
    if record.get("id").and_then(Value::as_str) != Some(id.as_str()) {
        bail!("id is {:?}; the record hashes to {id}", record.get("id"));
    }
    if canonical(&Value::Object(record.clone()))? != line {
        bail!("not in canonical form");
    }
    Ok(Entry {
        index,
        id,
        line: line.to_string(),
        record,
    })
}

/// Read and check a log file.
pub fn read_log(path: &Path) -> Result<Vec<Entry>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("read ledger {}", path.display()))?;
    parse_log(&text).with_context(|| format!("ledger {}", path.display()))
}

/// The leaves of `entries`.
#[must_use]
pub fn leaves(entries: &[Entry]) -> Vec<[u8; 32]> {
    entries.iter().map(Entry::leaf).collect()
}

/// Turn a record into the log line for position `index`. A record that
/// already carries `index` or `id` must carry the values the ledger would
/// write; `ts` is filled with the current UTC time when absent.
pub fn seal_record(record: &Value, index: usize, now: &str) -> Result<Entry> {
    let Value::Object(record) = record else {
        bail!("a ledger record is a JSON object");
    };
    let mut record = record.clone();
    let given_id = record.remove("id");
    if let Some(given) = record.get("index") {
        if given.as_u64() != Some(index as u64) {
            bail!("record says index {given}, but it would be line {index}");
        }
    }
    record.insert("index".to_string(), Value::from(index as u64));
    record
        .entry("ts".to_string())
        .or_insert_with(|| Value::from(now));
    check_fields(&record)?;
    let id = record_id(&record)?;
    if let Some(given) = given_id {
        if given.as_str() != Some(id.as_str()) {
            bail!("record says id {given}, but it hashes to {id}");
        }
    }
    record.insert("id".to_string(), Value::from(id.clone()));
    let line = canonical(&Value::Object(record.clone()))?;
    Ok(Entry {
        index,
        id,
        line,
        record,
    })
}

/// A signed tree head, as written to a head file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHead {
    /// Always [`DOMAIN`].
    pub domain: String,
    /// Number of records the root covers.
    pub size: usize,
    /// Merkle root over the first `size` leaves, lower-case hex.
    pub root: String,
    /// UTC time the head was signed, RFC 3339.
    pub ts: String,
    /// Ed25519 public key of the signer, lower-case hex.
    pub public_key: String,
    /// Ed25519 signature over [`SignedHead::material`], lower-case hex.
    pub signature: String,
}

impl SignedHead {
    /// The bytes the signature covers: [`rfc9162::Head::material`] under
    /// [`DOMAIN`], a tab, and `ts`.
    #[must_use]
    pub fn material(size: usize, root: &str, ts: &str) -> Vec<u8> {
        let head = rfc9162::Head {
            size,
            root: root.to_string(),
        };
        let mut bytes = head.material(DOMAIN);
        bytes.push(b'\t');
        bytes.extend_from_slice(ts.as_bytes());
        bytes
    }

    /// Sign the head over `entries`.
    #[must_use]
    pub fn sign(entries: &[Entry], key: &SigningKey, ts: &str) -> Self {
        let head = rfc9162::Head::over(&leaves(entries));
        let signature = key.sign(&Self::material(head.size, &head.root, ts));
        Self {
            domain: DOMAIN.to_string(),
            size: head.size,
            root: head.root,
            ts: ts.to_string(),
            public_key: rfc9162::hex(key.verifying_key().as_bytes()),
            signature: rfc9162::hex(&signature.to_bytes()),
        }
    }

    /// Whether `entries` begins with the records this head covers.
    ///
    /// A shorter log, or a log whose prefix root differs, does not extend
    /// the head. The caller refuses to sign that log over this head.
    #[must_use]
    pub fn extends(&self, entries: &[Entry]) -> bool {
        self.domain == DOMAIN
            && self.size <= entries.len()
            && self.root == rfc9162::Head::over(&leaves(&entries[..self.size])).root
    }

    /// Check the domain, that the signer is `trusted`, and the signature.
    pub fn check(&self, trusted: &VerifyingKey) -> Result<()> {
        if self.domain != DOMAIN {
            bail!("head domain is {:?}, not {DOMAIN}", self.domain);
        }
        let signer = rfc9162::hex(trusted.as_bytes());
        if self.public_key != signer {
            bail!(
                "head is signed by {}, not by the trusted key {signer}",
                self.public_key
            );
        }
        let raw = decode_signature(&self.signature)
            .ok_or_else(|| anyhow!("head signature is not 128 hex characters"))?;
        trusted
            .verify_strict(
                &Self::material(self.size, &self.root, &self.ts),
                &Signature::from_bytes(&raw),
            )
            .map_err(|_| anyhow!("head signature does not verify"))
    }

    /// Read a head file.
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read head {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parse head {}", path.display()))
    }

    /// Write a head file: the head as JSON, one line. The file is replaced
    /// atomically, so a reader sees the previous head or this one and a
    /// failed write leaves the previous head in place. A symbolic link at
    /// `path` is refused rather than replaced or followed.
    pub fn write(&self, path: &Path) -> Result<()> {
        let mut text = serde_json::to_string(self)?;
        text.push('\n');
        replace_file(path, text.as_bytes())
            .with_context(|| format!("write head {}", path.display()))
    }
}

/// Write `bytes` to a new file beside `path`, flush it, rename it over
/// `path`, and flush the directory so the rename survives a crash.
pub(crate) fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("the path names no file"))?;
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if let Ok(existing) = std::fs::symlink_metadata(path) {
        if existing.file_type().is_symlink() {
            bail!("the path is a symbolic link; refusing to replace it");
        }
        if existing.is_dir() {
            bail!("the path is a directory");
        }
    }
    loop {
        let mut temporary = OsString::from(".");
        temporary.push(name);
        temporary.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let temporary = directory.join(temporary);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create a temporary file"),
        };
        let written = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .context("write the temporary file")
            .and_then(|()| std::fs::rename(&temporary, path).context("rename into place"));
        drop(file);
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written?;
        return sync_directory(directory);
    }
}

/// Flush a directory so entries created, renamed or removed in it survive a
/// crash.
fn sync_directory(directory: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(directory)
            .with_context(|| format!("flush directory {}", directory.display()))?;
        let info = handle
            .metadata()
            .with_context(|| format!("flush directory {}", directory.display()))?;
        if !info.is_dir() {
            bail!("{} is not a directory", directory.display());
        }
        handle
            .sync_all()
            .with_context(|| format!("flush directory {}", directory.display()))?;
    }
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}

/// A 64 byte signature from 128 lower-case hex characters.
fn decode_signature(text: &str) -> Option<[u8; 64]> {
    if text.len() != 128 || !text.is_ascii() {
        return None;
    }
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&rfc9162::from_hex(&text[..64])?);
    raw[32..].copy_from_slice(&rfc9162::from_hex(&text[64..])?);
    Some(raw)
}

/// Read an Ed25519 private key: PKCS#8 PEM, as `openssl genpkey -algorithm
/// ed25519` writes it.
pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read signing key {}", path.display()))?;
    SigningKey::from_pkcs8_pem(&text).map_err(|error| {
        anyhow!(
            "signing key {} is not Ed25519 PKCS#8 PEM: {error}",
            path.display()
        )
    })
}

/// Read an Ed25519 public key: SubjectPublicKeyInfo PEM, as `openssl pkey
/// -pubout` writes it, or the 64 hex characters a head file carries.
pub fn read_public_key(path: &Path) -> Result<VerifyingKey> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read public key {}", path.display()))?;
    let trimmed = text.trim();
    if let Some(raw) = rfc9162::from_hex(trimmed) {
        return VerifyingKey::from_bytes(&raw)
            .map_err(|error| anyhow!("public key {} is not Ed25519: {error}", path.display()));
    }
    VerifyingKey::from_public_key_pem(trimmed).map_err(|error| {
        anyhow!(
            "public key {} is neither Ed25519 PEM nor 64 hex characters: {error}",
            path.display()
        )
    })
}

/// Refuse a signing key that sits inside the log's directory.
fn refuse_key_beside_log(key: &Path, log: &Path) -> Result<()> {
    let key = key
        .canonicalize()
        .with_context(|| format!("signing key {}", key.display()))?;
    let log = std::path::absolute(log).with_context(|| format!("ledger {}", log.display()))?;
    let directory = log.parent().unwrap_or(Path::new("/"));
    let directory = directory
        .canonicalize()
        .with_context(|| format!("ledger directory {}", directory.display()))?;
    if key.starts_with(&directory) {
        bail!(
            "signing key {} is inside the ledger directory {}; keep the key off the log's tree",
            key.display(),
            directory.display()
        );
    }
    Ok(())
}

/// A signing key read for one log, with the file it was read from.
struct KeyFile {
    key: SigningKey,
    /// The resolved path of the key file.
    path: PathBuf,
    /// Device and inode of the key file.
    inode: Option<(u64, u64)>,
}

/// Read the signing key for `log` from the file whose resolved path was
/// checked to lie outside the log's directory. A key with a second hard
/// link is refused: that name could sit in the log's tree, where the
/// directory check cannot see it.
fn open_signing_key(path: &Path, log: &Path) -> Result<KeyFile> {
    let mut file =
        File::open(path).with_context(|| format!("read signing key {}", path.display()))?;
    let opened = file
        .metadata()
        .with_context(|| format!("signing key {}", path.display()))?;
    if !opened.is_file() {
        bail!("signing key {} is not a regular file", path.display());
    }
    refuse_key_beside_log(path, log)?;
    let resolved = path
        .canonicalize()
        .with_context(|| format!("signing key {}", path.display()))?;
    let inode = file_identity(&opened);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1 {
            bail!(
                "signing key {} has {} hard links; a key with another name could travel with the log",
                path.display(),
                opened.nlink()
            );
        }
        let current = std::fs::metadata(&resolved)
            .with_context(|| format!("signing key {}", path.display()))?;
        if file_identity(&current) != inode {
            bail!("signing key {} changed while it was read", path.display());
        }
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("read signing key {}", path.display()))?;
    let key = SigningKey::from_pkcs8_pem(&text).map_err(|error| {
        anyhow!(
            "signing key {} is not Ed25519 PKCS#8 PEM: {error}",
            path.display()
        )
    })?;
    Ok(KeyFile {
        key,
        path: resolved,
        inode,
    })
}

/// Device and inode, where the platform has them.
fn file_identity(metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

/// The files that belong to one log, by resolved path.
#[derive(Debug, Clone)]
struct LedgerPaths {
    log: PathBuf,
    directory: PathBuf,
    record_lock: PathBuf,
    /// File name prefix of tails moved out of the log.
    quarantine: OsString,
}

impl LedgerPaths {
    fn of(log: &Path) -> Result<Self> {
        let log = log
            .canonicalize()
            .with_context(|| format!("resolve ledger {}", log.display()))?;
        let directory = log.parent().unwrap_or(Path::new("/")).to_path_buf();
        let name = log.file_name().unwrap_or_default();
        let mut record_lock = name.to_os_string();
        record_lock.push(".posix-lock");
        let mut quarantine = name.to_os_string();
        quarantine.push(".quarantine.");
        Ok(Self {
            record_lock: directory.join(record_lock),
            log,
            directory,
            quarantine,
        })
    }
}

/// Refuse a head path that would replace or write through the log, its
/// record lock, a quarantined tail, or the signing key, by name, symbolic
/// link or hard link. A path whose directory does not exist names none of
/// them, and writing the head reports it.
fn check_head_target(out: &Path, paths: &LedgerPaths, key: Option<&KeyFile>) -> Result<()> {
    let absolute = std::path::absolute(out).with_context(|| format!("head {}", out.display()))?;
    let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) else {
        bail!("head path {} names no file", out.display());
    };
    let Ok(parent) = parent.canonicalize() else {
        return Ok(());
    };
    let resolved = parent.join(name);
    let refuse = |what: &str| -> Result<()> {
        bail!(
            "head path {} is {what}; a head never replaces it",
            out.display()
        )
    };
    if resolved == paths.log {
        return refuse("the ledger");
    }
    if resolved == paths.record_lock {
        return refuse("the ledger's record lock");
    }
    if key.is_some_and(|key| key.path == resolved) {
        return refuse("the signing key");
    }
    if parent == paths.directory
        && name
            .as_encoded_bytes()
            .starts_with(paths.quarantine.as_encoded_bytes())
    {
        return refuse("a quarantined ledger tail");
    }
    let Ok(existing) = std::fs::symlink_metadata(&resolved) else {
        return Ok(());
    };
    if existing.file_type().is_symlink() {
        bail!(
            "head path {} is a symbolic link; refusing to replace it",
            out.display()
        );
    }
    let Some(inode) = file_identity(&existing) else {
        return Ok(());
    };
    let identity = |path: &Path| {
        std::fs::symlink_metadata(path)
            .ok()
            .and_then(|metadata| file_identity(&metadata))
    };
    if identity(&paths.log) == Some(inode) {
        return refuse("a link to the ledger");
    }
    if identity(&paths.record_lock) == Some(inode) {
        return refuse("a link to the ledger's record lock");
    }
    if key.is_some_and(|key| key.inode == Some(inode)) {
        return refuse("a link to the signing key");
    }
    Ok(())
}

fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// What `ledger append` needs.
#[derive(Debug, Clone)]
pub struct AppendRequest {
    /// The JSON Lines log. Created when absent.
    pub log: PathBuf,
    /// The record, a JSON object file.
    pub record: PathBuf,
    /// A head the log must still be at: a writer passes the head it last
    /// saw, so two writers cannot both append on the same head unnoticed.
    pub expect_head: Option<PathBuf>,
    /// Ed25519 PKCS#8 PEM key to sign the new head with.
    pub key: Option<PathBuf>,
    /// Where to write the new signed head. Needs `key`.
    pub head_out: Option<PathBuf>,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else derived from the log. Used with `key`.
    pub origin: Option<String>,
}

/// What `ledger append` wrote.
#[derive(Debug, Clone)]
pub struct AppendReport {
    /// The appended record's leaf number.
    pub index: usize,
    /// The appended record's id.
    pub id: String,
    /// The canonical line written.
    pub line: String,
    /// The head after the append.
    pub head: rfc9162::Head,
    /// The signed head, when a key was given.
    pub signed: Option<SignedHead>,
    /// Whether this acknowledges an identical event that is in the log.
    pub replayed: bool,
    /// The byte count and quarantine file of an interrupted tail that was
    /// cut from the log before this append.
    pub quarantined: Option<(usize, PathBuf)>,
    /// The tile log after the append.
    pub tiles: crate::ledger_tiles::SyncReport,
    /// The tile log's checkpoint, when a key was given.
    pub checkpoint: Option<crate::ledger_tiles::CheckpointReport>,
}

impl AppendReport {
    /// One line for stdout.
    #[must_use]
    pub fn summary(&self) -> String {
        let status = if self.replayed {
            "already recorded"
        } else {
            "appended"
        };
        let mut text = format!(
            "{status} record {} id {}; head size {} root {}",
            self.index, self.id, self.head.size, self.head.root
        );
        if let Some((bytes, path)) = &self.quarantined {
            let _ = write!(
                text,
                "; moved {bytes} bytes of an interrupted append to {}",
                path.display()
            );
        }
        text
    }
}

/// POSIX record locks belong to a process, not to a descriptor: a second
/// lock request from the same process converts the first instead of
/// waiting, and closing any descriptor for the inode drops every lock the
/// process holds on it. One slot per ledger inode per process keeps a second
/// writer or signer in this process from reaching the record-lock inode
/// while another holds it.
#[cfg(unix)]
mod process_slot {
    use std::sync::{Condvar, Mutex, PoisonError};

    static HELD: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
    static RELEASED: Condvar = Condvar::new();

    pub(super) struct Slot((u64, u64));

    impl Slot {
        pub(super) fn claim(inode: (u64, u64)) -> Self {
            let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
            while held.contains(&inode) {
                held = RELEASED.wait(held).unwrap_or_else(PoisonError::into_inner);
            }
            held.push(inode);
            Self(inode)
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
            held.retain(|inode| *inode != self.0);
            RELEASED.notify_all();
        }
    }
}

/// Whether a guard excludes everyone or only writers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LockMode {
    /// A writer: excludes writers and signers.
    Write,
    /// A signer: excludes writers. Needs read access only.
    Read,
}

/// Resolve an output namespace through its existing ancestor without creating it.
fn resolve_namespace_path(path: &Path) -> Result<PathBuf> {
    let mut ancestor =
        std::path::absolute(path).with_context(|| format!("resolve path {}", path.display()))?;
    let mut missing = Vec::new();
    let mut resolved = loop {
        match ancestor.canonicalize() {
            Ok(resolved) => break resolved,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = ancestor
                    .file_name()
                    .ok_or_else(|| anyhow!("cannot resolve path {}", path.display()))?;
                missing.push(name.to_os_string());
                ancestor.pop();
            }
            Err(error) => {
                return Err(error).with_context(|| format!("resolve path {}", path.display()))
            }
        }
    };
    for name in missing.into_iter().rev() {
        resolved.push(name);
    }
    Ok(resolved)
}

/// The tile tree and its persistent writer gates own a separate namespace.
/// Reject conflicting canonical inputs and head outputs before an append.
fn check_tile_namespace(
    log: &Path,
    tiles: Option<&Path>,
    key: Option<&KeyFile>,
    head: Option<&Path>,
) -> Result<()> {
    let dir = crate::ledger_tiles::tiles_dir(log, tiles);
    let root = resolve_namespace_path(&dir)?;
    let mut gate = root.as_os_str().to_owned();
    gate.push(".writer-lock");
    let gate = PathBuf::from(gate);
    let mut record_gate = gate.as_os_str().to_owned();
    record_gate.push(".posix-lock");
    let record_gate = PathBuf::from(record_gate);
    let check = |path: &Path, kind: &str| -> Result<()> {
        let resolved = resolve_namespace_path(path)?;
        if resolved.starts_with(&root) || resolved == gate || resolved == record_gate {
            bail!(
                "{kind} {} conflicts with tile namespace {}; choose a separate path",
                path.display(),
                dir.display()
            );
        }
        Ok(())
    };
    check(log, "ledger")?;
    let mut record_lock = log.as_os_str().to_owned();
    record_lock.push(".posix-lock");
    check(Path::new(&record_lock), "ledger record lock")?;
    if let Some(key) = key {
        check(&key.path, "signing key")?;
    }
    if let Some(head) = head {
        check(head, "head path")?;
    }
    Ok(())
}

/// A writer's local gate keeps contenders from opening the process-scoped
/// record-lock inode. Closing any descriptor for that inode releases the
/// process's lock.
pub(crate) struct LedgerLock {
    gate: Option<File>,
    record: Option<File>,
    #[cfg(unix)]
    slot: Option<process_slot::Slot>,
    owner: u32,
    paths: LedgerPaths,
}

/// Exclude tile writers through a stable sibling of the replaceable tile tree.
/// The first append creates this gate, so signing a read-only canonical log
/// needs no new files in its directory. Its record lock also excludes writers
/// on hosts that do not share a local flock implementation.
pub(crate) fn tile_writer_lock(dir: &Path) -> Result<LedgerLock> {
    if std::fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        bail!("tile directory {} is a symbolic link", dir.display());
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create tile directory {}", dir.display()))?;
    let resolved = dir
        .canonicalize()
        .with_context(|| format!("resolve tile directory {}", dir.display()))?;
    let mut name = resolved.into_os_string();
    name.push(".writer-lock");
    let path = PathBuf::from(name);
    let file = crate::classified_open::open_classified_regular(
        &path,
        crate::classified_open::ClassifiedOpen {
            access: crate::classified_open::Access::ReadWrite,
            truncate: false,
            create: Some(crate::classified_open::ClassifiedCreate {
                access: crate::classified_open::Access::ReadWrite,
                mode: crate::classified_open::OPEN_OPTIONS_DEFAULT_MODE,
            }),
        },
    )
    .with_context(|| format!("open tile writer gate {}", path.display()))?;
    LedgerLock::acquire(&file, &path)
}

impl LedgerLock {
    fn acquire(gate: &File, log: &Path) -> Result<Self> {
        Self::acquire_as(gate, log, LockMode::Write)
    }

    /// Take the signer's lock through a descriptor opened for reading.
    fn acquire_shared(log_file: &File, log: &Path) -> Result<Self> {
        Self::acquire_as(log_file, log, LockMode::Read)
    }

    fn acquire_as(opened_log: &File, log: &Path, mode: LockMode) -> Result<Self> {
        if !opened_log
            .metadata()
            .context("inspect ledger file")?
            .is_file()
        {
            bail!("ledger must be a regular file: {}", log.display());
        }
        let gate = opened_log
            .try_clone()
            .context("duplicate ledger lock descriptor")?;
        match mode {
            LockMode::Write => FileExt::lock_exclusive(&gate),
            #[cfg(unix)]
            LockMode::Read => Ok(()),
            #[cfg(not(unix))]
            LockMode::Read => FileExt::lock_shared(&gate),
        }
        .with_context(|| format!("lock ledger {}", log.display()))?;
        let mut guard = Self {
            gate: Some(gate),
            record: None,
            #[cfg(unix)]
            slot: None,
            owner: std::process::id(),
            paths: LedgerPaths::of(log)?,
        };
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;

            let opened = opened_log.metadata().context("inspect ledger lock inode")?;
            if opened.nlink() != 1 {
                bail!(
                    "ledger requires one link for writer exclusion: {}",
                    log.display()
                );
            }
            let resolved = guard
                .paths
                .log
                .metadata()
                .context("inspect resolved ledger")?;
            if (opened.dev(), opened.ino()) != (resolved.dev(), resolved.ino()) {
                bail!(
                    "ledger path changed while acquiring its lock: {}",
                    log.display()
                );
            }
            guard.slot = Some(process_slot::Slot::claim((opened.dev(), opened.ino())));
            let record = open_record_lock(&guard.paths.record_lock, mode)
                .with_context(|| format!("open record lock for ledger {}", log.display()))?;
            let info = record.metadata().context("inspect ledger record lock")?;
            if !info.is_file() || info.nlink() != 1 {
                bail!(
                    "ledger record lock requires a regular file with one link: {}",
                    log.display()
                );
            }
            // All-zero offsets cover the whole file; flock's scalar fields
            // have valid zero representations on the supported Unix targets.
            let mut lock: libc::flock = unsafe { std::mem::zeroed() };
            lock.l_type = match mode {
                LockMode::Write => libc::F_WRLCK,
                LockMode::Read => libc::F_RDLCK,
            } as _;
            lock.l_whence = libc::SEEK_SET as _;
            loop {
                // The descriptor stays open in this guard and lock points to
                // a fully initialized flock for the duration of fcntl.
                let result = unsafe { libc::fcntl(record.as_raw_fd(), libc::F_SETLKW, &lock) };
                if result != -1 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error)
                        .with_context(|| format!("record-lock ledger {}", log.display()));
                }
            }
            guard.record = Some(record);

            fn open_record_lock(path: &Path, mode: LockMode) -> std::io::Result<File> {
                use crate::classified_open::{
                    Access, ClassifiedCreate, ClassifiedOpen, OPEN_OPTIONS_DEFAULT_MODE,
                };
                let opened = crate::classified_open::open_classified_regular(
                    path,
                    ClassifiedOpen {
                        access: if mode == LockMode::Write {
                            Access::ReadWrite
                        } else {
                            Access::Read
                        },
                        truncate: false,
                        create: Some(ClassifiedCreate {
                            access: Access::ReadWrite,
                            mode: OPEN_OPTIONS_DEFAULT_MODE,
                        }),
                    },
                );
                match opened {
                    Err(error)
                        if mode == LockMode::Read
                            && matches!(
                                std::fs::symlink_metadata(path),
                                Err(missing)
                                    if missing.kind() == std::io::ErrorKind::NotFound
                            ) =>
                    {
                        // No writer has created the lock yet. A signer that can create
                        // it does; one that cannot must not sign unlocked, because a
                        // writer may create it and append at any moment.
                        Err(std::io::Error::new(
                            error.kind(),
                            format!(
                                "{} does not exist and cannot be created ({error}); \
                                 a writer creates it on its first append",
                                path.display()
                            ),
                        ))
                    }
                    other => other,
                }
            }
        }
        Ok(guard)
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        // Closing the sidecar releases the record lock before another local
        // contender can open it. A forked child must not unlock its parent.
        drop(self.record.take());
        #[cfg(unix)]
        drop(self.slot.take());
        if let Some(gate) = self.gate.take() {
            if self.owner == std::process::id() {
                let _ = FileExt::unlock(&gate);
            }
        }
    }
}

/// Move the bytes after the last newline, an append that never finished,
/// into a new quarantine file beside the log, flush it and the directory,
/// and only then cut them from the log. Runs under the writer lock.
fn quarantine_tail(
    file: &File,
    paths: &LedgerPaths,
    committed: u64,
    tail: &[u8],
) -> Result<PathBuf> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = file
            .metadata()
            .context("inspect ledger")?
            .permissions()
            .mode()
            & 0o666;
        options.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    let stamp = Utc::now().format("%Y%m%dT%H%M%S%9fZ");
    let mut attempt = 0u32;
    let (path, mut quarantine) = loop {
        let mut name = paths.quarantine.clone();
        name.push(format!("{stamp}.{}.{attempt}", std::process::id()));
        let path = paths.directory.join(name);
        match options.open(&path) {
            Ok(opened) => break (path, opened),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempt < 1000 => {
                attempt += 1;
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("create ledger quarantine {}", path.display()))
            }
        }
    };
    let kept = quarantine
        .write_all(tail)
        .and_then(|()| quarantine.sync_all())
        .with_context(|| format!("write ledger quarantine {}", path.display()))
        .and_then(|()| sync_directory(&paths.directory));
    if let Err(error) = kept {
        drop(quarantine);
        let _ = std::fs::remove_file(&path);
        return Err(error);
    }
    file.set_len(committed)
        .and_then(|()| file.sync_all())
        .with_context(|| {
            format!(
                "cut the interrupted tail from ledger {}; it is kept in {}",
                paths.log.display(),
                path.display()
            )
        })?;
    Ok(path)
}

/// Write one line and flush it. A failed or short write is cut back to
/// `start`, so the log never keeps a partial line this writer left.
fn write_line(file: &mut File, start: u64, line: &str, log: &Path) -> Result<()> {
    let written = file
        .write_all(format!("{line}\n").as_bytes())
        .and_then(|()| file.sync_all());
    let Err(error) = written else {
        return Ok(());
    };
    let error = anyhow!(error).context(format!("append to ledger {}", log.display()));
    match file.set_len(start).and_then(|()| file.sync_all()) {
        Ok(()) => Err(error),
        Err(rollback) => Err(error.context(format!(
            "the partial line could not be cut back ({rollback}); the next append quarantines it"
        ))),
    }
}

/// What `append_value` needs when the record is already a JSON `Value`.
#[derive(Debug, Clone)]
pub struct AppendValueRequest {
    /// The JSON Lines log. Created when absent.
    pub log: PathBuf,
    /// The record object to seal and append.
    pub record: Value,
    /// Human-readable label for error context (for example record path, ingest-bot, or move).
    pub label: String,
    /// Expected head file.
    pub expect_head: Option<PathBuf>,
    /// Ed25519 PKCS#8 PEM key to sign the new head with.
    pub key: Option<PathBuf>,
    /// Where to write the new signed head. Needs `key`.
    pub head_out: Option<PathBuf>,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else derived from the log. Used with `key`.
    pub origin: Option<String>,
}

/// Append one record `Value` to the log under an exclusive lock on the log file.
pub fn append_value(request: &AppendValueRequest) -> Result<AppendReport> {
    append_value_checked(request, None)
}

/// Maintenance verifies the published checkpoint with the actual signing
/// key while the log lock still protects the entries it covers.
pub(crate) type SigningCheck<'a> = dyn Fn(&[Entry], &VerifyingKey) -> Result<()> + 'a;

fn append_value_checked(
    request: &AppendValueRequest,
    check: Option<&SigningCheck<'_>>,
) -> Result<AppendReport> {
    if request.head_out.is_some() != request.key.is_some() {
        return Err(crate::cli_parse::usage(
            "--key and --head-out go together: the key signs the head that --head-out names",
        ));
    }
    let key = match &request.key {
        Some(path) => Some(open_signing_key(path, &request.log)?),
        None => None,
    };
    check_tile_namespace(
        &request.log,
        request.tiles.as_deref(),
        key.as_ref(),
        request.head_out.as_deref(),
    )?;
    let record = &request.record;
    let expected = match &request.expect_head {
        Some(path) => Some(SignedHead::read(path)?),
        None => None,
    };

    let mut options = std::fs::OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(&request.log)
        .with_context(|| format!("open ledger {}", request.log.display()))?;
    let lock = LedgerLock::acquire(&file, &request.log)?;
    if let Some(out) = &request.head_out {
        check_head_target(out, &lock.paths, key.as_ref())?;
    }
    let mut current = Vec::new();
    file.seek(SeekFrom::Start(0))?;
    file.read_to_end(&mut current)?;
    let committed = current
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |at| at + 1);
    if committed < current.len() && serde_json::from_slice::<Value>(&current[committed..]).is_ok() {
        bail!(
            "the last line of ledger {} is complete JSON without a newline; it may be a \
             committed record, so it is neither repaired nor appended after",
            request.log.display()
        );
    }
    let mut entries = std::str::from_utf8(&current[..committed])
        .context("the log is not UTF-8")
        .and_then(parse_log)
        .with_context(|| format!("ledger {}", request.log.display()))?;
    let id = match record.as_object() {
        Some(record) => event_id(record)?,
        None => None,
    };
    let previous = if let Some(id) = id {
        let mut matching = entries.iter().filter(|entry| {
            entry
                .record
                .get("build")
                .and_then(|build| build.get("event_id"))
                .and_then(Value::as_str)
                == Some(id)
        });
        let previous = matching.next().cloned();
        if matching.next().is_some() {
            bail!("ledger contains multiple records for build.event_id {id:?}");
        }
        previous
    } else {
        None
    };
    let replayed = previous.is_some();
    let now = now_utc();
    let entry = if let Some(previous) = previous {
        let original_ts = previous.record["ts"].as_str().unwrap_or(&now);
        let retry = seal_record(record, previous.index, original_ts)
            .with_context(|| request.label.clone())?;
        if retry.line != previous.line {
            bail!(
                "build.event_id {:?} is already recorded with different content",
                id
            );
        }
        previous
    } else {
        let sealed = seal_record(record, entries.len(), &now)
            .and_then(|sealed| check_new_links(&entries, &sealed).map(|()| sealed));
        sealed.with_context(|| request.label.clone())?
    };
    if let Some(expected) = &expected {
        let trusted = if let Some(key) = &key {
            key.key.verifying_key()
        } else {
            let raw = rfc9162::from_hex(&expected.public_key).ok_or_else(|| {
                anyhow!("expected head public key is not 64 lower-case hex characters")
            })?;
            VerifyingKey::from_bytes(&raw)
                .map_err(|error| anyhow!("expected head public key is not Ed25519: {error}"))?
        };
        expected
            .check(&trusted)
            .context("expected head does not verify")?;
        if !expected.extends(&entries) {
            let head = rfc9162::Head::over(&leaves(&entries));
            bail!(
                "ledger is at size {} root {}, not the expected head size {} root {}",
                head.size,
                head.root,
                expected.size,
                expected.root
            );
        }
        // A new record is not appended, and is not signed, on top of records
        // the expected head does not cover. A retry of a record already in
        // the log may publish a head over the current tip: the expected head
        // was checked as a prefix, and the records past it are already
        // committed.
        let covers_tip = expected.size == entries.len();
        if !replayed && !covers_tip {
            if key.is_some() {
                bail!(
                    "expected head covers {} records but the ledger has {}; refusing to sign a suffix the expected head does not cover",
                    expected.size,
                    entries.len()
                );
            }
            let head = rfc9162::Head::over(&leaves(&entries));
            bail!(
                "ledger is at size {} root {}, not the expected head size {} root {}",
                head.size,
                head.root,
                expected.size,
                expected.root
            );
        }
    }
    if let Some(first) = entries.first() {
        if first.record["stack"] != entry.record["stack"] {
            bail!(
                "record is stack {} but ledger {} is stack {}",
                entry.record["stack"],
                request.log.display(),
                first.record["stack"]
            );
        }
    }
    if let (Some(check), Some(key)) = (check, &key) {
        check(&entries, &key.key.verifying_key())?;
    }
    let quarantined = if committed < current.len() {
        Some(quarantine_tail(
            &file,
            &lock.paths,
            committed as u64,
            &current[committed..],
        )?)
    } else {
        None
    };
    if replayed {
        // A replay is acknowledged only after its record is on stable storage.
        file.sync_all()
            .with_context(|| format!("flush ledger {}", request.log.display()))?;
    } else {
        write_line(&mut file, committed as u64, &entry.line, &request.log)?;
        entries.push(entry.clone());
    }
    sync_directory(&lock.paths.directory)?;
    let signed = key
        .as_ref()
        .map(|key| SignedHead::sign(&entries, &key.key, &now));
    if let (Some(signed), Some(out)) = (&signed, &request.head_out) {
        signed.write(out)?;
    }
    let dir = crate::ledger_tiles::tiles_dir(&request.log, request.tiles.as_deref());
    let (tiles, checkpoint) = match &key {
        Some(key) => {
            let origin = crate::ledger_tiles::origin(entries.first(), request.origin.as_deref())?;
            let (tiles, checkpoint) =
                crate::ledger_tiles::checkpoint(&entries, &dir, &key.key, &origin)?;
            (tiles, Some(checkpoint))
        }
        None => (crate::ledger_tiles::sync(&entries, &dir)?, None),
    };
    drop(lock);
    Ok(AppendReport {
        index: entry.index,
        id: entry.id,
        line: entry.line,
        head: rfc9162::Head::over(&leaves(&entries)),
        signed,
        replayed,
        quarantined: quarantined.map(|path| (current.len() - committed, path)),
        tiles,
        checkpoint,
    })
}

/// Append one record to the log under an exclusive lock on the log file.
///
/// A producer can persist a unique `build.event_id` for each event packet.
/// An identical retry acknowledges the existing entry and writes a current
/// signed head without appending another record. A reused identifier with
/// different content is refused. An expected head must verify and be a
/// prefix of the log. A new record is refused when that head does not cover
/// the current tip. A retry of a record already in the log may sign the tip.
pub fn append(request: &AppendRequest) -> Result<AppendReport> {
    append_checked(request, None)
}

pub(crate) fn append_checked(
    request: &AppendRequest,
    check: Option<&SigningCheck<'_>>,
) -> Result<AppendReport> {
    if request.head_out.is_some() != request.key.is_some() {
        return Err(crate::cli_parse::usage(
            "--key and --head-out go together: the key signs the head that --head-out names",
        ));
    }
    if let Some(path) = &request.key {
        open_signing_key(path, &request.log)?;
    }
    let text = std::fs::read_to_string(&request.record)
        .with_context(|| format!("read record {}", request.record.display()))?;
    let record: Value = serde_json::from_str(&text)
        .with_context(|| format!("parse record {}", request.record.display()))?;
    append_value_checked(
        &AppendValueRequest {
            log: request.log.clone(),
            record,
            label: format!("record {}", request.record.display()),
            expect_head: request.expect_head.clone(),
            key: request.key.clone(),
            head_out: request.head_out.clone(),
            tiles: request.tiles.clone(),
            origin: request.origin.clone(),
        },
        check,
    )
}

/// What `ledger ingest-closure` needs.
#[derive(Debug, Clone)]
pub struct IngestClosureRequest {
    /// The JSON Lines log. Created when absent.
    pub log: PathBuf,
    /// The receipt `eb-local closure export --json` printed for the archive.
    pub export: PathBuf,
    /// The root module the closure was exported for (`MyApp/2.0-foss-2026.1`).
    pub module: String,
    /// Stack identifier (`2026.06`).
    pub stack: String,
    /// Microarchitecture target (`x86_64/amd/zen2`).
    pub target: String,
    /// Actor writing the record.
    pub actor: String,
    /// The prefix the closure was exported from.
    pub location: String,
    /// Expected head file before the append.
    pub expect_head: Option<PathBuf>,
    /// Ed25519 PKCS#8 PEM key that signs the new head.
    pub key: PathBuf,
    /// File for the signed head after the append.
    pub head_out: PathBuf,
    /// Public key to check the head against before writing the proof.
    pub public_key: Option<PathBuf>,
    /// The inclusion proof packet. Defaults to the archive's path with `.ledger-proof.json`.
    pub proof_out: Option<PathBuf>,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else derived from the log.
    pub origin: Option<String>,
}

/// What `ledger ingest-closure` did.
#[derive(Debug, Clone)]
pub struct IngestClosureReport {
    /// The append.
    pub append: AppendReport,
    /// The inclusion proof written for the appended record.
    pub proof: ProveReport,
    /// Where the proof packet went.
    pub proof_out: PathBuf,
}

/// Record a closure archive in the log from its export receipt, sign the
/// new head, and write the record's inclusion proof beside the archive.
///
/// The record carries `action = "closure"`, the receipt's `closure_id`,
/// `archive_sha256` and `format`, and `build.event_id =
/// closure:<closure_id>:<archive_sha256>`, so recording the same archive
/// again acknowledges the existing record instead of adding one.
pub fn ingest_closure(request: &IngestClosureRequest) -> Result<IngestClosureReport> {
    let text = std::fs::read_to_string(&request.export)
        .with_context(|| format!("read export receipt {}", request.export.display()))?;
    let receipt: Value = serde_json::from_str(text.trim())
        .with_context(|| format!("parse export receipt {}", request.export.display()))?;
    let field = |name: &str| -> Result<String> {
        receipt
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .with_context(|| {
                format!(
                    "export receipt {} has no {name}; pass the output of `eb-local closure export --json`",
                    request.export.display()
                )
            })
    };
    if receipt.get("kind").and_then(Value::as_str) != Some("closure-export") {
        bail!(
            "{} is not a closure-export receipt; pass the output of `eb-local closure export --json`",
            request.export.display()
        );
    }
    let closure_id = field("closure_id")?;
    let archive_sha256 = field("archive_sha256")?;
    let format = field("format")?;
    let output = PathBuf::from(field("output")?);
    let archive = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string();
    let record = serde_json::json!({
        "action": "closure",
        "actor": request.actor,
        "stack": request.stack,
        "target": request.target,
        "module": request.module,
        "location": request.location,
        "build": { "event_id": format!("closure:{closure_id}:{archive_sha256}") },
        "closure": {
            "closure_id": closure_id,
            "archive_sha256": archive_sha256,
            "format": format,
            "modules": [request.module],
            "archive": archive,
        },
    });
    let append = append_value(&AppendValueRequest {
        log: request.log.clone(),
        record,
        label: format!("ingest-closure {}", request.export.display()),
        expect_head: request.expect_head.clone(),
        key: Some(request.key.clone()),
        head_out: Some(request.head_out.clone()),
        tiles: request.tiles.clone(),
        origin: request.origin.clone(),
    })?;
    let proof_out = request.proof_out.clone().unwrap_or_else(|| {
        let mut name = output.clone().into_os_string();
        name.push(".ledger-proof.json");
        PathBuf::from(name)
    });
    let proof = prove(&ProveRequest {
        log: request.log.clone(),
        record: append.index,
        head: request.head_out.clone(),
        public_key: request.public_key.clone(),
        out: Some(proof_out.clone()),
    })?;
    Ok(IngestClosureReport {
        append,
        proof,
        proof_out,
    })
}

/// The head already published at `path`, if that file exists.
///
/// A symlink is refused. A missing path is `None`, so the first signature
/// can be written. An unreadable or non-regular file is an error and is
/// left in place.
fn existing_head(path: &Path) -> Result<Option<SignedHead>> {
    match std::fs::symlink_metadata(path) {
        Ok(info) if info.file_type().is_symlink() => {
            bail!("the path is a symbolic link; refusing to replace it")
        }
        Ok(info) if info.is_file() => Ok(Some(SignedHead::read(path)?)),
        Ok(_) => bail!("head path {} is not a regular file", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspect head {}", path.display())),
    }
}

/// What `ledger head` needs.
#[derive(Debug, Clone)]
pub struct HeadRequest {
    /// The JSON Lines log.
    pub log: PathBuf,
    /// Ed25519 PKCS#8 PEM key.
    pub key: PathBuf,
    /// The head file to write.
    pub out: PathBuf,
    /// Signing time, RFC 3339 UTC. Defaults to now.
    pub ts: Option<String>,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else `eb-stack-ledger/<stack>/<year>`.
    pub origin: Option<String>,
}

/// What `ledger head` signed.
#[derive(Debug, Clone)]
pub struct HeadReport {
    /// The signed head over the JSON Lines log.
    pub head: SignedHead,
    /// The tile log after its sync.
    pub tiles: crate::ledger_tiles::SyncReport,
    /// The tile log's checkpoint. `None` for an empty log signed without
    /// `--origin`: a size-0 head has no record to derive an origin from and
    /// nothing to checkpoint.
    pub checkpoint: Option<crate::ledger_tiles::CheckpointReport>,
}

/// Sign the log's current head, and the tile log's checkpoint with the
/// same key. The log is read and the head written under the signer's side of
/// the writer lock, so the head is the log between two appends and a head an
/// append wrote is never replaced by an older one. The signer opens the log
/// and its record lock for reading only.
pub fn sign_head(request: &HeadRequest) -> Result<HeadReport> {
    sign_head_checked(request, None)
}

pub(crate) fn sign_head_checked(
    request: &HeadRequest,
    check: Option<&SigningCheck<'_>>,
) -> Result<HeadReport> {
    let key = open_signing_key(&request.key, &request.log)?;
    check_tile_namespace(
        &request.log,
        request.tiles.as_deref(),
        Some(&key),
        Some(&request.out),
    )?;
    let ts = match &request.ts {
        Some(ts) => {
            let parsed = DateTime::parse_from_rfc3339(ts)
                .map_err(|_| crate::cli_parse::usage(format!("--ts {ts:?} is not RFC 3339")))?;
            if parsed.offset().local_minus_utc() != 0 {
                return Err(crate::cli_parse::usage(format!("--ts {ts:?} is not UTC")));
            }
            ts.clone()
        }
        None => now_utc(),
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(&request.log)
        .with_context(|| format!("read ledger {}", request.log.display()))?;
    let lock = LedgerLock::acquire_shared(&file, &request.log)?;
    check_head_target(&request.out, &lock.paths, Some(&key))?;
    let mut text = String::new();
    file.read_to_string(&mut text)
        .with_context(|| format!("read ledger {}", request.log.display()))?;
    let entries = parse_log(&text).with_context(|| format!("ledger {}", request.log.display()))?;
    if let Some(previous) = existing_head(&request.out)? {
        previous.check(&key.key.verifying_key()).with_context(|| {
            format!(
                "refusing to replace head {} because it does not verify under the signing key",
                request.out.display()
            )
        })?;
        if entries.len() < previous.size || !previous.extends(&entries) {
            bail!(
                "refusing to sign a shrunk or rewritten ledger {}: {} records under head size {} root {}",
                request.log.display(),
                entries.len(),
                previous.size,
                previous.root
            );
        }
    }
    if let Some(check) = check {
        check(&entries, &key.key.verifying_key())?;
    }
    let head = SignedHead::sign(&entries, &key.key, &ts);
    let dir = crate::ledger_tiles::tiles_dir(&request.log, request.tiles.as_deref());
    let (tiles, checkpoint) = if entries.is_empty() && request.origin.is_none() {
        (crate::ledger_tiles::sync(&entries, &dir)?, None)
    } else {
        let origin = crate::ledger_tiles::origin(entries.first(), request.origin.as_deref())?;
        let (tiles, checkpoint) =
            crate::ledger_tiles::checkpoint(&entries, &dir, &key.key, &origin)?;
        (tiles, Some(checkpoint))
    };
    // Tiles are durable before the previous head is replaced. A failed
    // checkpoint leaves the published head untouched.
    head.write(&request.out)?;
    drop(lock);
    Ok(HeadReport {
        head,
        tiles,
        checkpoint,
    })
}

/// What `ledger show` needs.
#[derive(Debug, Clone)]
pub struct ShowRequest {
    /// The JSON Lines log.
    pub log: PathBuf,
    /// A module (`PETSc/3.25.0-foss-2026.1`) or a software name (`PETSc`).
    pub package: Option<String>,
    /// Print the records as JSON instead of a table.
    pub json: bool,
}

/// What `ledger show` found.
#[derive(Debug, Clone)]
pub struct ShowReport {
    /// Matching records, newest first.
    pub records: Vec<Value>,
    /// What the command prints.
    pub stdout: String,
}

/// List records, newest first, optionally for one package.
pub fn show(request: &ShowRequest) -> Result<ShowReport> {
    let entries = read_log(&request.log)?;
    let matches = |entry: &Entry| match &request.package {
        None => true,
        Some(name) => {
            let module = entry.module();
            module == name || module.split('/').next() == Some(name.as_str())
        }
    };
    let selected = entries
        .iter()
        .rev()
        .filter(|entry| matches(entry))
        .collect::<Vec<_>>();
    let records = selected
        .iter()
        .map(|entry| Value::Object(entry.record.clone()))
        .collect::<Vec<_>>();
    let stdout = if request.json {
        let mut text = serde_json::to_string_pretty(&records)?;
        text.push('\n');
        text
    } else {
        let mut text = String::from("index\tts\taction\tstage\ttarget\tmodule\tactor\n");
        for entry in &selected {
            let field = |name: &str| {
                entry
                    .record
                    .get(name)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            let _ = writeln!(
                text,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                entry.index,
                field("ts"),
                field("action"),
                field("stage"),
                field("target"),
                field("module"),
                field("actor")
            );
        }
        let _ = writeln!(text, "{} of {} records", selected.len(), entries.len());
        text
    };
    Ok(ShowReport { records, stdout })
}

/// Which proof `ledger verify` checks.
#[derive(Debug, Clone)]
pub enum VerifyMode {
    /// Record `record` is in the signed head `head`.
    Inclusion {
        /// Leaf number.
        record: usize,
        /// Head file.
        head: PathBuf,
    },
    /// The signed head `to` extends the signed head `from`.
    Consistency {
        /// The earlier head file.
        from: PathBuf,
        /// The later head file.
        to: PathBuf,
    },
}

/// What `ledger verify` needs.
#[derive(Debug, Clone)]
pub struct VerifyRequest {
    /// The JSON Lines log.
    pub log: PathBuf,
    /// The public key heads must be signed by.
    pub public_key: PathBuf,
    /// The proof to check.
    pub mode: VerifyMode,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else derived from the log.
    pub origin: Option<String>,
}

/// A proof that checked.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// `inclusion` or `consistency`.
    pub kind: String,
    /// The proof nodes, lower-case hex, innermost first.
    pub proof: Vec<String>,
    /// Entries in the tile log, which extends the head.
    pub tiles_size: u64,
    /// The tile log's root, lower-case hex.
    pub tiles_root: String,
    /// Links that do not name an earlier record of the same module and
    /// target, from [`link_problems`]. They do not fail the proof.
    pub links: Vec<LinkProblem>,
    /// What the command prints.
    pub stdout: String,
}

/// Check an inclusion or consistency proof computed from the log against
/// signed heads, then that the tile log extends the head and holds the
/// same lines. Any failure is an error. The report also lists the links
/// that [`link_problems`] finds, which is not an error here.
pub fn verify(request: &VerifyRequest) -> Result<VerifyReport> {
    let trusted = read_public_key(&request.public_key)?;
    let entries = read_log(&request.log)?;
    let all = leaves(&entries);
    let mut report = verify_proof(request, &trusted, &entries, &all)?;
    report.links = link_problems(&entries);
    let (size, root) = match &request.mode {
        VerifyMode::Inclusion { head, .. } => {
            let head = SignedHead::read(head)?;
            (head.size, head.root)
        }
        VerifyMode::Consistency { to, .. } => {
            let to = SignedHead::read(to)?;
            (to.size, to.root)
        }
    };
    if entries.is_empty() && request.origin.is_none() {
        // A size-0 head over an empty log was signed without a checkpoint,
        // and there is no record to derive an origin from: nothing to audit.
        report.tiles_size = 0;
        report.tiles_root = root;
        return Ok(report);
    }
    let origin = crate::ledger_tiles::origin(entries.first(), request.origin.as_deref())?;
    let dir = crate::ledger_tiles::tiles_dir(&request.log, request.tiles.as_deref());
    let (tiles_size, tiles_root) =
        crate::ledger_tiles::audit(&entries, &dir, size, &root, &origin, &trusted)?;
    let _ = writeln!(
        report.stdout,
        "tile log size {tiles_size} root {tiles_root} extends the head and holds the same lines"
    );
    report.tiles_size = tiles_size;
    report.tiles_root = tiles_root;
    Ok(report)
}

fn verify_proof(
    request: &VerifyRequest,
    trusted: &VerifyingKey,
    entries: &[Entry],
    all: &[[u8; 32]],
) -> Result<VerifyReport> {
    match &request.mode {
        VerifyMode::Inclusion { record, head } => {
            let head = SignedHead::read(head)?;
            head.check(trusted)?;
            if head.size > all.len() {
                bail!(
                    "head covers {} records but the ledger has {}",
                    head.size,
                    all.len()
                );
            }
            if *record >= head.size {
                bail!(
                    "record {record} is past the head, which covers {} records",
                    head.size
                );
            }
            let covered = &all[..head.size];
            let proof = rfc9162::inclusion_proof(covered, *record)
                .ok_or_else(|| anyhow!("no inclusion proof for record {record}"))?;
            if !rfc9162::verify_inclusion(&covered[*record], *record, head.size, &proof, &head.root)
            {
                bail!(
                    "record {record} is not in the head of size {} root {}",
                    head.size,
                    head.root
                );
            }
            Ok(VerifyReport {
                kind: "inclusion".to_string(),
                proof: proof.iter().map(|node| rfc9162::hex(node)).collect(),
                tiles_size: 0,
                tiles_root: String::new(),
                links: Vec::new(),
                stdout: format!(
                    "record {record} id {} is in the head of size {} root {}\n",
                    entries[*record].id, head.size, head.root
                ),
            })
        }
        VerifyMode::Consistency { from, to } => {
            let from = SignedHead::read(from)?;
            let to = SignedHead::read(to)?;
            from.check(trusted).context("--from head")?;
            to.check(trusted).context("--to head")?;
            if from.size > to.size {
                bail!(
                    "the --from head covers {} records and the --to head {}; a log only grows",
                    from.size,
                    to.size
                );
            }
            if to.size > all.len() {
                bail!(
                    "the --to head covers {} records but the ledger has {}",
                    to.size,
                    all.len()
                );
            }
            let covered = &all[..to.size];
            let proof = if from.size == 0 {
                // The empty tree is a prefix of every tree; the only thing to
                // check is that the earlier head is the empty head.
                if from.root != rfc9162::hex(&rfc9162::root(&[])) {
                    bail!("the --from head has size 0 but not the empty root");
                }
                if rfc9162::hex(&rfc9162::root(covered)) != to.root {
                    bail!("the ledger does not hash to the --to head");
                }
                Vec::new()
            } else {
                let proof = rfc9162::consistency_proof(covered, from.size)
                    .ok_or_else(|| anyhow!("no consistency proof from size {}", from.size))?;
                if !rfc9162::verify_consistency(from.size, &from.root, to.size, &to.root, &proof) {
                    bail!(
                        "the head of size {} root {} does not extend the head of size {} root {}",
                        to.size,
                        to.root,
                        from.size,
                        from.root
                    );
                }
                proof
            };
            Ok(VerifyReport {
                kind: "consistency".to_string(),
                proof: proof.iter().map(|node| rfc9162::hex(node)).collect(),
                tiles_size: 0,
                tiles_root: String::new(),
                links: Vec::new(),
                stdout: format!(
                    "the head of size {} root {} extends the head of size {} root {}\n",
                    to.size, to.root, from.size, from.root
                ),
            })
        }
    }
}

/// Kind string of a standalone ledger inclusion proof packet.
pub const PROOF_PACKET_KIND: &str = "eb-stack-ledger-proof";

/// Standalone JSON inclusion proof packet verifying one record against a
/// signed head without shipping the whole ledger file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofPacket {
    /// Wire format version, always `1`.
    pub schema_version: u32,
    /// Always [`PROOF_PACKET_KIND`].
    pub kind: String,
    /// Canonical JSON line of the proven record, without its trailing newline.
    pub record_line: String,
    /// Zero-based leaf index of `record_line` in the log.
    pub index: usize,
    /// RFC 9162 §2.1.3.2 inclusion proof hashes, lower-case hex, innermost first.
    pub proof: Vec<String>,
    /// Signed Merkle tree head covering `index`.
    pub head: SignedHead,
}

/// What `ledger prove` needs.
#[derive(Debug, Clone)]
pub struct ProveRequest {
    /// The JSON Lines log.
    pub log: PathBuf,
    /// Leaf number of the record to prove.
    pub record: usize,
    /// Signed head covering `record`.
    pub head: PathBuf,
    /// Optional Ed25519 public key to check `head` against before exporting.
    pub public_key: Option<PathBuf>,
    /// Optional output path for the standalone JSON proof packet.
    pub out: Option<PathBuf>,
}

/// What `ledger prove` produced.
#[derive(Debug, Clone)]
pub struct ProveReport {
    /// The structured proof packet.
    pub packet: ProofPacket,
    /// Serialized JSON of `packet`, ending with a newline.
    pub json: String,
    /// Summary line for stdout when `--out` is written.
    pub stdout: String,
}

/// Export a standalone RFC 9162 inclusion proof packet for `request.record`
/// against `request.head`, self-checking the proof against the head's root
/// (and signature when `request.public_key` is provided).
pub fn prove(request: &ProveRequest) -> Result<ProveReport> {
    let entries = read_log(&request.log)?;
    let head = SignedHead::read(&request.head)?;
    if head.domain != DOMAIN {
        bail!("head domain is {:?}, not {DOMAIN}", head.domain);
    }
    if let Some(public_key) = &request.public_key {
        let trusted = read_public_key(public_key)?;
        head.check(&trusted)?;
    }
    let all = leaves(&entries);
    if head.size > all.len() {
        bail!(
            "head covers {} records but the ledger has {}",
            head.size,
            all.len()
        );
    }
    if request.record >= head.size {
        bail!(
            "record {} is past the head, which covers {} records",
            request.record,
            head.size
        );
    }
    let covered = &all[..head.size];
    let proof = rfc9162::inclusion_proof(covered, request.record)
        .ok_or_else(|| anyhow!("no inclusion proof for record {}", request.record))?;
    if !rfc9162::verify_inclusion(
        &covered[request.record],
        request.record,
        head.size,
        &proof,
        &head.root,
    ) {
        bail!(
            "record {} is not in the head of size {} root {}",
            request.record,
            head.size,
            head.root
        );
    }
    let record_id = entries[request.record].id.clone();
    let packet = ProofPacket {
        schema_version: 1,
        kind: PROOF_PACKET_KIND.to_string(),
        record_line: entries[request.record].line.clone(),
        index: request.record,
        proof: proof.iter().map(|node| rfc9162::hex(node)).collect(),
        head,
    };
    let mut json = serde_json::to_string(&packet)?;
    json.push('\n');
    let stdout = if let Some(out) = &request.out {
        let paths = LedgerPaths::of(&request.log)?;
        check_head_target(out, &paths, None)?;
        replace_file(out, json.as_bytes())
            .with_context(|| format!("write proof {}", out.display()))?;
        format!(
            "wrote inclusion proof for record {} id {} (head size {} root {}) to {}\n",
            request.record,
            record_id,
            packet.head.size,
            packet.head.root,
            out.display()
        )
    } else {
        json.clone()
    };
    Ok(ProveReport {
        packet,
        json,
        stdout,
    })
}

/// What `ledger ingest-bot` needs.
#[derive(Debug, Clone)]
pub struct IngestBotRequest {
    /// The JSON Lines log. Created when absent.
    pub log: PathBuf,
    /// EESSI bot build artifact tarball (`.tar.gz`, `.tgz`, `.tar.zst`, `.tar`) or unpacked directory.
    pub tarball: PathBuf,
    /// Optional `.meta.txt` or JSON metadata file alongside the tarball.
    pub meta: Option<PathBuf>,
    /// Stack identifier (`2026.06`).
    pub stack: String,
    /// Microarchitecture target (`x86_64/amd/zen4`). Inferred from tarball paths when omitted.
    pub target: Option<String>,
    /// Actor writing the record (`eessi-bot-software-layer`, `stratum0/ingest`).
    pub actor: String,
    /// CVMFS mount prefix (`/cvmfs/software.example.org`, `/cvmfs/software.eessi.io`).
    pub prefix: String,
    /// Optional execution route (`native`, `kvm`, `qemu`).
    pub route: Option<String>,
    /// Optional reason text.
    pub reason: Option<String>,
    /// Optional RFC 3339 UTC timestamp override.
    pub ts: Option<String>,
    /// Expected head file before the first append.
    pub expect_head: Option<PathBuf>,
    /// Ed25519 PKCS#8 PEM key to sign the new head with.
    pub key: Option<PathBuf>,
    /// Where to write the new signed head. Needs `key`.
    pub head_out: Option<PathBuf>,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else derived from the log. Used with `key`.
    pub origin: Option<String>,
    /// Print the appended records as JSON.
    pub json: bool,
}

/// What `ledger ingest-bot` wrote.
#[derive(Debug, Clone)]
pub struct IngestBotReport {
    /// Appended `install` records, in module order.
    pub appended: Vec<AppendReport>,
    /// CLI stdout.
    pub stdout: String,
}

#[derive(Debug, Clone)]
struct ScannedBotModule {
    module: String,
    name: String,
    version: String,
    rel_prefix: String,
    modulefile_sha256: String,
}

type BotArtifactFiles = Vec<(String, Vec<u8>)>;

/// Maximum size for a single `.lua` modulefile or `.eb` easyconfig inside a bot
/// tarball so streaming ingestion stays bounded even on huge archives.
const MAX_BOT_METADATA_BYTES: u64 = 16 * 1024 * 1024;

/// True when `rel` is one of the metadata paths `ingest_bot` inspects
/// (`modules/all/<Name>/<Version>.lua` or `software/<Name>/<Version>/easybuild/*.eb`).
fn is_bot_metadata_path(rel: &str) -> bool {
    let mod_split = if let Some(after) = rel.strip_prefix("modules/all/") {
        Some(after)
    } else {
        rel.find("/modules/all/")
            .map(|idx| &rel[idx + "/modules/all/".len()..])
    };
    if let Some(after) = mod_split {
        if let Some(mod_id) = after.strip_suffix(".lua") {
            if let Some((name, ver)) = mod_id.split_once('/') {
                if !name.is_empty()
                    && !ver.is_empty()
                    && !ver.contains('/')
                    && !name.starts_with('.')
                    && !ver.starts_with('.')
                {
                    return true;
                }
            }
        }
    }
    let sw_after = if let Some(after) = rel.strip_prefix("software/") {
        Some(after)
    } else {
        rel.rfind("/software/")
            .map(|idx| &rel[idx + "/software/".len()..])
    };
    if let Some(after) = sw_after {
        let parts: Vec<&str> = after.split('/').collect();
        if parts.len() == 4
            && parts[2] == "easybuild"
            && parts[3].ends_with(".eb")
            && !parts[3].starts_with('.')
        {
            return true;
        }
    }
    false
}

fn stream_file_sha256_and_magic(path: &Path) -> Result<(String, [u8; 4], usize)> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open bot tarball {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut magic = [0u8; 4];
    let mut magic_len = 0usize;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("read bot tarball {}", path.display()))?;
        if n == 0 {
            break;
        }
        if magic_len < magic.len() {
            let take = (magic.len() - magic_len).min(n);
            magic[magic_len..magic_len + take].copy_from_slice(&buf[..take]);
            magic_len += take;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((hex, magic, magic_len))
}

fn read_bot_tar_metadata<R: Read>(reader: R, path: &Path) -> Result<BotArtifactFiles> {
    let mut archive = tar::Archive::new(reader);
    let mut files = Vec::new();
    for entry in archive
        .entries()
        .with_context(|| format!("read tar entries from {}", path.display()))?
    {
        let entry = entry.with_context(|| format!("read tar entry in {}", path.display()))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .with_context(|| format!("tar entry path in {}", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        let rel = rel
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if !is_bot_metadata_path(&rel) {
            continue;
        }
        let mut bytes = Vec::new();
        entry
            .take(MAX_BOT_METADATA_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read tar entry {rel} in {}", path.display()))?;
        if bytes.len() as u64 > MAX_BOT_METADATA_BYTES {
            bail!(
                "tar metadata entry {rel} in {} exceeds {MAX_BOT_METADATA_BYTES} bytes",
                path.display()
            );
        }
        files.push((rel, bytes));
    }
    Ok(files)
}

fn read_bot_artifact_files(path: &Path) -> Result<(String, BotArtifactFiles)> {
    if path.is_dir() {
        let mut files = Vec::new();
        collect_dir_files(path, path, &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let mut hasher = Sha256::new();
        for (rel, bytes) in &files {
            hasher.update(rel.as_bytes());
            hasher.update([0u8]);
            hasher.update(bytes);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(&mut hex, "{b:02x}");
        }
        return Ok((hex, files));
    }
    let (artifact_sha256, magic, magic_len) = stream_file_sha256_and_magic(path)?;
    let files = if magic_len >= 2 && magic[..2] == [0x1f, 0x8b] {
        let file = std::fs::File::open(path)
            .with_context(|| format!("open gzip tarball {}", path.display()))?;
        let decoder = flate2::read::MultiGzDecoder::new(std::io::BufReader::new(file));
        read_bot_tar_metadata(decoder, path)?
    } else if magic_len >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        let mut child = std::process::Command::new("zstd")
            .args(["-d", "-c", "--"])
            .arg(path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("run zstd -d -c on {}", path.display()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("zstd stdout pipe unavailable"))?;
        let read_res = read_bot_tar_metadata(std::io::BufReader::new(stdout), path);
        let output = child
            .wait_with_output()
            .with_context(|| format!("wait for zstd -d -c on {}", path.display()))?;
        if !output.status.success() {
            bail!(
                "zstd -d -c {} failed: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        read_res?
    } else {
        let file = std::fs::File::open(path)
            .with_context(|| format!("open tar archive {}", path.display()))?;
        read_bot_tar_metadata(std::io::BufReader::new(file), path)?
    };
    Ok((artifact_sha256, files))
}

fn collect_dir_files(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("read dir {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let ftype = entry.file_type()?;
        if ftype.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if ftype.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
            out.push((rel, bytes));
        }
    }
    Ok(())
}

fn parse_bot_meta(path: &Path) -> Result<Map<String, Value>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read bot metadata {}", path.display()))?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let Value::Object(map) = serde_json::from_str::<Value>(trimmed)
            .with_context(|| format!("parse JSON metadata {}", path.display()))?
        else {
            bail!("bot metadata {} is not a JSON object", path.display());
        };
        return Ok(map);
    }
    let mut map = Map::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or(line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        if !key.is_empty() && !val.is_empty() {
            map.insert(key.to_string(), Value::String(val.to_string()));
        }
    }
    Ok(map)
}

fn infer_target_from_prefix(rel_prefix: &str, meta: &Map<String, Value>) -> Option<String> {
    if let Some((_, after)) = rel_prefix.split_once("software/linux/") {
        let trimmed = after.trim_matches('/');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    for key in ["target", "arch_target", "software_subdir"] {
        if let Some(val) = meta.get(key).and_then(Value::as_str) {
            let cleaned = val.trim_matches('/').strip_prefix("linux/").unwrap_or(val);
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

/// Ingest an `eessi-bot-software-layer` tarball (or unpacked directory) and
/// append one `install` record per module under `modules/all/<Name>/<Version>.lua`.
pub fn ingest_bot(request: &IngestBotRequest) -> Result<IngestBotReport> {
    let (artifact_sha256, files) = read_bot_artifact_files(&request.tarball)?;
    let meta = match &request.meta {
        Some(path) => parse_bot_meta(path)?,
        None => Map::new(),
    };
    let mut modules: std::collections::BTreeMap<String, ScannedBotModule> =
        std::collections::BTreeMap::new();
    let mut easyconfigs: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();

    for (rel, bytes) in &files {
        let mod_split = if let Some(after) = rel.strip_prefix("modules/all/") {
            Some(("", after))
        } else {
            rel.find("/modules/all/")
                .map(|idx| (&rel[..idx], &rel[idx + "/modules/all/".len()..]))
        };
        if let Some((rel_prefix, after)) = mod_split {
            if let Some(mod_id) = after.strip_suffix(".lua") {
                if let Some((name, ver)) = mod_id.split_once('/') {
                    if !name.is_empty()
                        && !ver.is_empty()
                        && !ver.contains('/')
                        && !name.starts_with('.')
                        && !ver.starts_with('.')
                    {
                        modules.insert(
                            mod_id.to_string(),
                            ScannedBotModule {
                                module: mod_id.to_string(),
                                name: name.to_string(),
                                version: ver.to_string(),
                                rel_prefix: rel_prefix.trim_matches('/').to_string(),
                                modulefile_sha256: sha256_hex(bytes),
                            },
                        );
                    }
                }
            }
        }
        let sw_after = if let Some(after) = rel.strip_prefix("software/") {
            Some(after)
        } else {
            rel.rfind("/software/")
                .map(|idx| &rel[idx + "/software/".len()..])
        };
        if let Some(after) = sw_after {
            let parts: Vec<&str> = after.split('/').collect();
            if parts.len() == 4
                && parts[2] == "easybuild"
                && parts[3].ends_with(".eb")
                && !parts[3].starts_with('.')
            {
                let mod_id = format!("{}/{}", parts[0], parts[1]);
                easyconfigs.insert(mod_id, (parts[3].to_string(), sha256_hex(bytes)));
            }
        }
    }

    if modules.is_empty() {
        bail!(
            "no modules/all/<Name>/<Version>.lua entries found in {}",
            request.tarball.display()
        );
    }

    let tarball_name = request
        .tarball
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| request.tarball.display().to_string());
    let base_prefix = request.prefix.trim_end_matches('/');
    let mut appended = Vec::new();

    for (idx, (_, m)) in modules.into_iter().enumerate() {
        let target = match &request.target {
            Some(t) if !t.trim().is_empty() => t.trim().to_string(),
            _ => infer_target_from_prefix(&m.rel_prefix, &meta).ok_or_else(|| {
                crate::cli_parse::usage(
                    "pass --target <arch> (could not infer target from tarball paths or --meta)",
                )
            })?,
        };
        let root_prefix = if m.rel_prefix.is_empty() || base_prefix.ends_with(&m.rel_prefix) {
            base_prefix.to_string()
        } else {
            format!("{base_prefix}/{}", m.rel_prefix)
        };
        let location = format!("{root_prefix}/software/{}/{}", m.name, m.version);
        let modulefile_path = format!("{root_prefix}/modules/all/{}.lua", m.module);

        let mut build = meta.clone();
        build.insert(
            "event_id".to_string(),
            Value::String(format!(
                "eb-stack-ingest-bot/{artifact_sha256}/{target}/{}",
                m.module
            )),
        );
        build.insert("tarball".to_string(), Value::String(tarball_name.clone()));
        build.insert(
            "tarball_sha256".to_string(),
            Value::String(artifact_sha256.clone()),
        );

        let mut rec = Map::new();
        if let Some(ts) = &request.ts {
            rec.insert("ts".to_string(), Value::String(ts.clone()));
        }
        rec.insert("actor".to_string(), Value::String(request.actor.clone()));
        rec.insert("stack".to_string(), Value::String(request.stack.clone()));
        rec.insert("target".to_string(), Value::String(target));
        rec.insert("module".to_string(), Value::String(m.module.clone()));
        rec.insert("location".to_string(), Value::String(location));
        rec.insert("action".to_string(), Value::String("install".to_string()));
        rec.insert("stage".to_string(), Value::String("finished".to_string()));
        if let Some(route) = &request.route {
            rec.insert("route".to_string(), Value::String(route.clone()));
        }
        if let Some(reason) = &request.reason {
            rec.insert("reason".to_string(), Value::String(reason.clone()));
        }
        let mut mf = Map::new();
        mf.insert("path".to_string(), Value::String(modulefile_path));
        mf.insert("sha256".to_string(), Value::String(m.modulefile_sha256));
        rec.insert("modulefile".to_string(), Value::Object(mf));
        if let Some((eb_file, eb_sha256)) = easyconfigs.get(&m.module) {
            let mut eb = Map::new();
            eb.insert("file".to_string(), Value::String(eb_file.clone()));
            eb.insert("sha256".to_string(), Value::String(eb_sha256.clone()));
            rec.insert("easyconfig".to_string(), Value::Object(eb));
        }
        rec.insert("build".to_string(), Value::Object(build));

        let report = append_value(&AppendValueRequest {
            log: request.log.clone(),
            record: Value::Object(rec),
            label: format!("ingest-bot {}", m.module),
            expect_head: if idx == 0 {
                request.expect_head.clone()
            } else {
                None
            },
            key: request.key.clone(),
            head_out: request.head_out.clone(),
            tiles: request.tiles.clone(),
            origin: request.origin.clone(),
        })?;
        appended.push(report);
    }

    let stdout = if request.json {
        let docs: Vec<Value> = appended
            .iter()
            .filter_map(|r| serde_json::from_str::<Value>(&r.line).ok())
            .collect();
        serde_json::to_string_pretty(&docs)? + "\n"
    } else {
        let mut out = String::new();
        for r in &appended {
            let _ = writeln!(out, "{}", r.summary());
        }
        out
    };
    Ok(IngestBotReport { appended, stdout })
}

/// What `ledger move` needs.
#[derive(Debug, Clone)]
pub struct MoveRequest {
    /// The JSON Lines log. Created when absent.
    pub log: PathBuf,
    /// Stack identifier (`2026.06`).
    pub stack: String,
    /// Microarchitecture target (`x86_64/amd/zen4`).
    pub target: String,
    /// Module identifier (`QuantumESPRESSO/7.5-foss-2026.1`).
    pub module: String,
    /// Actor writing the record.
    pub actor: String,
    /// New destination location (`/cvmfs/software.example.org/...`).
    pub location: String,
    /// Optional old GPFS location; when set without `moved_from`, appends a `retire`
    /// record first and links its `id` as `moved_from`.
    pub from_location: Option<String>,
    /// Existing `retire` or prior `install` record `id` in `log`.
    pub moved_from: Option<String>,
    /// Existing destination `install` record `id` in `log` (for example from `ledger ingest-bot`).
    pub moved_to: Option<String>,
    /// Optional reason text.
    pub reason: Option<String>,
    /// Optional execution route (`native`, `kvm`, `qemu`).
    pub route: Option<String>,
    /// Optional RFC 3339 UTC timestamp override.
    pub ts: Option<String>,
    /// Expected head file before appending.
    pub expect_head: Option<PathBuf>,
    /// Ed25519 PKCS#8 PEM key to sign the new head with.
    pub key: Option<PathBuf>,
    /// Where to write the new signed head. Needs `key`.
    pub head_out: Option<PathBuf>,
    /// The tile log, else the log's path with `.tiles`.
    pub tiles: Option<PathBuf>,
    /// The checkpoint origin, else derived from the log. Used with `key`.
    pub origin: Option<String>,
    /// Print the appended record(s) as JSON.
    pub json: bool,
}

/// What `ledger move` wrote.
#[derive(Debug, Clone)]
pub struct MoveReport {
    /// The `retire` record appended when `--from-location` was given without `--moved-from`.
    pub retired: Option<AppendReport>,
    /// The `move` record linking the retirement and the destination install.
    pub moved: AppendReport,
    /// CLI stdout.
    pub stdout: String,
}

/// Record a module migration from a site GPFS location to a CVMFS repository,
/// verifying any referenced `--moved-from` / `--moved-to` record ids in `--log`.
pub fn move_module(request: &MoveRequest) -> Result<MoveReport> {
    if request.from_location.is_none() && request.moved_from.is_none() && request.moved_to.is_none()
    {
        return Err(crate::cli_parse::usage(
            "pass at least one of --from-location, --moved-from, or --moved-to",
        ));
    }
    if request.moved_from.is_some() || request.moved_to.is_some() {
        let entries = read_log(&request.log)?;
        let existing_ids: std::collections::BTreeSet<&str> =
            entries.iter().map(|e| e.id.as_str()).collect();
        if let Some(from_id) = &request.moved_from {
            if !existing_ids.contains(from_id.as_str()) {
                bail!(
                    "--moved-from {from_id} does not exist in ledger {}",
                    request.log.display()
                );
            }
        }
        if let Some(to_id) = &request.moved_to {
            if !existing_ids.contains(to_id.as_str()) {
                bail!(
                    "--moved-to {to_id} does not exist in ledger {}",
                    request.log.display()
                );
            }
        }
    }

    let mut expect_head = request.expect_head.clone();
    let retired = if request.moved_from.is_none() {
        if let Some(from_loc) = &request.from_location {
            let mut retire_rec = Map::new();
            if let Some(ts) = &request.ts {
                retire_rec.insert("ts".to_string(), Value::String(ts.clone()));
            }
            retire_rec.insert("actor".to_string(), Value::String(request.actor.clone()));
            retire_rec.insert("stack".to_string(), Value::String(request.stack.clone()));
            retire_rec.insert("target".to_string(), Value::String(request.target.clone()));
            retire_rec.insert("module".to_string(), Value::String(request.module.clone()));
            retire_rec.insert("location".to_string(), Value::String(from_loc.clone()));
            retire_rec.insert("action".to_string(), Value::String("retire".to_string()));
            retire_rec.insert("stage".to_string(), Value::String("finished".to_string()));
            if let Some(to_id) = &request.moved_to {
                retire_rec.insert("moved_to".to_string(), Value::String(to_id.clone()));
            }
            if let Some(reason) = &request.reason {
                retire_rec.insert("reason".to_string(), Value::String(reason.clone()));
            }
            if let Some(route) = &request.route {
                retire_rec.insert("route".to_string(), Value::String(route.clone()));
            }
            let mut build = Map::new();
            build.insert(
                "event_id".to_string(),
                Value::String(format!(
                    "eb-stack-move-retire/{}/{}/{from_loc}->{}",
                    request.target, request.module, request.location
                )),
            );
            retire_rec.insert("build".to_string(), Value::Object(build));
            let rep = append_value(&AppendValueRequest {
                log: request.log.clone(),
                record: Value::Object(retire_rec),
                label: format!("move retire {}", request.module),
                expect_head: expect_head.take(),
                key: request.key.clone(),
                head_out: request.head_out.clone(),
                tiles: request.tiles.clone(),
                origin: request.origin.clone(),
            })?;
            Some(rep)
        } else {
            None
        }
    } else {
        None
    };

    let resolved_moved_from = request
        .moved_from
        .clone()
        .or_else(|| retired.as_ref().map(|r| r.id.clone()));

    let mut move_rec = Map::new();
    if let Some(ts) = &request.ts {
        move_rec.insert("ts".to_string(), Value::String(ts.clone()));
    }
    move_rec.insert("actor".to_string(), Value::String(request.actor.clone()));
    move_rec.insert("stack".to_string(), Value::String(request.stack.clone()));
    move_rec.insert("target".to_string(), Value::String(request.target.clone()));
    move_rec.insert("module".to_string(), Value::String(request.module.clone()));
    move_rec.insert(
        "location".to_string(),
        Value::String(request.location.clone()),
    );
    move_rec.insert("action".to_string(), Value::String("move".to_string()));
    move_rec.insert("stage".to_string(), Value::String("finished".to_string()));
    if let Some(from_id) = &resolved_moved_from {
        move_rec.insert("moved_from".to_string(), Value::String(from_id.clone()));
    }
    if let Some(to_id) = &request.moved_to {
        move_rec.insert("moved_to".to_string(), Value::String(to_id.clone()));
    }
    if let Some(reason) = &request.reason {
        move_rec.insert("reason".to_string(), Value::String(reason.clone()));
    }
    if let Some(route) = &request.route {
        move_rec.insert("route".to_string(), Value::String(route.clone()));
    }
    let mut build = Map::new();
    build.insert(
        "event_id".to_string(),
        Value::String(format!(
            "eb-stack-move/{}/{}/{}/{}",
            request.target,
            request.module,
            resolved_moved_from.as_deref().unwrap_or("-"),
            request.moved_to.as_deref().unwrap_or(&request.location),
        )),
    );
    move_rec.insert("build".to_string(), Value::Object(build));

    let moved = append_value(&AppendValueRequest {
        log: request.log.clone(),
        record: Value::Object(move_rec),
        label: format!("move {}", request.module),
        expect_head,
        key: request.key.clone(),
        head_out: request.head_out.clone(),
        tiles: request.tiles.clone(),
        origin: request.origin.clone(),
    })?;

    let stdout = if request.json {
        let mut docs = Vec::new();
        if let Some(ret) = &retired {
            if let Ok(v) = serde_json::from_str::<Value>(&ret.line) {
                docs.push(v);
            }
        }
        if let Ok(v) = serde_json::from_str::<Value>(&moved.line) {
            docs.push(v);
        }
        serde_json::to_string_pretty(&docs)? + "\n"
    } else {
        let mut out = String::new();
        if let Some(ret) = &retired {
            let _ = writeln!(out, "{}", ret.summary());
        }
        let _ = writeln!(out, "{}", moved.summary());
        out
    };
    Ok(MoveReport {
        retired,
        moved,
        stdout,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(unix)]
    #[test]
    fn sync_directory_refuses_a_fifo_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let fifo = temp.path().join("ledger-dir");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let (send, recv) = std::sync::mpsc::channel();
        let probe = fifo.clone();
        std::thread::spawn(move || {
            let _ = send.send(sync_directory(&probe).is_err());
        });
        let refused = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("sync_directory returns on a FIFO");
        assert!(refused);
        sync_directory(temp.path()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sync_directory_follows_a_directory_symlink_and_refuses_a_fifo_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        sync_directory(&alias).unwrap();
        let fifo = temp.path().join("fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let link = temp.path().join("fifo-link");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(sync_directory(&link).is_err());
        });
        let refused = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("sync_directory returns on a symlink to a FIFO");
        assert!(refused);
    }

    #[cfg(unix)]
    #[test]
    fn record_lock_refuses_a_fifo_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("ledger.jsonl");
        let mut lock_name = log.as_os_str().to_owned();
        lock_name.push(".posix-lock");
        assert!(std::process::Command::new("mkfifo")
            .arg(&lock_name)
            .status()
            .unwrap()
            .success());
        let request = AppendValueRequest {
            log,
            record: record("demo", "2026-01-01T00:00:00Z"),
            label: "fifo".into(),
            expect_head: None,
            key: None,
            head_out: None,
            tiles: None,
            origin: None,
        };
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let message = format!("{:#}", append_value(&request).unwrap_err());
            let _ = send.send(message);
        });
        let message = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("append returns on a record-lock FIFO");
        assert!(message.contains("not a regular file"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn tile_writer_lock_refuses_a_fifo_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("tiles");
        std::fs::create_dir(&dir).unwrap();
        let mut lock_name = dir.canonicalize().unwrap().into_os_string();
        lock_name.push(".writer-lock");
        assert!(std::process::Command::new("mkfifo")
            .arg(&lock_name)
            .status()
            .unwrap()
            .success());
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let message = match tile_writer_lock(&dir) {
                Err(error) => format!("{error:#}"),
                Ok(_) => "tile writer lock opened a FIFO".to_string(),
            };
            let _ = send.send(message);
        });
        let message = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("tile writer lock returns on a FIFO");
        assert!(message.contains("not a regular file"), "{message}");
    }

    fn record(module: &str, ts: &str) -> Value {
        json!({
            "ts": ts,
            "actor": "jenkins/run/1",
            "stack": "2026.06",
            "target": "x86_64/amd/zen4",
            "module": module,
            "location": format!("/cvmfs/software.eessi.io/{module}"),
            "action": "install",
        })
    }

    #[test]
    fn canonical_json_sorts_keys_and_drops_whitespace() {
        let value: Value =
            serde_json::from_str(r#"{ "b" : [1, {"y": 2, "x": "é\n"}], "a": null }"#).unwrap();
        assert_eq!(
            canonical(&value).unwrap(),
            r#"{"a":null,"b":[1,{"x":"é\n","y":2}]}"#
        );
    }

    #[test]
    fn canonical_json_refuses_floats() {
        assert!(canonical(&json!({"a": 1.5})).is_err());
    }

    #[test]
    fn a_sealed_record_parses_back() {
        let entry =
            seal_record(&record("zlib/1.3.1", "2026-11-03T10:00:00Z"), 0, "unused").unwrap();
        let parsed = parse_log(&format!("{}\n", entry.line)).unwrap();
        assert_eq!(parsed[0].id, entry.id);
        assert_eq!(parsed[0].line, entry.line);
    }

    #[test]
    fn build_inodes_peak_is_a_whole_number() {
        let mut with_peak = record("CP2K/2025.2-foss-2025a", "2026-11-03T10:00:00Z");
        with_peak["build"] = json!({"job": "site/4411", "inodes_peak": 412_345});
        let entry = seal_record(&with_peak, 0, "unused").unwrap();
        assert_eq!(entry.record["build"]["inodes_peak"], 412_345);
        let mut negative = with_peak.clone();
        negative["build"]["inodes_peak"] = json!(-1);
        let error = seal_record(&negative, 0, "unused").unwrap_err().to_string();
        assert!(error.contains("build.inodes_peak"), "{error}");
        let mut text = with_peak.clone();
        text["build"]["inodes_peak"] = json!("many");
        assert!(seal_record(&text, 0, "unused").is_err());
        // A build object without the field, and a build string, still pass.
        let mut plain = with_peak.clone();
        plain["build"] = json!("log sha256:00");
        assert!(seal_record(&plain, 0, "unused").is_ok());
    }

    #[test]
    fn a_missing_ts_is_filled() {
        let mut bare = record("zlib/1.3.1", "x");
        bare.as_object_mut().unwrap().remove("ts");
        let entry = seal_record(&bare, 0, "2026-11-03T10:00:00Z").unwrap();
        assert_eq!(entry.record["ts"], "2026-11-03T10:00:00Z");
    }

    #[test]
    fn records_outside_the_format_are_refused() {
        let mut unknown = record("zlib/1.3.1", "2026-11-03T10:00:00Z");
        unknown["licence_key"] = json!("secret");
        assert!(seal_record(&unknown, 0, "").is_err());
        let mut action = record("zlib/1.3.1", "2026-11-03T10:00:00Z");
        action["action"] = json!("reinstall");
        assert!(seal_record(&action, 0, "").is_err());
        let local = record("zlib/1.3.1", "2026-11-03T10:00:00+01:00");
        assert!(seal_record(&local, 0, "").is_err());
        let mut correction = record("zlib/1.3.1", "2026-11-03T10:00:00Z");
        correction["action"] = json!("correction");
        assert!(seal_record(&correction, 0, "").is_err());
        let wrong_index = {
            let mut value = record("zlib/1.3.1", "2026-11-03T10:00:00Z");
            value["index"] = json!(4);
            value
        };
        assert!(seal_record(&wrong_index, 0, "").is_err());
    }

    #[test]
    fn a_line_out_of_canonical_form_is_refused() {
        let entry = seal_record(&record("zlib/1.3.1", "2026-11-03T10:00:00Z"), 0, "").unwrap();
        let spaced = entry.line.replacen(':', ": ", 1);
        assert!(parse_log(&format!("{spaced}\n")).is_err());
        assert!(parse_log(&entry.line).is_err(), "no trailing newline");
    }

    #[test]
    fn a_head_signature_binds_domain_size_root_and_time() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let entry = seal_record(&record("zlib/1.3.1", "2026-11-03T10:00:00Z"), 0, "").unwrap();
        let head = SignedHead::sign(&[entry], &key, "2026-11-03T10:00:00Z");
        head.check(&key.verifying_key()).unwrap();
        for tamper in [
            SignedHead {
                size: 2,
                ..head.clone()
            },
            SignedHead {
                ts: "2026-11-04T10:00:00Z".to_string(),
                ..head.clone()
            },
            SignedHead {
                domain: "deedar-log-v1".to_string(),
                ..head.clone()
            },
        ] {
            assert!(tamper.check(&key.verifying_key()).is_err());
        }
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(head.check(&other.verifying_key()).is_err());
        assert!(
            SignedHead::material(1, &head.root, &head.ts).starts_with(b"eb-stack-ledger-v1\t1\t")
        );
    }

    /// Whether a second guard taken in this process waits for `first`.
    #[cfg(unix)]
    fn second_guard_waits(first: LockMode, second: LockMode) {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        let root = tempfile::tempdir().unwrap();
        let log = root.path().join("stack.jsonl");
        std::fs::write(&log, "").unwrap();
        let open = || OpenOptions::new().read(true).open(&log).unwrap();
        let held = LedgerLock::acquire_as(&open(), &log, first).unwrap();
        let taken = Arc::new(AtomicBool::new(false));
        let waiter = {
            let (log, taken, file) = (log.clone(), Arc::clone(&taken), open());
            std::thread::spawn(move || {
                let guard = LedgerLock::acquire_as(&file, &log, second).unwrap();
                taken.store(true, Ordering::SeqCst);
                drop(guard);
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !taken.load(Ordering::SeqCst),
            "a second guard in the same process shared the record lock"
        );
        drop(held);
        waiter.join().unwrap();
        assert!(taken.load(Ordering::SeqCst));
    }

    #[cfg(unix)]
    #[test]
    fn a_signer_in_the_writer_process_waits_for_the_writer() {
        second_guard_waits(LockMode::Write, LockMode::Read);
    }

    #[cfg(unix)]
    #[test]
    fn signers_in_one_process_do_not_share_the_record_lock() {
        second_guard_waits(LockMode::Read, LockMode::Read);
    }

    #[cfg(unix)]
    #[test]
    fn a_writer_in_the_signer_process_waits_for_the_signer() {
        second_guard_waits(LockMode::Read, LockMode::Write);
    }

    #[test]
    fn ingest_bot_and_move_link_stratum0_install_and_site_retirement() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("records.ndjson");
        let tarball = dir
            .path()
            .join("eessi-2026.06-software-linux-x86_64-amd-zen4-1700000000.tar.gz");
        let meta = dir
            .path()
            .join("eessi-2026.06-software-linux-x86_64-amd-zen4-1700000000.meta.txt");

        std::fs::write(
            &meta,
            "repo_name = software.example.org\npr_id = 42\narch_target = linux/x86_64/amd/zen4\n",
        )
        .unwrap();

        let mut tar_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);
            let add_file = |builder: &mut tar::Builder<flate2::write::GzEncoder<&mut Vec<u8>>>,
                            path: &str,
                            body: &[u8]| {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, body).unwrap();
            };
            add_file(
                &mut builder,
                "2026.06/software/linux/x86_64/amd/zen4/modules/all/QuantumESPRESSO/7.5-foss-2026.1.lua",
                b"whatis('QuantumESPRESSO 7.5')\n",
            );
            add_file(
                &mut builder,
                "2026.06/software/linux/x86_64/amd/zen4/software/QuantumESPRESSO/7.5-foss-2026.1/easybuild/QuantumESPRESSO-7.5-foss-2026.1.eb",
                b"name = 'QuantumESPRESSO'\nversion = '7.5'\n",
            );
            builder.into_inner().unwrap().finish().unwrap();
        }
        std::fs::write(&tarball, &tar_buf).unwrap();

        let ingested = ingest_bot(&IngestBotRequest {
            log: log.clone(),
            tarball,
            meta: Some(meta),
            stack: "2026.06".into(),
            target: None,
            actor: "eessi-bot-software-layer/pr-42".into(),
            prefix: "/cvmfs/software.example.org".into(),
            route: Some("native".into()),
            reason: Some("Promote QuantumESPRESSO to Stratum 0".into()),
            ts: Some("2026-12-05T12:00:00Z".into()),
            expect_head: None,
            key: None,
            head_out: None,
            tiles: None,
            origin: None,
            json: false,
        })
        .unwrap();
        assert_eq!(ingested.appended.len(), 1);
        let install_id = ingested.appended[0].id.clone();

        let moved = move_module(&MoveRequest {
            log: log.clone(),
            stack: "2026.06".into(),
            target: "x86_64/amd/zen4".into(),
            module: "QuantumESPRESSO/7.5-foss-2026.1".into(),
            actor: "site-maintainer/migration".into(),
            location:
                "/cvmfs/software.example.org/2026.06/software/linux/x86_64/amd/zen4/software/QuantumESPRESSO/7.5-foss-2026.1"
                    .into(),
            from_location: Some(
                "/opt/site/RHEL9/EB_production/2026/software/QuantumESPRESSO/7.5-foss-2026.1"
                    .into(),
            ),
            moved_from: None,
            moved_to: Some(install_id.clone()),
            reason: Some("Migrate QuantumESPRESSO from site GPFS to CVMFS".into()),
            route: None,
            ts: Some("2026-12-05T12:05:00Z".into()),
            expect_head: None,
            key: None,
            head_out: None,
            tiles: None,
            origin: None,
            json: false,
        })
        .unwrap();

        let retire_id = moved.retired.as_ref().unwrap().id.clone();
        let entries = read_log(&log).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].record["action"], "install");
        assert_eq!(entries[1].record["action"], "retire");
        assert_eq!(entries[1].record["moved_to"], install_id.as_str());
        assert_eq!(entries[2].record["action"], "move");
        assert_eq!(entries[2].record["moved_from"], retire_id.as_str());
        assert_eq!(entries[2].record["moved_to"], install_id.as_str());
    }

    fn signing_fixture() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        PathBuf,
    ) {
        use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let root = tempfile::tempdir().unwrap();
        let keys = tempfile::tempdir().unwrap();
        let log = root.path().join("log.jsonl");
        let head = root.path().join("head.json");
        let key_path = keys.path().join("key.pem");
        let key = SigningKey::from_bytes(&[9u8; 32]);
        std::fs::write(
            &key_path,
            key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        (root, keys, log, head, key_path)
    }

    fn append_install(
        log: &Path,
        head: &Path,
        key: &Path,
        module: &str,
        expect: Option<&Path>,
    ) -> anyhow::Result<AppendReport> {
        append_value(&AppendValueRequest {
            log: log.to_path_buf(),
            record: record(module, "2026-11-03T10:00:00Z"),
            label: module.into(),
            expect_head: expect.map(Path::to_path_buf),
            key: Some(key.to_path_buf()),
            head_out: Some(head.to_path_buf()),
            tiles: None,
            origin: None,
        })
    }

    #[test]
    fn an_unsigned_expect_head_is_not_extended() {
        let (_root, _keys, log, head, key_path) = signing_fixture();
        append_install(&log, &head, &key_path, "zlib/1.3.1", None).unwrap();
        let mut forged: SignedHead =
            serde_json::from_slice(&std::fs::read(&head).unwrap()).unwrap();
        forged.signature = "0".repeat(128);
        let forged_path = head.with_file_name("forged.json");
        forged.write(&forged_path).unwrap();
        let error = append_install(&log, &head, &key_path, "bzip2/1.0.8", Some(&forged_path))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("does not verify") || error.contains("signature"),
            "{error}"
        );
        let published: SignedHead = serde_json::from_slice(&std::fs::read(&head).unwrap()).unwrap();
        assert_eq!(published.size, 1);
    }

    #[test]
    fn sign_head_refuses_a_shrunk_log_and_keeps_the_previous_head() {
        let (_root, _keys, log, head, key_path) = signing_fixture();
        append_install(&log, &head, &key_path, "zlib/1.3.1", None).unwrap();
        let before = std::fs::read(&head).unwrap();
        std::fs::write(&log, "").unwrap();
        let error = sign_head(&HeadRequest {
            log: log.clone(),
            key: key_path,
            out: head.clone(),
            ts: Some("2026-11-03T12:00:00Z".into()),
            tiles: None,
            origin: None,
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("shrunk") || error.contains("refusing"),
            "{error}"
        );
        assert_eq!(std::fs::read(&head).unwrap(), before);
    }
}
