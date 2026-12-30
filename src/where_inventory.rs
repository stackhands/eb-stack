//! Signed, world-readable per-shard module inventories and fast cross-target
//! module lookup (`eb-stack where` / `eb-stack stack inventory`).
//!
//! Each build shard writes an Ed25519-signed JSON inventory
//! (`<out-dir>/shards/<target>/<shard>.json`, schema `eb-stack-inventory-v1`)
//! into a world-readable `noarch` location visible from every login and compute
//! node. `eb-stack where MODULE[/VERSION]` reads those inventories, verifies
//! signatures, merges shards per target, and reports which node types have or
//! lack the module — automatically accelerating through the static Zig
//! `eb-where` companion binary when available, with a byte-compatible pure-Rust
//! engine built in.

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ledger::read_public_key;
use crate::modulerc::parse_modulerc;

/// Schema version tag stored in every shard inventory document.
pub const SCHEMA_VERSION: &str = "eb-stack-inventory-v1";

/// Signature domain separation tag (distinct from `eb-stack-ledger-v1`).
pub const SIGNATURE_DOMAIN: &str = "eb-stack-inventory-v1";

/// Environment variable for the default shared inventory root directory.
pub const INVENTORY_DIR_ENV: &str = "EB_STACK_INVENTORY_DIR";

/// Environment variable for the default trusted Ed25519 public key path.
pub const INVENTORY_PUBKEY_ENV: &str = "EB_STACK_INVENTORY_PUBKEY";

/// Environment variable pointing to an explicit `eb-where` Zig binary path.
pub const EB_WHERE_BIN_ENV: &str = "EB_WHERE_BIN";

/// Modulefile flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModuleKind {
    /// Lmod Lua modulefile (`.lua`).
    Lua,
    /// Legacy TCL modulefile.
    Tcl,
}

impl ModuleKind {
    /// Lowercase wire string (`"lua"` or `"tcl"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lua => "lua",
            Self::Tcl => "tcl",
        }
    }
}

/// Whether a shard inventory covers one hardware target (`arch`) or is shared
/// across every node type (`noarch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Per-node-type hardware tree.
    Arch,
    /// Shared tree mounted on every node type.
    Noarch,
}

impl Scope {
    /// Lowercase wire string (`"arch"` or `"noarch"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arch => "arch",
            Self::Noarch => "noarch",
        }
    }
}

/// One installed modulefile recorded in a shard inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRecord {
    /// Content digest (`"sha256:<64 lowercase hex>"`).
    pub digest: String,
    /// Modulefile flavor (`lua` or `tcl`).
    pub kind: ModuleKind,
    /// Module name (directory under `modules/all`), e.g. `HDF5`.
    pub module: String,
    /// Path relative to the walked module root, e.g. `HDF5/1.14.6-gompi-2026.1.lua`.
    pub path: String,
    /// Module version string, e.g. `2026.4-foss-2026.1`.
    pub version: String,
}

/// One Lmod `module_version("Name/full", "alias")` alias entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleAlias {
    /// Short name Lmod answers to, e.g. `Java/21`.
    pub alias: String,
    /// Target `Name/version`, e.g. `Java/21.0.8`.
    pub full: String,
}

/// Inline Ed25519 signature over the canonical shard inventory payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureBlock {
    /// Always `"ed25519"`.
    pub algorithm: String,
    /// Always [`SIGNATURE_DOMAIN`].
    pub domain: String,
    /// SHA-256 hex digest of the canonical compact payload JSON.
    pub payload_sha256: String,
    /// 64 lowercase hex characters of the Ed25519 public key.
    pub public_key: String,
    /// 128 lowercase hex characters of the Ed25519 signature.
    pub sig: String,
}

/// One shard inventory JSON document (`<inventory-dir>/shards/<target>/<shard>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardInventory {
    /// Lmod aliases discovered under the walked module trees.
    #[serde(default)]
    pub aliases: Vec<ModuleAlias>,
    /// RFC 3339 UTC generation timestamp.
    pub generated_at: String,
    /// Installed modulefile records.
    pub modules: Vec<ModuleRecord>,
    /// Tool identifier that wrote the file.
    pub producer: String,
    /// Must equal [`SCHEMA_VERSION`].
    pub schema: String,
    /// `arch` or `noarch`.
    pub scope: Scope,
    /// Build shard identifier (`shard-01`, `prelude`, `full`, ...).
    pub shard: String,
    /// Optional Ed25519 signature block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureBlock>,
    /// Hardware target label or `noarch`.
    pub target: String,
    /// Logical module tree path recorded for provenance.
    pub tree: String,
}

impl ShardInventory {
    /// Sort `modules` and `aliases` into canonical order and deduplicate exact
    /// duplicates in place.
    pub fn canonicalize(&mut self) {
        self.modules.sort_by(|a, b| {
            a.module
                .cmp(&b.module)
                .then_with(|| a.version.cmp(&b.version))
                .then_with(|| a.path.cmp(&b.path))
        });
        // Full equality only. Dropping a later row that shares the path but
        // carries another digest would let a signature cover one digest while
        // `where` reports the other.
        self.modules.dedup();

        self.aliases
            .sort_by(|a, b| a.alias.cmp(&b.alias).then_with(|| a.full.cmp(&b.full)));
        self.aliases.dedup();
    }
}

fn conflicting_module_rows(inv: &ShardInventory) -> Result<()> {
    let mut modules = inv.modules.clone();
    modules.sort_by(|a, b| {
        a.module
            .cmp(&b.module)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.path.cmp(&b.path))
    });
    for pair in modules.windows(2) {
        let same_path = pair[0].module == pair[1].module
            && pair[0].version == pair[1].version
            && pair[0].path == pair[1].path;
        if same_path && (pair[0].digest != pair[1].digest || pair[0].kind != pair[1].kind) {
            bail!(
                "shard inventory {}/{} has conflicting records for {} {} at {}",
                inv.target,
                inv.shard,
                pair[0].module,
                pair[0].version,
                pair[0].path
            );
        }
    }
    Ok(())
}

/// Optional target metadata loaded from `targets.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInfo {
    /// Target identifier (`x86_64-zen2`, `x86_64-zen4`, ...).
    #[serde(default)]
    pub name: String,
    /// Optional human-readable label.
    #[serde(default)]
    pub label: String,
    /// Optional module tree path.
    #[serde(default)]
    pub tree: String,
    /// Optional Slurm partition names serving this target.
    #[serde(default)]
    pub partitions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct TargetsTomlFile {
    #[serde(default)]
    targets: BTreeMap<String, TargetInfo>,
}

/// Validate a `target` or `shard` path component: non-empty, <= 128 bytes,
/// ASCII `[A-Za-z0-9._-]`, never starting with `.` and never containing `..`.
#[must_use]
pub fn is_valid_component(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.starts_with('.') || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Read an Ed25519 signing key from PKCS#8 PEM or 64 hex characters (raw seed),
/// refusing keys located inside `out_dir`.
pub fn read_inventory_signing_key(path: &Path, out_dir: Option<&Path>) -> Result<SigningKey> {
    if let Some(out) = out_dir {
        let key_abs = path
            .canonicalize()
            .or_else(|_| std::path::absolute(path))
            .with_context(|| format!("resolve signing key {}", path.display()))?;
        let out_abs = out
            .canonicalize()
            .or_else(|_| std::path::absolute(out))
            .with_context(|| format!("resolve output directory {}", out.display()))?;
        if key_abs.starts_with(&out_abs) {
            bail!(
                "signing key {} lies inside output directory {}; keep private keys outside the shared inventory tree",
                path.display(),
                out.display()
            );
        }
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("read signing key {}", path.display()))?;
    let trimmed = text.trim();
    if let Some(raw) = decode_hex_32(trimmed) {
        return Ok(SigningKey::from_bytes(&raw));
    }
    SigningKey::from_pkcs8_pem(trimmed).map_err(|error| {
        anyhow!(
            "signing key {} is neither Ed25519 PKCS#8 PEM nor 64 hex characters: {error}",
            path.display()
        )
    })
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for i in 0..32 {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_64(text: &str) -> Option<[u8; 64]> {
    if text.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    let bytes = text.as_bytes();
    for i in 0..64 {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Produce the exact canonical compact JSON payload (all fields except
/// `"signature"`, sorted keys at every object level), byte-identical to
/// `zig_common.inventory.canonicalPayloadJson`.
pub fn canonical_payload_json(inv: &ShardInventory) -> Result<String> {
    let mut clone = inv.clone();
    clone.canonicalize();
    clone.signature = None;
    // Serde struct fields are declared in strict ASCII alphabetical order at
    // every struct (`ShardInventory`, `ModuleRecord`, `ModuleAlias`).
    serde_json::to_string(&clone).context("serialize canonical inventory payload")
}

fn signing_message(payload_sha256_hex: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 1 + payload_sha256_hex.len());
    msg.extend_from_slice(SIGNATURE_DOMAIN.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(payload_sha256_hex.as_bytes());
    msg
}

/// Sign `inv` in place with `key` under [`SIGNATURE_DOMAIN`].
pub fn sign_inventory(inv: &mut ShardInventory, key: &SigningKey) -> Result<()> {
    inv.canonicalize();
    conflicting_module_rows(inv)?;
    let payload = canonical_payload_json(inv)?;
    let digest = encode_hex(&Sha256::digest(payload.as_bytes()));
    let msg = signing_message(&digest);
    let sig: Signature = key.sign(&msg);
    inv.signature = Some(SignatureBlock {
        algorithm: "ed25519".to_string(),
        domain: SIGNATURE_DOMAIN.to_string(),
        payload_sha256: digest,
        public_key: encode_hex(key.verifying_key().as_bytes()),
        sig: encode_hex(&sig.to_bytes()),
    });
    Ok(())
}

/// The usage error for a required signature with no trusted key.
///
/// Every inventory file carries the public key of whoever signed it. A
/// signature checked against that key shows the file is intact, not who wrote
/// it, so anyone who can write the file can sign it. Requiring a signature
/// therefore needs a key from outside the file.
pub fn require_signature_needs_key() -> anyhow::Error {
    crate::cli_parse::usage(format!(
        "--require-signature needs a trusted public key: pass --public-key or set \
         {INVENTORY_PUBKEY_ENV}; the key inside an inventory file cannot vouch for that file"
    ))
}

/// Fail when a verification covered no shard inventory.
///
/// `shards` is what [`load_inventory_dir`] returned. An empty or mistyped
/// directory, or a target filter that matches nothing, has verified nothing,
/// and that is a failure, not a pass.
pub fn require_verified_shards(
    shards: &[ShardInventory],
    inventory_dir: &Path,
    targets_filter: &[String],
) -> Result<()> {
    if !shards.is_empty() {
        return Ok(());
    }
    if targets_filter.is_empty() {
        bail!(
            "no shard inventory to verify under {}",
            inventory_dir.display()
        );
    }
    bail!(
        "no shard inventory to verify under {} for target(s) {}",
        inventory_dir.display(),
        targets_filter.join(", ")
    );
}

/// Verify the schema, canonical payload digest, and Ed25519 signature of `inv`.
///
/// With `trusted_key`, the inventory must be signed by that key. Without it,
/// an unsigned inventory passes and a signed one is checked against the key
/// it carries, which detects damage only. `require_signature` without
/// `trusted_key` is the usage error [`require_signature_needs_key`].
pub fn verify_inventory(
    inv: &ShardInventory,
    trusted_key: Option<&VerifyingKey>,
    require_signature: bool,
) -> Result<()> {
    if require_signature && trusted_key.is_none() {
        return Err(require_signature_needs_key());
    }
    if inv.schema != SCHEMA_VERSION {
        bail!("unsupported inventory schema '{}'", inv.schema);
    }
    conflicting_module_rows(inv)?;
    if !is_valid_component(&inv.target) || !is_valid_component(&inv.shard) {
        bail!(
            "invalid inventory target/shard component ('{}' / '{}')",
            inv.target,
            inv.shard
        );
    }
    let Some(sb) = &inv.signature else {
        if trusted_key.is_some() || require_signature {
            bail!("shard inventory {}/{} is unsigned", inv.target, inv.shard);
        }
        return Ok(());
    };
    if sb.algorithm != "ed25519" || sb.domain != SIGNATURE_DOMAIN {
        bail!(
            "shard inventory {}/{} has invalid signature algorithm/domain",
            inv.target,
            inv.shard
        );
    }
    let embedded_raw = decode_hex_32(&sb.public_key).ok_or_else(|| {
        anyhow!(
            "invalid signature public_key hex in {}/{}",
            inv.target,
            inv.shard
        )
    })?;
    let embedded_pk = VerifyingKey::from_bytes(&embedded_raw).map_err(|e| {
        anyhow!(
            "invalid Ed25519 public key in {}/{}: {e}",
            inv.target,
            inv.shard
        )
    })?;

    if let Some(tk) = trusted_key {
        if tk.as_bytes() != &embedded_raw {
            bail!(
                "shard inventory {}/{} signed by untrusted key {}",
                inv.target,
                inv.shard,
                sb.public_key
            );
        }
    }

    let payload = canonical_payload_json(inv)?;
    let actual_hex = encode_hex(&Sha256::digest(payload.as_bytes()));
    if actual_hex != sb.payload_sha256 {
        bail!(
            "shard inventory {}/{} payload digest mismatch (tampered or corrupt)",
            inv.target,
            inv.shard
        );
    }

    let sig_raw = decode_hex_64(&sb.sig)
        .ok_or_else(|| anyhow!("invalid signature hex in {}/{}", inv.target, inv.shard))?;
    let sig = Signature::from_bytes(&sig_raw);
    let msg = signing_message(&actual_hex);
    let verifier = trusted_key.unwrap_or(&embedded_pk);
    verifier.verify(&msg, &sig).map_err(|e| {
        anyhow!(
            "shard inventory {}/{} Ed25519 signature verification failed: {e}",
            inv.target,
            inv.shard
        )
    })
}

/// Options for scanning Lmod module trees into a [`ShardInventory`].
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Hardware target label or `noarch`.
    pub target: String,
    /// Build shard identifier.
    pub shard: String,
    /// Optional explicit scope override.
    pub scope: Option<Scope>,
    /// Optional logical tree path stored in metadata.
    pub tree: Option<String>,
    /// Optional RFC 3339 UTC timestamp.
    pub generated_at: Option<String>,
    /// Producer string.
    pub producer: String,
    /// Optional allow-list of `Name` or `Name/version` strings.
    pub only_filter: Option<BTreeSet<String>>,
}

/// Parse an `--only-list` file containing `Name/version`, `Name`, or
/// `Name-version.eb` lines.
#[must_use]
pub fn parse_only_list(text: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(mut tok) = trimmed.split_whitespace().next() else {
            continue;
        };
        if let Some(stem) = tok.strip_suffix(".eb") {
            let converted = easyconfig_stem_to_module(stem);
            set.insert(converted);
            continue;
        }
        if let Some(s) = tok.strip_suffix(".lua") {
            tok = s;
        }
        set.insert(tok.to_string());
    }
    set
}

fn easyconfig_stem_to_module(stem: &str) -> String {
    let bytes = stem.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' {
            let c = bytes[i + 1];
            let is_ver = c.is_ascii_digit()
                || (c == b'v' && i + 2 < bytes.len() && bytes[i + 2].is_ascii_digit());
            if is_ver {
                return format!("{}/{}", &stem[..i], &stem[i + 1..]);
            }
        }
    }
    stem.to_string()
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", encode_hex(&hasher.finalize())))
}

fn walk_module_dir(
    dir: &Path,
    module_name: &str,
    sub_prefix: &str,
    only_filter: Option<&BTreeSet<String>>,
    modules: &mut Vec<ModuleRecord>,
    aliases: &mut Vec<ModuleAlias>,
) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let path = entry.path();
        if name == ".modulerc.lua" {
            if let Ok(text) = fs::read_to_string(&path) {
                for al in parse_modulerc(&text) {
                    aliases.push(ModuleAlias {
                        alias: al.alias,
                        full: al.full,
                    });
                }
            }
            continue;
        }
        if name.is_empty() || name.starts_with('.') || name.ends_with('~') {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            let next_prefix = if sub_prefix.is_empty() {
                name.to_string()
            } else {
                format!("{sub_prefix}/{name}")
            };
            walk_module_dir(
                &path,
                module_name,
                &next_prefix,
                only_filter,
                modules,
                aliases,
            )?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let (ver_leaf, kind) = if let Some(stem) = name.strip_suffix(".lua") {
            (stem, ModuleKind::Lua)
        } else {
            (name, ModuleKind::Tcl)
        };
        if ver_leaf.is_empty() {
            continue;
        }
        let version = if sub_prefix.is_empty() {
            ver_leaf.to_string()
        } else {
            format!("{sub_prefix}/{ver_leaf}")
        };
        if let Some(flt) = only_filter {
            let full = format!("{module_name}/{version}");
            if !flt.contains(module_name) && !flt.contains(&full) {
                continue;
            }
        }
        let digest = sha256_file(&path)?;
        let rel_path = if sub_prefix.is_empty() {
            format!("{module_name}/{name}")
        } else {
            format!("{module_name}/{sub_prefix}/{name}")
        };
        modules.push(ModuleRecord {
            digest,
            kind,
            module: module_name.to_string(),
            path: rel_path,
            version,
        });
    }
    Ok(())
}

/// Scan one or more Lmod module trees into a canonical [`ShardInventory`].
pub fn scan_modules_dirs(modules_dirs: &[PathBuf], opts: &ScanOptions) -> Result<ShardInventory> {
    if !is_valid_component(&opts.target) || !is_valid_component(&opts.shard) {
        bail!(
            "invalid target '{}' or shard '{}' (allowed: [A-Za-z0-9._-], no leading '.' or '..')",
            opts.target,
            opts.shard
        );
    }
    if modules_dirs.is_empty() {
        bail!("at least one --modules-dir is required");
    }
    let scope = opts.scope.unwrap_or_else(|| {
        if opts.target == "noarch" {
            Scope::Noarch
        } else {
            Scope::Arch
        }
    });

    let mut modules = Vec::new();
    let mut aliases = Vec::new();
    for root in modules_dirs {
        for entry in fs::read_dir(root).with_context(|| format!("read {}", root.display()))? {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let path = entry.path();
            if name == ".modulerc.lua" {
                if let Ok(text) = fs::read_to_string(&path) {
                    for al in parse_modulerc(&text) {
                        aliases.push(ModuleAlias {
                            alias: al.alias,
                            full: al.full,
                        });
                    }
                }
                continue;
            }
            if name.is_empty() || name.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            walk_module_dir(
                &path,
                name,
                "",
                opts.only_filter.as_ref(),
                &mut modules,
                &mut aliases,
            )?;
        }
    }

    let generated_at = opts
        .generated_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
    let tree = opts
        .tree
        .clone()
        .unwrap_or_else(|| modules_dirs[0].display().to_string());

    let mut inv = ShardInventory {
        aliases,
        generated_at,
        modules,
        producer: opts.producer.clone(),
        schema: SCHEMA_VERSION.to_string(),
        scope,
        shard: opts.shard.clone(),
        signature: None,
        target: opts.target.clone(),
        tree,
    };
    inv.canonicalize();
    Ok(inv)
}

/// Atomically write `inv` to `<out_dir>/shards/<target>/<shard>.json` with
/// explicit world-readable permissions (`0o644`) and `sync_all()`.
pub fn write_shard_inventory(out_dir: &Path, inv: &ShardInventory) -> Result<PathBuf> {
    if !is_valid_component(&inv.target) || !is_valid_component(&inv.shard) {
        bail!("invalid target '{}' or shard '{}'", inv.target, inv.shard);
    }
    let target_dir = out_dir.join("shards").join(&inv.target);
    fs::create_dir_all(&target_dir).with_context(|| format!("create {}", target_dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out_dir.join("shards"), fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o755));
    }

    let mut json = serde_json::to_string(inv)?;
    json.push('\n');

    let final_path = target_dir.join(format!("{}.json", inv.shard));
    let tmp_path = target_dir.join(format!(".{}.json.tmp.{}", inv.shard, std::process::id()));
    let _ = fs::remove_file(&tmp_path);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("create temp inventory {}", tmp_path.display()))?;
    file.write_all(json.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, &final_path)
        .with_context(|| format!("rename {} -> {}", tmp_path.display(), final_path.display()))?;
    if let Ok(dir_handle) = File::open(&target_dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(final_path)
}

/// Parse an optional `targets.toml` mapping `[targets.<name>]`.
pub fn parse_targets_toml(text: &str) -> Result<Vec<TargetInfo>> {
    let parsed: TargetsTomlFile = toml::from_str(text).context("parse targets.toml")?;
    let mut out = Vec::with_capacity(parsed.targets.len());
    for (name, mut info) in parsed.targets {
        if !is_valid_component(&name) {
            bail!("invalid target name '{name}' in targets.toml");
        }
        info.name = name;
        out.push(info);
    }
    Ok(out)
}

/// Load `targets.toml` from an explicit path or `<inventory_dir>/targets.toml`
/// if present.
pub fn load_targets_map(explicit: Option<&Path>, inventory_dir: &Path) -> Result<Vec<TargetInfo>> {
    let path = match explicit {
        Some(p) => p.to_path_buf(),
        None => {
            let candidate = inventory_dir.join("targets.toml");
            if !candidate.is_file() {
                return Ok(Vec::new());
            }
            candidate
        }
    };
    let text = fs::read_to_string(&path)
        .with_context(|| format!("read targets map {}", path.display()))?;
    parse_targets_toml(&text)
}

/// Options for loading and verifying shard inventories from disk.
#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// Optional trusted Ed25519 public key.
    pub trusted_key: Option<VerifyingKey>,
    /// Refuse unsigned shard files. Needs `trusted_key`: loading with this
    /// set and no trusted key is a usage error.
    pub require_signature: bool,
    /// Optional target filter (`noarch` shards are always included).
    pub targets_filter: Vec<String>,
}

fn target_wanted(filter: &[String], target: &str) -> bool {
    filter.is_empty() || target == "noarch" || filter.iter().any(|t| t == target)
}

fn load_shard_file(path: &Path, opts: &LoadOptions, out: &mut Vec<ShardInventory>) -> Result<()> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let inv: ShardInventory =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    if !target_wanted(&opts.targets_filter, &inv.target) {
        return Ok(());
    }
    verify_inventory(&inv, opts.trusted_key.as_ref(), opts.require_signature)
        .with_context(|| format!("verify {}", path.display()))?;
    // Keep the rows the signature hashed, so `where` cannot report a digest
    // that canonicalize dropped.
    let mut inv = inv;
    inv.canonicalize();
    out.push(inv);
    Ok(())
}

/// Load and verify all shard inventory JSON files under `inventory_dir`.
///
/// `opts.require_signature` without `opts.trusted_key` is a usage error,
/// whether or not the directory holds a file.
pub fn load_inventory_dir(inventory_dir: &Path, opts: &LoadOptions) -> Result<Vec<ShardInventory>> {
    if opts.require_signature && opts.trusted_key.is_none() {
        return Err(require_signature_needs_key());
    }
    let mut out = Vec::new();
    let shards_dir = inventory_dir.join("shards");
    if shards_dir.is_dir() {
        for entry in
            fs::read_dir(&shards_dir).with_context(|| format!("read {}", shards_dir.display()))?
        {
            let entry = entry?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                if !target_wanted(&opts.targets_filter, name) {
                    continue;
                }
                for sub in fs::read_dir(&path)? {
                    let sub = sub?;
                    let sf = sub.file_name();
                    let Some(sn) = sf.to_str() else {
                        continue;
                    };
                    if sn.starts_with('.') || !sn.ends_with(".json") {
                        continue;
                    }
                    let sp = sub.path();
                    if sp.is_file() {
                        load_shard_file(&sp, opts, &mut out)?;
                    }
                }
            } else if meta.is_file() && name.ends_with(".json") {
                load_shard_file(&path, opts, &mut out)?;
            }
        }
    }
    for entry in
        fs::read_dir(inventory_dir).with_context(|| format!("read {}", inventory_dir.display()))?
    {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with('.') || !name.ends_with(".json") {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            load_shard_file(&path, opts, &mut out)?;
        }
    }
    Ok(out)
}

/// Wildcard glob matcher (`*` and `?`).
#[must_use]
pub fn glob_match(pattern: &str, text: &str, case_sensitive: bool) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len()
            && (p[pi] == b'?'
                || if case_sensitive {
                    p[pi] == t[ti]
                } else {
                    p[pi].eq_ignore_ascii_case(&t[ti])
                })
        {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Query matching options.
#[derive(Debug, Clone, Copy, Default)]
pub struct QueryOptions {
    /// Case-sensitive exact match for module and version.
    pub exact: bool,
    /// Substring match across module name or version.
    pub contains: bool,
}

fn str_eq(a: &str, b: &str, cs: bool) -> bool {
    if cs {
        a == b
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn str_starts_with(haystack: &str, prefix: &str, cs: bool) -> bool {
    if prefix.len() > haystack.len() {
        return false;
    }
    str_eq(&haystack[..prefix.len()], prefix, cs)
}

fn str_contains(haystack: &str, needle: &str, cs: bool) -> bool {
    if cs {
        haystack.contains(needle)
    } else {
        haystack
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    }
}

fn matches_query(query: &str, module: &str, version: &str, opts: QueryOptions) -> bool {
    let cs = opts.exact;
    let has_glob = query.contains('*') || query.contains('?');
    if let Some((q_mod, q_ver)) = query.split_once('/') {
        let mod_ok = if has_glob {
            glob_match(q_mod, module, cs)
        } else if opts.contains {
            str_contains(module, q_mod, cs)
        } else {
            str_eq(module, q_mod, cs)
        };
        if !mod_ok {
            return false;
        }
        if q_ver.is_empty() {
            return true;
        }
        if has_glob {
            return glob_match(q_ver, version, cs);
        }
        if opts.exact {
            return version == q_ver;
        }
        if opts.contains {
            return str_contains(version, q_ver, false);
        }
        return str_eq(version, q_ver, false) || str_starts_with(version, q_ver, false);
    }
    if has_glob {
        return glob_match(query, module, cs);
    }
    if opts.contains {
        return str_contains(module, query, cs) || str_contains(version, query, cs);
    }
    str_eq(module, query, cs)
}

/// One target occurrence of a matched `module/version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetHit {
    /// Target name (`x86_64-zen4`, `noarch`, ...).
    pub target: String,
    /// `arch` or `noarch`.
    pub scope: Scope,
    /// Shard that reported this module.
    pub shard: String,
    /// Relative modulefile path.
    pub path: String,
    /// Content digest (`sha256:...`).
    pub digest: String,
    /// RFC 3339 UTC timestamp of the shard inventory.
    pub generated_at: String,
    /// Logical tree root recorded in the shard inventory.
    pub tree: String,
    /// Present when matched through a `.modulerc.lua` alias.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via_alias: Option<String>,
}

/// Aggregated result for one `module/version` across all known targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhereEntry {
    /// Module name.
    pub module: String,
    /// Module version.
    pub version: String,
    /// True when present in a `noarch` shard (available on every node type).
    pub noarch: bool,
    /// Sorted target names that have this `module/version`.
    pub present: Vec<String>,
    /// Sorted known arch targets that lack this `module/version`.
    pub missing: Vec<String>,
    /// Detailed per-target hits.
    pub hits: Vec<TargetHit>,
}

/// Full structured answer for a `where` query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryResult {
    /// Query string passed by the caller.
    pub query: String,
    /// Inventory directory read.
    pub inventory_dir: String,
    /// Number of shard files loaded.
    pub shards_loaded: usize,
    /// Number of shard files older than `max_age_hours` (0 when unset).
    pub stale_shards: usize,
    /// Sorted list of all known `arch` targets.
    pub known_targets: Vec<String>,
    /// Matched `module/version` entries.
    pub matches: Vec<WhereEntry>,
}

/// Count shard inventories whose `generated_at` is older than `max_age_hours`.
#[must_use]
pub fn count_stale_shards(shards: &[ShardInventory], max_age_hours: Option<u64>) -> usize {
    let Some(hours) = max_age_hours else {
        return 0;
    };
    let now = Utc::now().timestamp();
    let limit = (hours as i64).saturating_mul(3600);
    shards
        .iter()
        .filter(|sh| {
            DateTime::parse_from_rfc3339(&sh.generated_at)
                .map(|dt| now - dt.timestamp() > limit)
                .unwrap_or(true)
        })
        .count()
}

/// Answer `where QUERY` over loaded `shards` and optional `target_map`.
#[must_use]
pub fn query_where(
    inventory_dir: &Path,
    shards: &[ShardInventory],
    target_map: &[TargetInfo],
    query: &str,
    opts: QueryOptions,
    max_age_hours: Option<u64>,
) -> QueryResult {
    let mut known_set = BTreeSet::new();
    for ti in target_map {
        if ti.name != "noarch" {
            known_set.insert(ti.name.clone());
        }
    }
    for sh in shards {
        if sh.scope == Scope::Arch && sh.target != "noarch" {
            known_set.insert(sh.target.clone());
        }
    }
    let known_targets: Vec<String> = known_set.into_iter().collect();

    let mut groups: BTreeMap<(String, String), BTreeMap<String, TargetHit>> = BTreeMap::new();
    for sh in shards {
        let mut alias_targets: BTreeMap<&str, &str> = BTreeMap::new();
        for al in &sh.aliases {
            if let Some((am, av)) = al.alias.split_once('/') {
                if matches_query(query, am, av, opts) {
                    alias_targets.insert(&al.full, &al.alias);
                }
            }
        }
        for m in &sh.modules {
            let mut matched = matches_query(query, &m.module, &m.version, opts);
            let mut via_alias = None;
            if !alias_targets.is_empty() {
                let full = format!("{}/{}", m.module, m.version);
                if let Some(&al_name) = alias_targets.get(full.as_str()) {
                    if !matched {
                        matched = true;
                        via_alias = Some(al_name.to_string());
                    } else if query.contains('/')
                        && al_name.eq_ignore_ascii_case(query)
                        && !full.eq_ignore_ascii_case(query)
                    {
                        via_alias = Some(al_name.to_string());
                    }
                }
            }
            if !matched {
                continue;
            }
            let hit = TargetHit {
                target: sh.target.clone(),
                scope: sh.scope,
                shard: sh.shard.clone(),
                path: m.path.clone(),
                digest: m.digest.clone(),
                generated_at: sh.generated_at.clone(),
                tree: sh.tree.clone(),
                via_alias,
            };
            let per_target = groups
                .entry((m.module.clone(), m.version.clone()))
                .or_default();
            match per_target.get(&hit.target) {
                Some(existing) if hit.generated_at < existing.generated_at => {}
                _ => {
                    per_target.insert(hit.target.clone(), hit);
                }
            }
        }
    }

    let mut matches = Vec::with_capacity(groups.len());
    for ((module, version), per_target) in groups {
        let hits: Vec<TargetHit> = per_target.into_values().collect();
        let noarch = hits.iter().any(|h| h.scope == Scope::Noarch);
        let present: Vec<String> = hits.iter().map(|h| h.target.clone()).collect();
        let missing = if noarch {
            Vec::new()
        } else {
            known_targets
                .iter()
                .filter(|kt| !present.contains(kt))
                .cloned()
                .collect()
        };
        matches.push(WhereEntry {
            module,
            version,
            noarch,
            present,
            missing,
            hits,
        });
    }

    QueryResult {
        query: query.to_string(),
        inventory_dir: inventory_dir.display().to_string(),
        shards_loaded: shards.len(),
        stale_shards: count_stale_shards(shards, max_age_hours),
        known_targets,
        matches,
    }
}

/// Summary row for `--targets` / `eb-where targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetSummary {
    /// Target identifier.
    pub target: String,
    /// `arch` or `noarch`.
    pub scope: Scope,
    /// Number of shard files loaded for this target.
    pub shards: usize,
    /// Total module records across those shards.
    pub modules: usize,
    /// Newest RFC 3339 timestamp among shards (empty when no shard loaded).
    pub newest: String,
    /// Logical tree path.
    pub tree: String,
}

/// Summarize targets present in `shards` and `target_map`.
#[must_use]
pub fn summarize_targets(
    shards: &[ShardInventory],
    target_map: &[TargetInfo],
) -> Vec<TargetSummary> {
    let mut map: BTreeMap<String, TargetSummary> = BTreeMap::new();
    for ti in target_map {
        map.insert(
            ti.name.clone(),
            TargetSummary {
                target: ti.name.clone(),
                scope: if ti.name == "noarch" {
                    Scope::Noarch
                } else {
                    Scope::Arch
                },
                shards: 0,
                modules: 0,
                newest: String::new(),
                tree: ti.tree.clone(),
            },
        );
    }
    for sh in shards {
        let entry = map
            .entry(sh.target.clone())
            .or_insert_with(|| TargetSummary {
                target: sh.target.clone(),
                scope: sh.scope,
                shards: 0,
                modules: 0,
                newest: String::new(),
                tree: sh.tree.clone(),
            });
        entry.shards += 1;
        entry.modules += sh.modules.len();
        entry.scope = sh.scope;
        if sh.generated_at > entry.newest {
            entry.newest = sh.generated_at.clone();
        }
        if entry.tree.is_empty() {
            entry.tree = sh.tree.clone();
        }
    }
    map.into_values().collect()
}

/// Verification summary for `--verify` / `eb-where verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// True when at least one shard was verified and none were stale.
    pub ok: bool,
    /// Number of shard files verified.
    pub shards: usize,
    /// Number of signed shard files.
    pub signed: usize,
    /// Total module records across verified shards.
    pub modules: usize,
    /// Number of stale shard files.
    pub stale: usize,
}

/// Format a [`QueryResult`] for human-readable terminal display.
#[must_use]
pub fn format_query_human(res: &QueryResult, target_map: &[TargetInfo], verbose: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if res.matches.is_empty() {
        let _ = writeln!(
            out,
            "no module matching '{}' found across {} shard(s)",
            res.query, res.shards_loaded
        );
        return out;
    }
    for ent in &res.matches {
        let _ = write!(out, "{}/{}", ent.module, ent.version);
        if let Some(alias) = ent.hits.first().and_then(|h| h.via_alias.as_deref()) {
            let _ = write!(out, " (via alias {alias})");
        }
        out.push_str("\n  present: ");
        if ent.noarch {
            out.push_str("noarch (all node types)");
            let extras: Vec<&str> = ent
                .present
                .iter()
                .map(String::as_str)
                .filter(|t| *t != "noarch")
                .collect();
            if !extras.is_empty() {
                let _ = write!(out, " [also: {}]", extras.join(", "));
            }
        } else {
            for (idx, pt) in ent.present.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(pt);
                if let Some(tm) = target_map.iter().find(|t| t.name == *pt) {
                    if !tm.partitions.is_empty() {
                        let _ = write!(out, " [{}]", tm.partitions.join(","));
                    }
                }
            }
        }
        out.push('\n');
        if !ent.missing.is_empty() {
            let _ = writeln!(out, "  missing: {}", ent.missing.join(", "));
        }
        if verbose {
            for h in &ent.hits {
                let _ = writeln!(
                    out,
                    "    - {} ({}, shard={}, at={})\n      path:   {}/{}\n      digest: {}",
                    h.target,
                    h.scope.as_str(),
                    h.shard,
                    h.generated_at,
                    h.tree.trim_end_matches('/'),
                    h.path,
                    h.digest
                );
            }
        }
    }
    out
}

/// Format a [`QueryResult`] as TSV rows (`module/version`, `target`, `scope`,
/// `shard`, `path`, `digest`, `generated_at`).
#[must_use]
pub fn format_query_tsv(res: &QueryResult) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for ent in &res.matches {
        for h in &ent.hits {
            let _ = writeln!(
                out,
                "{}/{}\t{}\t{}\t{}\t{}\t{}\t{}",
                ent.module,
                ent.version,
                h.target,
                h.scope.as_str(),
                h.shard,
                h.path,
                h.digest,
                h.generated_at
            );
        }
    }
    out
}

/// Locate the companion static Zig `eb-where` binary if installed.
///
/// Candidates, in order:
/// 1. the absolute path in `EB_WHERE_BIN`;
/// 2. `eb-where` beside the current `eb-stack` executable.
///
/// `PATH` is not searched. A candidate is used only when
/// [`helper_is_trusted`] accepts it; otherwise the Rust engine runs.
#[must_use]
pub fn find_eb_where_bin() -> Option<PathBuf> {
    if let Some(env_bin) = std::env::var_os(EB_WHERE_BIN_ENV) {
        let p = PathBuf::from(env_bin);
        if p.is_absolute() && helper_is_trusted(&p) {
            return Some(p);
        }
    }
    let exe = std::env::current_exe().ok()?;
    let sibling = exe.parent()?.join("eb-where");
    helper_is_trusted(&sibling).then_some(sibling)
}

/// Whether `path` may be executed as the `eb-where` helper.
///
/// The path is resolved first. The resolved file must be a regular file,
/// and both it and the directory that holds it must belong to root or to
/// the effective user and carry no group or other write bit. A helper that
/// another account could replace is refused.
#[must_use]
pub fn helper_is_trusted(path: &Path) -> bool {
    let Ok(real) = fs::canonicalize(path) else {
        return false;
    };
    let Some(dir) = real.parent() else {
        return false;
    };
    let Ok(file) = fs::symlink_metadata(&real) else {
        return false;
    };
    let Ok(holder) = fs::symlink_metadata(dir) else {
        return false;
    };
    file.file_type().is_file() && only_owner_writes(&file) && only_owner_writes(&holder)
}

#[cfg(unix)]
fn only_owner_writes(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` takes no argument, cannot fail, and touches no memory.
    let user = unsafe { libc::geteuid() };
    (meta.uid() == 0 || meta.uid() == user) && meta.mode() & 0o022 == 0
}

#[cfg(not(unix))]
fn only_owner_writes(_meta: &fs::Metadata) -> bool {
    false
}

/// Run the fast Zig `eb-where` companion binary directly (zero shell) with the
/// given argv and return `(exit_code, stdout, stderr)`.
pub fn run_zig_eb_where(bin: &Path, args: &[OsString]) -> Result<(i32, String, String)> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("execute Zig companion {}", bin.display()))?;
    let code = out.status.code().unwrap_or(2);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((code, stdout, stderr))
}

/// Resolve the public key from an optional CLI path or `EB_STACK_INVENTORY_PUBKEY`.
pub fn resolve_public_key(path: Option<&Path>) -> Result<Option<VerifyingKey>> {
    let resolved = match path {
        Some(p) => Some(p.to_path_buf()),
        None => std::env::var_os(INVENTORY_PUBKEY_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
    };
    match resolved {
        Some(p) => Ok(Some(read_public_key(&p)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sign_verify_and_tamper_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let mod_root = tmp.path().join("modules/all");
        fs::create_dir_all(mod_root.join("dask")).unwrap();
        fs::create_dir_all(mod_root.join("Java")).unwrap();
        fs::write(
            mod_root.join("dask/2026.1.0-foss-2026.1.lua"),
            "help([[dask]])\n",
        )
        .unwrap();
        fs::write(mod_root.join("Java/21.0.8.lua"), "help([[java]])\n").unwrap();
        fs::write(
            mod_root.join("Java/.modulerc.lua"),
            "module_version(\"Java/21.0.8\", \"21\")\n",
        )
        .unwrap();

        let key = SigningKey::from_bytes(&[0x11u8; 32]);
        let other = SigningKey::from_bytes(&[0x22u8; 32]);

        let mut inv = scan_modules_dirs(
            std::slice::from_ref(&mod_root),
            &ScanOptions {
                target: "x86_64-zen4".into(),
                shard: "shard-01".into(),
                scope: None,
                tree: Some("/opt/sw/zen4/modules/all".into()),
                generated_at: Some("2026-12-15T10:00:00Z".into()),
                producer: "eb-stack/test".into(),
                only_filter: None,
            },
        )
        .unwrap();
        sign_inventory(&mut inv, &key).unwrap();
        verify_inventory(&inv, Some(&key.verifying_key()), true).unwrap();
        assert!(verify_inventory(&inv, Some(&other.verifying_key()), true).is_err());

        let inv_dir = tmp.path().join("inv");
        let written = write_shard_inventory(&inv_dir, &inv).unwrap();
        assert!(written.is_file());

        let loaded = load_inventory_dir(
            &inv_dir,
            &LoadOptions {
                trusted_key: Some(key.verifying_key()),
                require_signature: true,
                targets_filter: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(loaded.len(), 1);

        let qr = query_where(
            &inv_dir,
            &loaded,
            &[],
            "Java/21",
            QueryOptions::default(),
            None,
        );
        assert_eq!(qr.matches.len(), 1);
        assert_eq!(qr.matches[0].version, "21.0.8");
        assert_eq!(qr.matches[0].hits[0].via_alias.as_deref(), Some("Java/21"));

        // Tamper with one byte -> verification must fail.
        let mut raw = fs::read_to_string(&written).unwrap();
        raw = raw.replacen("dask", "Dask", 1);
        fs::write(&written, raw).unwrap();
        assert!(load_inventory_dir(
            &inv_dir,
            &LoadOptions {
                trusted_key: Some(key.verifying_key()),
                require_signature: true,
                targets_filter: Vec::new(),
            }
        )
        .is_err());
    }

    #[test]
    fn noarch_and_missing_targets_reporting() {
        let tmp = tempfile::tempdir().unwrap();
        let z2 = tmp.path().join("z2");
        let z4 = tmp.path().join("z4");
        let noarch = tmp.path().join("noarch");
        fs::create_dir_all(z2.join("rasterio")).unwrap();
        fs::create_dir_all(z4.join("GROMACS")).unwrap();
        fs::create_dir_all(noarch.join("texlive")).unwrap();
        fs::write(z2.join("rasterio/1.4.3.lua"), "help([[r]])\n").unwrap();
        fs::write(z4.join("GROMACS/2026.4.lua"), "help([[g]])\n").unwrap();
        fs::write(noarch.join("texlive/20250308.lua"), "help([[t]])\n").unwrap();

        let inv_dir = tmp.path().join("inv");
        for (target, dir) in [("x86_64-zen2", z2), ("x86_64-zen4", z4), ("noarch", noarch)] {
            let inv = scan_modules_dirs(
                &[dir],
                &ScanOptions {
                    target: target.into(),
                    shard: "full".into(),
                    scope: None,
                    tree: None,
                    generated_at: Some("2026-12-15T10:00:00Z".into()),
                    producer: "eb-stack/test".into(),
                    only_filter: None,
                },
            )
            .unwrap();
            write_shard_inventory(&inv_dir, &inv).unwrap();
        }

        let loaded = load_inventory_dir(&inv_dir, &LoadOptions::default()).unwrap();
        let q1 = query_where(
            &inv_dir,
            &loaded,
            &[],
            "rasterio",
            QueryOptions::default(),
            None,
        );
        assert_eq!(q1.matches.len(), 1);
        assert_eq!(q1.matches[0].present, vec!["x86_64-zen2"]);
        assert_eq!(q1.matches[0].missing, vec!["x86_64-zen4"]);

        let q2 = query_where(
            &inv_dir,
            &loaded,
            &[],
            "texlive",
            QueryOptions::default(),
            None,
        );
        assert_eq!(q2.matches.len(), 1);
        assert!(q2.matches[0].noarch);
        assert!(q2.matches[0].missing.is_empty());
    }

    #[test]
    fn a_second_digest_for_the_same_path_does_not_verify() {
        let tmp = tempfile::tempdir().unwrap();
        let mod_root = tmp.path().join("modules/all/HDF5");
        fs::create_dir_all(&mod_root).unwrap();
        fs::write(mod_root.join("1.14.6.lua"), "help([[hdf5]])\n").unwrap();
        let key = SigningKey::from_bytes(&[0x11u8; 32]);
        let modules = tmp.path().join("modules/all");
        let mut inv = scan_modules_dirs(
            std::slice::from_ref(&modules),
            &ScanOptions {
                target: "x86_64-zen4".into(),
                shard: "shard-01".into(),
                scope: None,
                tree: None,
                generated_at: Some("2026-12-15T10:00:00Z".into()),
                producer: "eb-stack/test".into(),
                only_filter: None,
            },
        )
        .unwrap();
        sign_inventory(&mut inv, &key).unwrap();
        let signed_digest = inv.modules[0].digest.clone();
        let mut evil = inv.modules[0].clone();
        evil.digest =
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into();
        inv.modules.push(evil);
        assert!(verify_inventory(&inv, Some(&key.verifying_key()), true).is_err());

        inv.modules.pop();
        inv.canonicalize();
        let loaded = vec![inv];
        let found = query_where(
            tmp.path(),
            &loaded,
            &[],
            "HDF5/1.14.6",
            QueryOptions::default(),
            None,
        );
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].hits[0].digest, signed_digest);
    }

    #[test]
    fn refuses_signing_key_inside_out_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("inv");
        fs::create_dir_all(&out_dir).unwrap();
        let bad_key = out_dir.join("key.hex");
        fs::write(&bad_key, "11".repeat(32)).unwrap();
        assert!(read_inventory_signing_key(&bad_key, Some(&out_dir)).is_err());
    }

    fn signed_shard(key: &SigningKey) -> ShardInventory {
        let tmp = tempfile::tempdir().unwrap();
        let mod_root = tmp.path().join("modules/all");
        fs::create_dir_all(mod_root.join("dask")).unwrap();
        fs::write(mod_root.join("dask/2026.1.0.lua"), "help([[dask]])\n").unwrap();
        let mut inv = scan_modules_dirs(
            std::slice::from_ref(&mod_root),
            &ScanOptions {
                target: "x86_64-zen4".into(),
                shard: "shard-01".into(),
                scope: None,
                tree: None,
                generated_at: Some("2026-12-15T10:00:00Z".into()),
                producer: "eb-stack/test".into(),
                only_filter: None,
            },
        )
        .unwrap();
        sign_inventory(&mut inv, key).unwrap();
        inv
    }

    fn is_usage(error: &anyhow::Error) -> bool {
        error
            .chain()
            .any(|cause| cause.is::<crate::cli_parse::UsageError>())
    }

    #[test]
    fn a_required_signature_is_not_checked_against_the_key_in_the_file() {
        // Whoever can write the file can sign it with a key of their own and
        // store that key beside the signature.
        let forger = SigningKey::from_bytes(&[0x33u8; 32]);
        let inv = signed_shard(&forger);

        let error = verify_inventory(&inv, None, true).unwrap_err();
        assert!(is_usage(&error), "{error:#}");
        assert!(error.to_string().contains("--public-key"), "{error:#}");

        // The pinned key of the site refuses the forged file.
        let site = SigningKey::from_bytes(&[0x11u8; 32]);
        assert!(verify_inventory(&inv, Some(&site.verifying_key()), true).is_err());
        verify_inventory(&inv, Some(&forger.verifying_key()), true).unwrap();
    }

    #[test]
    fn loading_with_a_required_signature_and_no_key_is_a_usage_error() {
        let tmp = tempfile::tempdir().unwrap();
        let inv_dir = tmp.path().join("inv");
        fs::create_dir_all(&inv_dir).unwrap();
        let unpinned = LoadOptions {
            trusted_key: None,
            require_signature: true,
            targets_filter: Vec::new(),
        };
        // An empty directory does not hide the missing key.
        let error = load_inventory_dir(&inv_dir, &unpinned).unwrap_err();
        assert!(is_usage(&error), "{error:#}");

        let key = SigningKey::from_bytes(&[0x33u8; 32]);
        write_shard_inventory(&inv_dir, &signed_shard(&key)).unwrap();
        let error = load_inventory_dir(&inv_dir, &unpinned).unwrap_err();
        assert!(is_usage(&error), "{error:#}");

        let pinned = LoadOptions {
            trusted_key: Some(key.verifying_key()),
            require_signature: true,
            targets_filter: Vec::new(),
        };
        assert_eq!(load_inventory_dir(&inv_dir, &pinned).unwrap().len(), 1);
    }

    #[test]
    fn a_verification_of_no_shard_is_a_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let inv_dir = tmp.path().join("inv");
        fs::create_dir_all(&inv_dir).unwrap();
        let loaded = load_inventory_dir(&inv_dir, &LoadOptions::default()).unwrap();
        assert!(loaded.is_empty());
        let error = require_verified_shards(&loaded, &inv_dir, &[]).unwrap_err();
        assert!(
            error.to_string().contains("no shard inventory to verify"),
            "{error:#}"
        );
        assert!(!is_usage(&error), "{error:#}");

        let key = SigningKey::from_bytes(&[0x11u8; 32]);
        write_shard_inventory(&inv_dir, &signed_shard(&key)).unwrap();
        let loaded = load_inventory_dir(&inv_dir, &LoadOptions::default()).unwrap();
        require_verified_shards(&loaded, &inv_dir, &[]).unwrap();

        // A target filter that matches no shard verifies nothing either.
        let filter = vec!["aarch64-a64fx".to_string()];
        let other = load_inventory_dir(
            &inv_dir,
            &LoadOptions {
                trusted_key: None,
                require_signature: false,
                targets_filter: filter.clone(),
            },
        )
        .unwrap();
        let error = require_verified_shards(&other, &inv_dir, &filter).unwrap_err();
        assert!(error.to_string().contains("aarch64-a64fx"), "{error:#}");
    }
}
