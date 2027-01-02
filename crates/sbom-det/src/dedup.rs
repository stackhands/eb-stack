//! Fail-closed SBOM-based binary and package deduplication.
//!
//! Scans one or more host binary/package directories, inspects ELF headers and
//! SHA-256 digests, attributes files against local package databases (Arch
//! pacman), pinned provenance catalogs (release assets, signed closures, build
//! receipts), and local Git source workspaces (Cargo, Zig, Go, Python), then
//! emits:
//!
//! - a deterministic CycloneDX 1.5 [`Document`] with `formulation` rehydration
//!   tasks,
//! - a [`DedupPlan`] classifying every file as [`Disposition::Reproduce`],
//!   [`Disposition::DuplicateAlias`], [`Disposition::Symlink`], or
//!   [`Disposition::Capture`] with exact byte savings and drift warnings, and
//! - an ordered [`RehydrationPlan`] sufficient to restore every deduplicated
//!   component on a fresh host.
//!
//! Reproducibility is strictly fail-closed: any file whose provenance is
//! missing, unverified, dirty, local-only, unpushed, hash-mismatched, or
//! marked as a Day-0 bootstrap binary is automatically placed in
//! [`Disposition::Capture`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::artifact_class::{classify_url, ArtifactClass};
use crate::sbom_det::{
    encode_purl_qualifier, ComponentKind, ComponentSpec, DependencyEdge, Document, ExternalKind,
    ExternalRef, FormulationSpec, FormulationStep, FormulationTask, LifecyclePhase, ToolSpec,
};

/// Schema version for [`ProvenanceCatalog`] JSON files.
pub const CATALOG_SCHEMA_VERSION: u32 = 1;

/// Configuration for a fail-closed SBOM binary deduplication scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanConfig {
    /// Directories to scan recursively for binaries, scripts, and symlinks.
    pub roots: Vec<PathBuf>,
    /// Optional Arch/pacman local package database directory
    /// (for example `/var/lib/pacman/local`).
    #[serde(default)]
    pub pacman_db: Option<PathBuf>,
    /// Optional workspace roots holding local Git source repositories.
    #[serde(default)]
    pub git_roots: Vec<PathBuf>,
    /// Optional JSON [`ProvenanceCatalog`] files pinning attested SHA-256
    /// receipts, release assets, or signed closures.
    #[serde(default)]
    pub catalog_files: Vec<PathBuf>,
    /// Binary basenames that must always stay in [`Disposition::Capture`] so
    /// Day-0 recovery has no circular dependency (for example `ttech-backup`).
    #[serde(default)]
    pub bootstrap_names: Vec<String>,
    /// Require an explicit SHA-256 attestation (catalog receipt or package DB
    /// ownership) before classifying a Git-matched binary as
    /// [`Disposition::Reproduce`]. Defaults to `true` (strict fail-closed).
    #[serde(default = "default_strict_attested")]
    pub strict_attested: bool,
    /// Optional RFC 3339 timestamp written to the CycloneDX document. Leaving
    /// this `None` keeps the output independent of the wall clock.
    #[serde(default)]
    pub timestamp: Option<String>,
    /// Logical name for the CycloneDX metadata root component.
    #[serde(default = "default_inventory_name")]
    pub inventory_name: String,
    /// Version string for the CycloneDX metadata root component.
    #[serde(default = "default_inventory_version")]
    pub inventory_version: String,
}

fn default_strict_attested() -> bool {
    true
}

fn default_inventory_name() -> String {
    "host-binary-inventory".to_string()
}

fn default_inventory_version() -> String {
    "1".to_string()
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            pacman_db: None,
            git_roots: Vec::new(),
            catalog_files: Vec::new(),
            bootstrap_names: Vec::new(),
            strict_attested: true,
            timestamp: None,
            inventory_name: default_inventory_name(),
            inventory_version: default_inventory_version(),
        }
    }
}

/// Kind of filesystem entry observed during a scan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    /// ELF executable or shared object with detected architecture label.
    Elf {
        /// Architecture string derived from the ELF header (for example `x86_64`).
        arch: String,
    },
    /// Text file starting with `#!`.
    Script,
    /// Symbolic link (0 blob bytes; target recorded separately).
    Symlink {
        /// Raw symlink target path.
        target: String,
    },
    /// Any other regular file.
    Data,
}

impl FileKind {
    /// Short stable label used in SBOM properties and summaries.
    pub fn label(&self) -> String {
        match self {
            FileKind::Elf { arch } => format!("elf:{arch}"),
            FileKind::Script => "script".to_string(),
            FileKind::Symlink { .. } => "symlink".to_string(),
            FileKind::Data => "data".to_string(),
        }
    }
}

/// Backup disposition chosen by the fail-closed deduper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Disposition {
    /// Reproducible from a verified package, pinned release asset, signed
    /// closure, or attested source recipe; raw blob bytes can be omitted.
    Reproduce,
    /// Exact SHA-256 duplicate of an earlier regular file in the same scan;
    /// rehydrated by hardlinking or copying from the canonical path.
    DuplicateAlias,
    /// Symbolic link whose target pointer is captured directly (0 data bytes).
    Symlink,
    /// Must be captured as raw content bytes (unattributed, dirty, unpushed,
    /// unattested under strict mode, hash-drifted, or pinned bootstrap binary).
    Capture,
}

impl Disposition {
    /// Stable lowercase identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Disposition::Reproduce => "reproduce",
            Disposition::DuplicateAlias => "duplicate-alias",
            Disposition::Symlink => "symlink",
            Disposition::Capture => "capture",
        }
    }
}

/// Exact provenance and rebuild/install recipe attached to a binary or package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecipe {
    /// Component or package name.
    pub name: String,
    /// Declared package or crate version.
    pub version: String,
    /// Classified artifact provenance class.
    pub artifact_class: ArtifactClass,
    /// Package URL (purl) identifying the component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Direct download URL for release assets or archives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// Remote VCS URL for Git-backed builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs_url: Option<String>,
    /// Full 40-character hexadecimal Git commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// SHA-256 digest of the build lockfile (`Cargo.lock`, `go.sum`, `uv.lock`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile_sha256: Option<String>,
    /// Target triple or architecture qualifier (for example `x86_64-unknown-linux-musl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    /// Command that reproduces or installs the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Path or reference to a detached transparency proof or closure receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_proof: Option<String>,
    /// Whether the live binary's SHA-256 matched an explicit attested record.
    pub attested_sha256: bool,
    /// Whether the Git source checkout was clean and pushed to a remote.
    pub remote_verified: bool,
}

/// One entry in a pinned JSON [`ProvenanceCatalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    /// Binary basename (for example `rg-net` or `uv`).
    pub binary_name: String,
    /// Optional package or crate name; defaults to `binary_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Component version string.
    pub version: String,
    /// Source class.
    pub artifact_class: ArtifactClass,
    /// Attested lowercase SHA-256 of the built/downloaded binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional package URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Download URL (release asset or source archive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// Remote VCS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcs_url: Option<String>,
    /// 40-hex commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Lockfile SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile_sha256: Option<String>,
    /// Target triple or architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    /// Verbatim command to rebuild or install.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Detached proof or closure receipt reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_proof: Option<String>,
}

/// JSON file listing SHA-256-pinned provenance receipts for host binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceCatalog {
    /// Format version (currently [`CATALOG_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Attested provenance entries.
    pub entries: Vec<ProvenanceEntry>,
}

impl ProvenanceCatalog {
    /// Read and parse a JSON provenance catalog file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read provenance catalog {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("parse provenance catalog {}", path.display()))
    }
}

/// Deduplication decision for one scanned path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDecision {
    /// Absolute or root-relative scanned path.
    pub path: String,
    /// Basename of the entry.
    pub basename: String,
    /// Logical file size in bytes (0 for symlinks).
    pub size_bytes: u64,
    /// Lowercase SHA-256 digest of regular file contents (`None` for symlinks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Observed filesystem entry kind.
    pub file_kind: FileKind,
    /// Classified artifact provenance class.
    pub artifact_class: ArtifactClass,
    /// Final fail-closed disposition.
    pub disposition: Disposition,
    /// Concise factual reason for the disposition.
    pub reason: String,
    /// Canonical file path when [`Self::disposition`] is
    /// [`Disposition::DuplicateAlias`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_alias: Option<String>,
    /// Attached provenance recipe when discovered or attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<SourceRecipe>,
}

/// Exact aggregate counts and byte totals for a [`DedupPlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupSummary {
    /// Total filesystem entries scanned.
    pub total_files: usize,
    /// Total logical bytes across all regular files scanned.
    pub total_bytes: u64,
    /// Count of files classified as [`Disposition::Reproduce`].
    pub reproducible_files: usize,
    /// Bytes saved via [`Disposition::Reproduce`].
    pub reproducible_bytes: u64,
    /// Count of exact SHA-256 alias files.
    pub duplicate_alias_files: usize,
    /// Bytes saved via [`Disposition::DuplicateAlias`].
    pub duplicate_alias_bytes: u64,
    /// Count of symlink entries.
    pub symlink_files: usize,
    /// Count of files retained in [`Disposition::Capture`].
    pub capture_files: usize,
    /// Logical bytes retained in [`Disposition::Capture`].
    pub capture_bytes: u64,
    /// Total logical bytes avoided (`reproducible_bytes + duplicate_alias_bytes`).
    pub saved_bytes: u64,
    /// Policy or provenance drift warnings (hash mismatch, dirty/unpushed repo,
    /// unattested source match).
    pub drift_warnings: Vec<String>,
    /// Advisory warnings for stale rollback copies (`*.old`, `*.bak*`, `*.prev*`, etc.).
    pub stale_warnings: Vec<String>,
}

/// Full deduplication plan over a set of scanned roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupPlan {
    /// Aggregate byte and file totals.
    pub summary: DedupSummary,
    /// Sorted per-file decisions.
    pub decisions: Vec<FileDecision>,
}

/// One ordered restoration step in a [`RehydrationPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehydrationStep {
    /// Target path restored by this step.
    pub target_path: String,
    /// Provenance class of the step.
    pub artifact_class: ArtifactClass,
    /// Expected lowercase SHA-256 digest of the restored binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Verbatim command or action to execute.
    pub command: String,
    /// Optional source/VCS URL or canonical alias source path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Ordered restoration manifest produced alongside the CycloneDX SBOM.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RehydrationPlan {
    /// Official repository packages (`pacman -S --needed ...`).
    pub pacman_packages: Vec<String>,
    /// Foreign/AUR packages.
    pub aur_packages: Vec<String>,
    /// Pinned release asset downloads with expected SHA-256 verification.
    pub release_downloads: Vec<RehydrationStep>,
    /// Source rebuild steps (Cargo/Zig/Go/Git checkouts).
    pub source_builds: Vec<RehydrationStep>,
    /// Signed relocatable closure imports.
    pub eb_closures: Vec<RehydrationStep>,
    /// Exact SHA-256 duplicate aliases restored from their canonical path.
    pub duplicate_aliases: Vec<RehydrationStep>,
    /// Paths that remain inline in raw backup capture.
    pub captured_files: Vec<String>,
}

/// Combined output of [`build_dedup_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupReport {
    /// Deterministic CycloneDX 1.5 SBOM with `formulation` tasks.
    pub sbom: Document,
    /// Per-file fail-closed deduplication decisions and exact byte accounting.
    pub plan: DedupPlan,
    /// Ordered rehydration manifest for fresh-host recovery.
    pub rehydration: RehydrationPlan,
}

#[derive(Debug, Clone)]
struct PacmanPkgInfo {
    name: String,
    version: String,
    arch: String,
    url: Option<String>,
    is_aur: bool,
}

#[derive(Debug, Default)]
struct PacmanIndex {
    by_path: BTreeMap<PathBuf, PacmanPkgInfo>,
}

impl PacmanIndex {
    fn from_db_dir(db_dir: &Path) -> Result<Self> {
        let mut index = Self::default();
        if !db_dir.is_dir() {
            return Ok(index);
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(db_dir)
            .with_context(|| format!("read pacman db {}", db_dir.display()))?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.is_dir())
            .collect();
        entries.sort();

        for pkg_dir in entries {
            let desc_path = pkg_dir.join("desc");
            let files_path = pkg_dir.join("files");
            let (Ok(desc_text), Ok(files_text)) = (
                fs::read_to_string(&desc_path),
                fs::read_to_string(&files_path),
            ) else {
                continue;
            };
            let Some(info) = parse_pacman_desc(&desc_text) else {
                continue;
            };
            for rel_file in parse_pacman_files(&files_text) {
                if rel_file.ends_with('/') {
                    continue;
                }
                let abs = PathBuf::from("/").join(rel_file.trim_start_matches('/'));
                index.by_path.insert(abs, info.clone());
            }
        }
        Ok(index)
    }

    fn lookup(&self, path: &Path) -> Option<&PacmanPkgInfo> {
        if let Some(found) = self.by_path.get(path) {
            return Some(found);
        }
        if let Ok(canon) = fs::canonicalize(path) {
            if let Some(found) = self.by_path.get(&canon) {
                return Some(found);
            }
        }
        None
    }
}

fn parse_pacman_sections(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut sections: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            current = None;
            continue;
        }
        if line.starts_with('%') && line.ends_with('%') && line.len() > 2 {
            current = Some(line[1..line.len() - 1].to_string());
            continue;
        }
        if let Some(section) = &current {
            sections
                .entry(section.clone())
                .or_default()
                .push(line.to_string());
        }
    }
    sections
}

fn parse_pacman_desc(text: &str) -> Option<PacmanPkgInfo> {
    let sections = parse_pacman_sections(text);
    let name = sections.get("NAME")?.first()?.clone();
    let version = sections.get("VERSION")?.first()?.clone();
    let arch = sections
        .get("ARCH")
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_else(|| "any".to_string());
    let url = sections.get("URL").and_then(|v| v.first()).cloned();
    let validation = sections
        .get("VALIDATION")
        .map(|vals| {
            vals.iter()
                .map(|v| v.to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let packager = sections
        .get("PACKAGER")
        .and_then(|v| v.first())
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let has_pgp = validation.iter().any(|v| v == "pgp");
    let is_aur = !has_pgp || packager.is_empty() || packager.contains("unknown packager");
    Some(PacmanPkgInfo {
        name,
        version,
        arch,
        url,
        is_aur,
    })
}

fn parse_pacman_files(text: &str) -> Vec<String> {
    parse_pacman_sections(text)
        .remove("FILES")
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
struct GitBinaryCandidate {
    binary_name: String,
    package_name: String,
    version: String,
    artifact_class: ArtifactClass,
    remote_url: Option<String>,
    commit_sha: Option<String>,
    lockfile_sha256: Option<String>,
    is_clean: bool,
    head_on_remote: bool,
    command: String,
}

#[derive(Debug, Default)]
struct GitWorkspaceIndex {
    by_binary: BTreeMap<String, Vec<GitBinaryCandidate>>,
}

impl GitWorkspaceIndex {
    fn from_roots(roots: &[PathBuf]) -> Self {
        let mut index = Self::default();
        let mut repos = BTreeSet::new();
        for root in roots {
            if root.is_dir() {
                discover_git_repos(root, 0, 5, &mut repos);
            }
        }
        for repo in repos {
            index.index_repo(&repo);
        }
        index
    }

    fn index_repo(&mut self, repo: &Path) {
        let remote_url = git_stdout(repo, &["remote", "get-url", "origin"]);
        let commit_sha = git_stdout(repo, &["rev-parse", "HEAD"]).filter(|s| is_40_hex(s));
        let is_clean = git_stdout(repo, &["status", "--porcelain", "--untracked-files=no"])
            .is_some_and(|out| out.is_empty());
        let head_on_remote = match (&remote_url, &commit_sha) {
            (Some(_), Some(sha)) => git_stdout(repo, &["branch", "-r", "--contains", sha])
                .is_some_and(|out| !out.trim().is_empty()),
            _ => false,
        };

        // 1. Cargo workspace / crate binaries.
        if repo.join("Cargo.toml").is_file() {
            let lock_sha = sha256_file_optional(&repo.join("Cargo.lock"));
            for (bin_name, pkg_name, version) in discover_cargo_bins(repo) {
                let cmd = format!(
                    "cargo build --release --locked --bin {}",
                    shell_quote(&bin_name)
                );
                self.insert(GitBinaryCandidate {
                    binary_name: bin_name,
                    package_name: pkg_name,
                    version,
                    artifact_class: ArtifactClass::CargoGit,
                    remote_url: remote_url.clone(),
                    commit_sha: commit_sha.clone(),
                    lockfile_sha256: lock_sha.clone(),
                    is_clean,
                    head_on_remote,
                    command: cmd,
                });
            }
        }

        // 2. Zig repositories.
        if repo.join("build.zig.zon").is_file() || repo.join("build.zig").is_file() {
            let lock_sha = sha256_file_optional(&repo.join("build.zig.zon"));
            let name = repo
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("zig-bin")
                .to_string();
            let version = read_zig_zon_version(&repo.join("build.zig.zon"))
                .unwrap_or_else(|| "0.0.0".to_string());
            self.insert(GitBinaryCandidate {
                binary_name: name.clone(),
                package_name: name,
                version,
                artifact_class: ArtifactClass::ZigGit,
                remote_url: remote_url.clone(),
                commit_sha: commit_sha.clone(),
                lockfile_sha256: lock_sha,
                is_clean,
                head_on_remote,
                command: "zig build -Doptimize=ReleaseSafe".to_string(),
            });
        }

        // 3. Go modules.
        if repo.join("go.mod").is_file() {
            let lock_sha = sha256_file_optional(&repo.join("go.sum"));
            for (bin_name, mod_name) in discover_go_bins(repo) {
                let cmd = format!("go build -trimpath -o {} ./...", shell_quote(&bin_name));
                self.insert(GitBinaryCandidate {
                    binary_name: bin_name,
                    package_name: mod_name,
                    version: commit_sha
                        .as_deref()
                        .map(|s| s[..12.min(s.len())].to_string())
                        .unwrap_or_else(|| "0.0.0".to_string()),
                    artifact_class: ArtifactClass::GoGit,
                    remote_url: remote_url.clone(),
                    commit_sha: commit_sha.clone(),
                    lockfile_sha256: lock_sha.clone(),
                    is_clean,
                    head_on_remote,
                    command: cmd,
                });
            }
        }

        // 4. Python scripts in pyproject.toml.
        if repo.join("pyproject.toml").is_file() {
            let lock_sha = sha256_file_optional(&repo.join("uv.lock"))
                .or_else(|| sha256_file_optional(&repo.join("pixi.lock")));
            for (script_name, pkg_name, version) in discover_pyproject_scripts(repo) {
                let cmd = format!("uv tool install --locked {}", shell_quote(&pkg_name));
                self.insert(GitBinaryCandidate {
                    binary_name: script_name,
                    package_name: pkg_name,
                    version,
                    artifact_class: ArtifactClass::GitCheckout,
                    remote_url: remote_url.clone(),
                    commit_sha: commit_sha.clone(),
                    lockfile_sha256: lock_sha.clone(),
                    is_clean,
                    head_on_remote,
                    command: cmd,
                });
            }
        }
    }

    fn insert(&mut self, candidate: GitBinaryCandidate) {
        self.by_binary
            .entry(candidate.binary_name.clone())
            .or_default()
            .push(candidate);
    }

    fn best_match(&self, binary_name: &str) -> Option<&GitBinaryCandidate> {
        let candidates = self.by_binary.get(binary_name)?;
        candidates.iter().max_by_key(|c| {
            (
                c.is_clean && c.head_on_remote,
                c.remote_url.is_some(),
                c.lockfile_sha256.is_some(),
            )
        })
    }
}

fn discover_git_repos(dir: &Path, depth: usize, max_depth: usize, out: &mut BTreeSet<PathBuf>) {
    if depth > max_depth {
        return;
    }
    if dir.join(".git").exists() {
        out.insert(dir.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    children.sort();
    for child in children {
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let name = child.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if should_skip_workspace_dir(name) {
            continue;
        }
        discover_git_repos(&child, depth + 1, max_depth, out);
    }
}

fn should_skip_workspace_dir(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "target"
                | "build"
                | "node_modules"
                | "dist"
                | "__pycache__"
                | "out"
                | "vendor"
                | "third_party"
        )
}

fn git_stdout(repo: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() && args.first() != Some(&"status") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn discover_cargo_bins(repo: &Path) -> Vec<(String, String, String)> {
    let mut manifest_dirs = BTreeSet::new();
    manifest_dirs.insert(repo.to_path_buf());

    if let Ok(text) = fs::read_to_string(repo.join("Cargo.toml")) {
        if let Ok(doc) = toml::from_str::<toml::Value>(&text) {
            if let Some(members) = doc
                .get("workspace")
                .and_then(|w| w.get("members"))
                .and_then(|m| m.as_array())
            {
                for item in members {
                    let Some(pattern) = item.as_str() else {
                        continue;
                    };
                    if let Some(prefix) = pattern.strip_suffix("/*") {
                        let parent = repo.join(prefix);
                        if let Ok(entries) = fs::read_dir(parent) {
                            for entry in entries.flatten() {
                                let p = entry.path();
                                if p.join("Cargo.toml").is_file() {
                                    manifest_dirs.insert(p);
                                }
                            }
                        }
                    } else if !pattern.contains('*') {
                        let member_dir = repo.join(pattern);
                        if member_dir.join("Cargo.toml").is_file() {
                            manifest_dirs.insert(member_dir);
                        }
                    }
                }
            }
        }
    }

    let workspace_version = fs::read_to_string(repo.join("Cargo.toml"))
        .ok()
        .and_then(|t| toml::from_str::<toml::Value>(&t).ok())
        .and_then(|doc| {
            doc.get("workspace")?
                .get("package")?
                .get("version")?
                .as_str()
                .map(str::to_string)
        });

    let mut found = Vec::new();
    for dir in manifest_dirs {
        let Ok(text) = fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
            continue;
        };
        let Some(pkg) = doc.get("package") else {
            continue;
        };
        let Some(pkg_name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let version = pkg
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| workspace_version.clone())
            .unwrap_or_else(|| "0.0.0".to_string());

        let mut bin_names = BTreeSet::new();
        if let Some(bins) = doc.get("bin").and_then(|v| v.as_array()) {
            for bin in bins {
                if let Some(name) = bin.get("name").and_then(|v| v.as_str()) {
                    bin_names.insert(name.to_string());
                }
            }
        }
        if dir.join("src/main.rs").is_file() {
            bin_names.insert(pkg_name.to_string());
        }
        if let Ok(entries) = fs::read_dir(dir.join("src/bin")) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        bin_names.insert(stem.to_string());
                    }
                } else if p.is_dir() && p.join("main.rs").is_file() {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        bin_names.insert(name.to_string());
                    }
                }
            }
        }

        for bin_name in bin_names {
            found.push((bin_name, pkg_name.to_string(), version.clone()));
        }
    }
    found
}

fn read_zig_zon_version(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let re = regex::Regex::new(r#"\.version\s*=\s*"([^"]+)""#).ok()?;
    Some(re.captures(&text)?.get(1)?.as_str().to_string())
}

fn discover_go_bins(repo: &Path) -> Vec<(String, String)> {
    let mod_name = fs::read_to_string(repo.join("go.mod"))
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("module ")
                    .map(|m| m.trim().to_string())
            })
        })
        .unwrap_or_else(|| {
            repo.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("go-bin")
                .to_string()
        });
    let mut bins = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(repo.join("cmd")) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    bins.insert(name.to_string());
                }
            }
        }
    }
    if repo.join("main.go").is_file() {
        if let Some(last) = mod_name.rsplit('/').next() {
            bins.insert(last.to_string());
        }
    }
    bins.into_iter().map(|b| (b, mod_name.clone())).collect()
}

fn discover_pyproject_scripts(repo: &Path) -> Vec<(String, String, String)> {
    let Ok(text) = fs::read_to_string(repo.join("pyproject.toml")) else {
        return Vec::new();
    };
    let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
        return Vec::new();
    };
    let Some(project) = doc.get("project") else {
        return Vec::new();
    };
    let Some(pkg_name) = project.get("name").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    let version = project
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0")
        .to_string();
    let mut out = Vec::new();
    if let Some(scripts) = project.get("scripts").and_then(|v| v.as_table()) {
        for script_name in scripts.keys() {
            out.push((script_name.clone(), pkg_name.to_string(), version.clone()));
        }
    }
    out
}

#[derive(Debug, Default)]
struct CatalogIndex {
    by_sha256: BTreeMap<String, ProvenanceEntry>,
    by_name: BTreeMap<String, Vec<ProvenanceEntry>>,
}

impl CatalogIndex {
    fn from_files(paths: &[PathBuf]) -> Result<Self> {
        let mut index = Self::default();
        for path in paths {
            let catalog = ProvenanceCatalog::from_file(path)?;
            for mut entry in catalog.entries {
                if let Some(digest) = entry.sha256.as_deref() {
                    let clean = digest.trim().to_ascii_lowercase();
                    if is_64_hex(&clean) {
                        entry.sha256 = Some(clean.clone());
                        index.by_sha256.insert(clean, entry.clone());
                    }
                }
                index
                    .by_name
                    .entry(entry.binary_name.clone())
                    .or_default()
                    .push(entry);
            }
        }
        Ok(index)
    }
}

/// Scan configured roots and build a deterministic CycloneDX 1.5 SBOM,
/// fail-closed [`DedupPlan`], and ordered [`RehydrationPlan`].
pub fn build_dedup_report(config: &ScanConfig) -> Result<DedupReport> {
    let pacman = match &config.pacman_db {
        Some(dir) => PacmanIndex::from_db_dir(dir)?,
        None => PacmanIndex::default(),
    };
    let catalogs = CatalogIndex::from_files(&config.catalog_files)?;
    let git_index = GitWorkspaceIndex::from_roots(&config.git_roots);
    let bootstrap_set: BTreeSet<&str> = config.bootstrap_names.iter().map(String::as_str).collect();

    let mut discovered = Vec::new();
    for root in &config.roots {
        if root.exists() {
            collect_scan_entries(root, &mut discovered)?;
        }
    }
    discovered.sort();
    discovered.dedup();

    let mut seen_sha256: BTreeMap<String, String> = BTreeMap::new();
    let mut decisions = Vec::with_capacity(discovered.len());
    let mut summary = DedupSummary::default();
    let mut rehydration = RehydrationPlan::default();
    let mut pacman_set = BTreeSet::new();
    let mut aur_set = BTreeSet::new();

    for path in discovered {
        let path_str = path.to_string_lossy().to_string();
        let basename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                summary
                    .drift_warnings
                    .push(format!("{path_str}: metadata unreadable ({err})"));
                continue;
            }
        };

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            summary.total_files += 1;
            summary.symlink_files += 1;
            decisions.push(FileDecision {
                path: path_str,
                basename,
                size_bytes: 0,
                sha256: None,
                file_kind: FileKind::Symlink { target },
                artifact_class: ArtifactClass::Other,
                disposition: Disposition::Symlink,
                reason: "symbolic link pointer".to_string(),
                canonical_alias: None,
                recipe: None,
            });
            continue;
        }

        if !meta.file_type().is_file() {
            continue;
        }

        let size_bytes = meta.len();
        let (sha256, file_kind) = match inspect_regular_file(&path) {
            Ok(pair) => pair,
            Err(err) => {
                summary
                    .drift_warnings
                    .push(format!("{path_str}: failed to read file ({err})"));
                continue;
            }
        };

        summary.total_files += 1;
        summary.total_bytes = summary.total_bytes.saturating_add(size_bytes);

        if is_stale_rollback_name(&basename) {
            summary.stale_warnings.push(format!(
                "{path_str} ({size_bytes} bytes) matches stale rollback pattern"
            ));
        }

        // Exact SHA-256 duplicate of an already-visited file is unconditionally deduplicated.
        if let Some(canonical_path) = seen_sha256.get(&sha256).cloned() {
            summary.duplicate_alias_files += 1;
            summary.duplicate_alias_bytes =
                summary.duplicate_alias_bytes.saturating_add(size_bytes);
            summary.saved_bytes = summary.saved_bytes.saturating_add(size_bytes);
            rehydration.duplicate_aliases.push(RehydrationStep {
                target_path: path_str.clone(),
                artifact_class: ArtifactClass::Other,
                expected_sha256: Some(sha256.clone()),
                command: format!(
                    "ln -f {} {} || cp -a {} {}",
                    shell_quote(&canonical_path),
                    shell_quote(&path_str),
                    shell_quote(&canonical_path),
                    shell_quote(&path_str)
                ),
                source: Some(canonical_path.clone()),
            });
            decisions.push(FileDecision {
                path: path_str,
                basename,
                size_bytes,
                sha256: Some(sha256),
                file_kind,
                artifact_class: ArtifactClass::Other,
                disposition: Disposition::DuplicateAlias,
                reason: format!("exact SHA-256 duplicate of {canonical_path}"),
                canonical_alias: Some(canonical_path),
                recipe: None,
            });
            continue;
        }
        seen_sha256.insert(sha256.clone(), path_str.clone());

        // Bootstrap binaries always stay in Capture for zero-circularity Day-0 recovery.
        if bootstrap_set.contains(basename.as_str()) {
            summary.capture_files += 1;
            summary.capture_bytes = summary.capture_bytes.saturating_add(size_bytes);
            rehydration.captured_files.push(path_str.clone());
            decisions.push(FileDecision {
                path: path_str,
                basename,
                size_bytes,
                sha256: Some(sha256),
                file_kind,
                artifact_class: ArtifactClass::Other,
                disposition: Disposition::Capture,
                reason: "pinned Day-0 bootstrap binary retained inline".to_string(),
                canonical_alias: None,
                recipe: None,
            });
            continue;
        }

        // 1. Exact SHA-256 hit in an attested provenance catalog.
        if let Some(entry) = catalogs.by_sha256.get(&sha256) {
            let effective_class = resolve_catalog_class(entry);
            let recipe = recipe_from_catalog(entry, effective_class, true);
            if effective_class.is_reproducible() {
                summary.reproducible_files += 1;
                summary.reproducible_bytes = summary.reproducible_bytes.saturating_add(size_bytes);
                summary.saved_bytes = summary.saved_bytes.saturating_add(size_bytes);
                record_rehydration_step(
                    &mut rehydration,
                    &mut pacman_set,
                    &mut aur_set,
                    &path_str,
                    &sha256,
                    &recipe,
                );
                decisions.push(FileDecision {
                    path: path_str,
                    basename,
                    size_bytes,
                    sha256: Some(sha256),
                    file_kind,
                    artifact_class: effective_class,
                    disposition: Disposition::Reproduce,
                    reason: format!(
                        "attested {} receipt ({}@{})",
                        effective_class.as_str(),
                        recipe.name,
                        recipe.version
                    ),
                    canonical_alias: None,
                    recipe: Some(recipe),
                });
                continue;
            }
            summary.drift_warnings.push(format!(
                "{path_str}: catalog entry for {} has non-reproducible class {}; fail-closed to capture",
                entry.binary_name, effective_class
            ));
        }

        // Check for SHA-256 drift against a named catalog entry.
        if let Some(named_entries) = catalogs.by_name.get(&basename) {
            if let Some(expected) = named_entries.iter().find_map(|e| e.sha256.as_deref()) {
                if expected != sha256 {
                    summary.drift_warnings.push(format!(
                        "{path_str}: live SHA-256 {sha256} does not match catalog receipt {expected}; fail-closed to capture"
                    ));
                    summary.capture_files += 1;
                    summary.capture_bytes = summary.capture_bytes.saturating_add(size_bytes);
                    rehydration.captured_files.push(path_str.clone());
                    decisions.push(FileDecision {
                        path: path_str,
                        basename,
                        size_bytes,
                        sha256: Some(sha256),
                        file_kind,
                        artifact_class: ArtifactClass::Opaque,
                        disposition: Disposition::Capture,
                        reason: "catalog SHA-256 drift detected; fail-closed to capture"
                            .to_string(),
                        canonical_alias: None,
                        recipe: None,
                    });
                    continue;
                }
            }
        }

        // 2. Owned by Arch/pacman local package database.
        if let Some(pkg) = pacman.lookup(&path) {
            let class = if pkg.is_aur {
                ArtifactClass::AurPkg
            } else {
                ArtifactClass::PacmanPkg
            };
            let purl = format!(
                "pkg:alpm/arch/{}@{}?arch={}",
                encode_purl_qualifier(&pkg.name),
                encode_purl_qualifier(&pkg.version),
                encode_purl_qualifier(&pkg.arch)
            );
            let cmd = if pkg.is_aur {
                format!("aur-install {}", shell_quote(&pkg.name))
            } else {
                format!("pacman -S --needed {}", shell_quote(&pkg.name))
            };
            let recipe = SourceRecipe {
                name: pkg.name.clone(),
                version: pkg.version.clone(),
                artifact_class: class,
                purl: Some(purl),
                source_url: pkg.url.clone(),
                vcs_url: None,
                commit_sha: None,
                lockfile_sha256: None,
                target_triple: Some(pkg.arch.clone()),
                command: Some(cmd),
                closure_proof: None,
                attested_sha256: true,
                remote_verified: true,
            };
            summary.reproducible_files += 1;
            summary.reproducible_bytes = summary.reproducible_bytes.saturating_add(size_bytes);
            summary.saved_bytes = summary.saved_bytes.saturating_add(size_bytes);
            record_rehydration_step(
                &mut rehydration,
                &mut pacman_set,
                &mut aur_set,
                &path_str,
                &sha256,
                &recipe,
            );
            decisions.push(FileDecision {
                path: path_str,
                basename,
                size_bytes,
                sha256: Some(sha256),
                file_kind,
                artifact_class: class,
                disposition: Disposition::Reproduce,
                reason: format!("owned by {} {}@{}", class.as_str(), pkg.name, pkg.version),
                canonical_alias: None,
                recipe: Some(recipe),
            });
            continue;
        }

        // 3. Matched against a local Git source repository.
        if let Some(candidate) = git_index.best_match(&basename) {
            let remote_verified = candidate.remote_url.is_some()
                && candidate.commit_sha.is_some()
                && candidate.is_clean
                && candidate.head_on_remote;
            let recipe = SourceRecipe {
                name: candidate.package_name.clone(),
                version: candidate.version.clone(),
                artifact_class: candidate.artifact_class,
                purl: Some(source_purl(
                    candidate.artifact_class,
                    &candidate.package_name,
                    &candidate.version,
                    candidate.commit_sha.as_deref(),
                )),
                source_url: None,
                vcs_url: candidate.remote_url.clone(),
                commit_sha: candidate.commit_sha.clone(),
                lockfile_sha256: candidate.lockfile_sha256.clone(),
                target_triple: file_kind_arch(&file_kind),
                command: Some(candidate.command.clone()),
                closure_proof: None,
                attested_sha256: false,
                remote_verified,
            };

            if remote_verified && !config.strict_attested {
                summary.reproducible_files += 1;
                summary.reproducible_bytes = summary.reproducible_bytes.saturating_add(size_bytes);
                summary.saved_bytes = summary.saved_bytes.saturating_add(size_bytes);
                record_rehydration_step(
                    &mut rehydration,
                    &mut pacman_set,
                    &mut aur_set,
                    &path_str,
                    &sha256,
                    &recipe,
                );
                decisions.push(FileDecision {
                    path: path_str,
                    basename,
                    size_bytes,
                    sha256: Some(sha256),
                    file_kind,
                    artifact_class: candidate.artifact_class,
                    disposition: Disposition::Reproduce,
                    reason: format!(
                        "clean pushed {} checkout ({}@{})",
                        candidate.artifact_class.as_str(),
                        candidate.package_name,
                        candidate
                            .commit_sha
                            .as_deref()
                            .map(|s| &s[..12.min(s.len())])
                            .unwrap_or("unknown")
                    ),
                    canonical_alias: None,
                    recipe: Some(recipe),
                });
                continue;
            }

            let why = if candidate.remote_url.is_none() {
                "matched local-only Git repo with no remote; fail-closed to capture".to_string()
            } else if !candidate.is_clean {
                "matched dirty Git checkout; fail-closed to capture".to_string()
            } else if !candidate.head_on_remote {
                "matched Git repo whose HEAD is unpushed; fail-closed to capture".to_string()
            } else {
                "matched clean pushed Git repo but live SHA-256 is not attested in a catalog receipt; fail-closed to capture".to_string()
            };
            summary.drift_warnings.push(format!("{path_str}: {why}"));
            summary.capture_files += 1;
            summary.capture_bytes = summary.capture_bytes.saturating_add(size_bytes);
            rehydration.captured_files.push(path_str.clone());
            decisions.push(FileDecision {
                path: path_str,
                basename,
                size_bytes,
                sha256: Some(sha256),
                file_kind,
                artifact_class: candidate.artifact_class,
                disposition: Disposition::Capture,
                reason: why,
                canonical_alias: None,
                recipe: Some(recipe),
            });
            continue;
        }

        // 4. Unattributed file -> strictly fail closed to Capture.
        summary.capture_files += 1;
        summary.capture_bytes = summary.capture_bytes.saturating_add(size_bytes);
        rehydration.captured_files.push(path_str.clone());
        decisions.push(FileDecision {
            path: path_str,
            basename,
            size_bytes,
            sha256: Some(sha256),
            file_kind,
            artifact_class: ArtifactClass::Opaque,
            disposition: Disposition::Capture,
            reason: "no verified package, release, or source recipe".to_string(),
            canonical_alias: None,
            recipe: None,
        });
    }

    rehydration.pacman_packages = pacman_set.into_iter().collect();
    rehydration.aur_packages = aur_set.into_iter().collect();

    let sbom = build_cyclonedx_document(config, &decisions, &summary);
    let plan = DedupPlan { summary, decisions };
    Ok(DedupReport {
        sbom,
        plan,
        rehydration,
    })
}

/// Export a SHA-256-pinned [`ProvenanceCatalog`] from every regular file in
/// `report` that carries a verified remote/package/release [`SourceRecipe`].
///
/// Operators can review and seal the resulting catalog into an RFC 9162
/// transparency ledger so subsequent strict-mode runs deduplicate those exact
/// binary digests.
pub fn export_provenance_catalog(report: &DedupReport) -> ProvenanceCatalog {
    let mut entries = Vec::new();
    for decision in &report.plan.decisions {
        let (Some(sha256), Some(recipe)) = (&decision.sha256, &decision.recipe) else {
            continue;
        };
        if !recipe.artifact_class.is_reproducible() || !recipe.remote_verified {
            continue;
        }
        entries.push(ProvenanceEntry {
            binary_name: decision.basename.clone(),
            name: Some(recipe.name.clone()),
            version: recipe.version.clone(),
            artifact_class: recipe.artifact_class,
            sha256: Some(sha256.clone()),
            purl: recipe.purl.clone(),
            source_url: recipe.source_url.clone(),
            vcs_url: recipe.vcs_url.clone(),
            commit_sha: recipe.commit_sha.clone(),
            lockfile_sha256: recipe.lockfile_sha256.clone(),
            target_triple: recipe.target_triple.clone(),
            command: recipe.command.clone(),
            closure_proof: recipe.closure_proof.clone(),
        });
    }
    entries.sort_by(|a, b| {
        (&a.binary_name, &a.sha256, &a.version).cmp(&(&b.binary_name, &b.sha256, &b.version))
    });
    entries.dedup();
    ProvenanceCatalog {
        schema_version: CATALOG_SCHEMA_VERSION,
        entries,
    }
}

fn resolve_catalog_class(entry: &ProvenanceEntry) -> ArtifactClass {
    if entry.artifact_class != ArtifactClass::Unknown {
        return entry.artifact_class;
    }
    if let Some(url) = entry.source_url.as_deref() {
        return classify_url(url);
    }
    ArtifactClass::Unknown
}

fn recipe_from_catalog(
    entry: &ProvenanceEntry,
    class: ArtifactClass,
    attested_sha256: bool,
) -> SourceRecipe {
    let name = entry
        .name
        .clone()
        .unwrap_or_else(|| entry.binary_name.clone());
    let purl = entry.purl.clone().or_else(|| {
        Some(source_purl(
            class,
            &name,
            &entry.version,
            entry.commit_sha.as_deref(),
        ))
    });
    let command = entry.command.clone().or_else(|| {
        entry.source_url.as_deref().map(|url| {
            format!(
                "curl -fsSL {} -o {}",
                shell_quote(url),
                shell_quote(&entry.binary_name)
            )
        })
    });
    SourceRecipe {
        name,
        version: entry.version.clone(),
        artifact_class: class,
        purl,
        source_url: entry.source_url.clone(),
        vcs_url: entry.vcs_url.clone(),
        commit_sha: entry.commit_sha.clone(),
        lockfile_sha256: entry.lockfile_sha256.clone(),
        target_triple: entry.target_triple.clone(),
        command,
        closure_proof: entry.closure_proof.clone(),
        attested_sha256,
        remote_verified: true,
    }
}

fn record_rehydration_step(
    rehydration: &mut RehydrationPlan,
    pacman_set: &mut BTreeSet<String>,
    aur_set: &mut BTreeSet<String>,
    target_path: &str,
    sha256: &str,
    recipe: &SourceRecipe,
) {
    match recipe.artifact_class {
        ArtifactClass::PacmanPkg => {
            pacman_set.insert(recipe.name.clone());
        }
        ArtifactClass::AurPkg => {
            aur_set.insert(recipe.name.clone());
        }
        ArtifactClass::GitHubReleaseAsset
        | ArtifactClass::GitHubTagArchive
        | ArtifactClass::PyPiSdist
        | ArtifactClass::SourceForge => {
            rehydration.release_downloads.push(RehydrationStep {
                target_path: target_path.to_string(),
                artifact_class: recipe.artifact_class,
                expected_sha256: Some(sha256.to_string()),
                command: recipe
                    .command
                    .clone()
                    .unwrap_or_else(|| format!("fetch {}", recipe.name)),
                source: recipe.source_url.clone(),
            });
        }
        ArtifactClass::EbClosure => {
            rehydration.eb_closures.push(RehydrationStep {
                target_path: target_path.to_string(),
                artifact_class: recipe.artifact_class,
                expected_sha256: Some(sha256.to_string()),
                command: recipe
                    .command
                    .clone()
                    .unwrap_or_else(|| format!("eb-local closure import {}", recipe.name)),
                source: recipe
                    .closure_proof
                    .clone()
                    .or_else(|| recipe.source_url.clone()),
            });
        }
        ArtifactClass::CargoGit
        | ArtifactClass::ZigGit
        | ArtifactClass::GoGit
        | ArtifactClass::GitCheckout => {
            rehydration.source_builds.push(RehydrationStep {
                target_path: target_path.to_string(),
                artifact_class: recipe.artifact_class,
                expected_sha256: Some(sha256.to_string()),
                command: recipe
                    .command
                    .clone()
                    .unwrap_or_else(|| format!("rebuild {}", recipe.name)),
                source: recipe.vcs_url.clone(),
            });
        }
        ArtifactClass::Other | ArtifactClass::Opaque | ArtifactClass::Unknown => {}
    }
}

fn build_cyclonedx_document(
    config: &ScanConfig,
    decisions: &[FileDecision],
    summary: &DedupSummary,
) -> Document {
    let root_ref = format!(
        "pkg:generic/{}@{}",
        encode_purl_qualifier(&config.inventory_name),
        encode_purl_qualifier(&config.inventory_version)
    );
    let mut components = Vec::new();
    let mut dep_refs = Vec::new();
    let mut tasks = Vec::new();

    for decision in decisions {
        let Some(sha256) = decision.sha256.as_deref() else {
            continue;
        };
        let (comp_name, comp_version, purl) = match &decision.recipe {
            Some(r) => (r.name.clone(), r.version.clone(), r.purl.clone()),
            None => (
                decision.basename.clone(),
                sha256[..12].to_string(),
                Some(format!(
                    "pkg:generic/{}@{}",
                    encode_purl_qualifier(&decision.basename),
                    &sha256[..12]
                )),
            ),
        };
        let bom_ref = format!(
            "urn:sbom-det:file:{}:{}",
            &sha256[..16],
            encode_purl_qualifier(&decision.path)
        );
        dep_refs.push(bom_ref.clone());

        let mut properties = vec![
            (
                "sbom_det:artifact_class".to_string(),
                decision.artifact_class.as_str().to_string(),
            ),
            (
                "sbom_det:disposition".to_string(),
                decision.disposition.as_str().to_string(),
            ),
            ("sbom_det:file_kind".to_string(), decision.file_kind.label()),
            ("sbom_det:path".to_string(), decision.path.clone()),
            (
                "sbom_det:size_bytes".to_string(),
                decision.size_bytes.to_string(),
            ),
        ];
        if let Some(alias) = &decision.canonical_alias {
            properties.push(("sbom_det:canonical_alias".to_string(), alias.clone()));
        }

        let mut external_references = Vec::new();
        if let Some(recipe) = &decision.recipe {
            properties.push((
                "sbom_det:attested_sha256".to_string(),
                recipe.attested_sha256.to_string(),
            ));
            properties.push((
                "sbom_det:remote_verified".to_string(),
                recipe.remote_verified.to_string(),
            ));
            if let Some(commit) = &recipe.commit_sha {
                properties.push(("sbom_det:commit_sha".to_string(), commit.clone()));
            }
            if let Some(lock_sha) = &recipe.lockfile_sha256 {
                properties.push(("sbom_det:lockfile_sha256".to_string(), lock_sha.clone()));
            }
            if let Some(triple) = &recipe.target_triple {
                properties.push(("sbom_det:target_triple".to_string(), triple.clone()));
            }
            if let Some(proof) = &recipe.closure_proof {
                properties.push(("sbom_det:closure_proof".to_string(), proof.clone()));
            }
            if let Some(url) = &recipe.source_url {
                external_references.push(ExternalRef {
                    kind: ExternalKind::Distribution,
                    url: url.clone(),
                    comment: Some(recipe.artifact_class.as_str().to_string()),
                });
            }
            if let Some(vcs) = &recipe.vcs_url {
                external_references.push(ExternalRef {
                    kind: ExternalKind::Vcs,
                    url: vcs.clone(),
                    comment: recipe.commit_sha.clone(),
                });
            }
            if decision.disposition == Disposition::Reproduce {
                if let Some(cmd) = &recipe.command {
                    tasks.push(FormulationTask {
                        bom_ref: format!("{bom_ref}#task"),
                        uid: sha256.to_string(),
                        name: format!("rehydrate {}", decision.basename),
                        description: Some(format!(
                            "Restore {} via {}",
                            decision.path,
                            recipe.artifact_class.as_str()
                        )),
                        input_refs: Vec::new(),
                        output_refs: vec![bom_ref.clone()],
                        depends_on_tasks: Vec::new(),
                        steps: vec![FormulationStep {
                            name: recipe.artifact_class.as_str().to_string(),
                            commands: vec![cmd.clone()],
                        }],
                        properties: vec![(
                            "sbom_det:target_path".to_string(),
                            decision.path.clone(),
                        )],
                    });
                }
            }
        }

        let kind = match decision.file_kind {
            FileKind::Elf { .. } => ComponentKind::Application,
            FileKind::Script | FileKind::Data | FileKind::Symlink { .. } => ComponentKind::File,
        };
        components.push(ComponentSpec {
            kind,
            name: comp_name,
            version: comp_version,
            bom_ref,
            purl,
            description: Some(decision.reason.clone()),
            sha256: vec![sha256.to_string()],
            properties,
            external_references,
        });
    }

    let formulation = if tasks.is_empty() {
        None
    } else {
        Some(FormulationSpec {
            bom_ref: format!("{root_ref}#formula"),
            workflow_ref: format!("{root_ref}#workflow"),
            uid: format!("{}@{}", config.inventory_name, config.inventory_version),
            name: format!("{} rehydration workflow", config.inventory_name),
            description: Some(
                "Deterministic rehydration commands for deduplicated reproducible components"
                    .to_string(),
            ),
            tasks,
            properties: vec![(
                "sbom_det:arch".to_string(),
                std::env::consts::ARCH.to_string(),
            )],
        })
    };

    Document {
        version: 1,
        timestamp: config.timestamp.clone(),
        tools: vec![ToolSpec {
            vendor: "stackhands".to_string(),
            name: "sbom-det".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }],
        metadata_component: ComponentSpec {
            kind: ComponentKind::Application,
            name: config.inventory_name.clone(),
            version: config.inventory_version.clone(),
            bom_ref: root_ref.clone(),
            purl: Some(root_ref.clone()),
            description: Some(
                "Fail-closed deterministic binary and package deduplication inventory".to_string(),
            ),
            sha256: Vec::new(),
            properties: Vec::new(),
            external_references: Vec::new(),
        },
        metadata_properties: vec![
            (
                "sbom_det:document_kind".to_string(),
                "binary-dedup-inventory".to_string(),
            ),
            (
                "sbom_det:strict_attested".to_string(),
                config.strict_attested.to_string(),
            ),
            (
                "sbom_det:total_bytes".to_string(),
                summary.total_bytes.to_string(),
            ),
            (
                "sbom_det:saved_bytes".to_string(),
                summary.saved_bytes.to_string(),
            ),
            (
                "sbom_det:capture_bytes".to_string(),
                summary.capture_bytes.to_string(),
            ),
        ],
        lifecycle: Some(LifecyclePhase::PostBuild),
        components,
        dependencies: vec![DependencyEdge {
            bom_ref: root_ref,
            depends_on: dep_refs,
        }],
        formulation,
    }
}

fn collect_scan_entries(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };
    if meta.file_type().is_symlink() || meta.file_type().is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if meta.file_type().is_dir() {
        let mut children: Vec<PathBuf> = fs::read_dir(path)
            .with_context(|| format!("read scan dir {}", path.display()))?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        children.sort();
        for child in children {
            collect_scan_entries(&child, out)?;
        }
    }
    Ok(())
}

fn inspect_regular_file(path: &Path) -> io::Result<(String, FileKind)> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 64];
    let mut header_len = 0usize;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if header_len < header.len() {
            let take = (header.len() - header_len).min(n);
            header[header_len..header_len + take].copy_from_slice(&buf[..take]);
            header_len += take;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hex_lower(&hasher.finalize());
    let kind = classify_header(&header[..header_len]);
    Ok((digest, kind))
}

fn classify_header(header: &[u8]) -> FileKind {
    if header.len() >= 20 && &header[0..4] == b"\x7fELF" {
        let is_le = header[5] != 2;
        let machine = if is_le {
            u16::from_le_bytes([header[18], header[19]])
        } else {
            u16::from_be_bytes([header[18], header[19]])
        };
        let arch = match machine {
            0x03 => "i386",
            0x28 => "arm",
            0x3e => "x86_64",
            0xb7 => "aarch64",
            0xf3 => "riscv64",
            _ => "unknown",
        };
        return FileKind::Elf {
            arch: arch.to_string(),
        };
    }
    if header.len() >= 2 && &header[0..2] == b"#!" {
        return FileKind::Script;
    }
    FileKind::Data
}

fn sha256_file_optional(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn is_40_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_stale_rollback_name(name: &str) -> bool {
    name.ends_with(".old")
        || name.ends_with(".bak")
        || name.contains(".bak.")
        || name.ends_with(".prev")
        || name.contains(".prev.")
        || name.ends_with(".before")
        || name.contains(".before.")
        || (name.starts_with('.') && name.ends_with(".tmp"))
}

fn file_kind_arch(kind: &FileKind) -> Option<String> {
    match kind {
        FileKind::Elf { arch } if arch != "unknown" => Some(arch.clone()),
        _ => None,
    }
}

fn source_purl(class: ArtifactClass, name: &str, version: &str, commit: Option<&str>) -> String {
    let scheme = match class {
        ArtifactClass::CargoGit => "cargo",
        ArtifactClass::GoGit => "golang",
        ArtifactClass::PacmanPkg | ArtifactClass::AurPkg => "alpm",
        ArtifactClass::PyPiSdist => "pypi",
        _ => "generic",
    };
    let enc_name = encode_purl_qualifier(name);
    let enc_ver = encode_purl_qualifier(version);
    match commit {
        Some(sha) => format!(
            "pkg:{scheme}/{enc_name}@{enc_ver}?commit={}",
            encode_purl_qualifier(sha)
        ),
        None => format!("pkg:{scheme}/{enc_name}@{enc_ver}"),
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@')
        })
    {
        return s.to_string();
    }
    let escaped = s.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_elf_x86_64(payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little endian
        bytes[18..20].copy_from_slice(&0x003eu16.to_le_bytes()); // x86_64
        bytes.extend_from_slice(payload);
        bytes
    }

    fn init_git_repo(dir: &Path, with_remote: bool, push_head: bool, dirty: bool) -> String {
        let run = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(dir)
                .arg("-c")
                .arg("user.name=Test User")
                .arg("-c")
                .arg("user.email=test@example.org")
                .arg("-c")
                .arg("commit.gpgsign=false")
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .expect("utf8")
                .trim()
                .to_string()
        };

        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"demo-tool\"\nversion = \"0.3.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(dir.join("Cargo.lock"), "version = 3\n").unwrap();
        fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();

        run(&["init", "-b", "main"]);
        run(&["add", "."]);
        run(&["commit", "-m", "initial"]);
        let head = run(&["rev-parse", "HEAD"]);

        if with_remote {
            let bare = dir.parent().unwrap().join("origin.git");
            fs::create_dir_all(&bare).unwrap();
            let init_bare = Command::new("git")
                .args(["init", "--bare", "--quiet"])
                .arg(&bare)
                .output()
                .expect("bare init");
            assert!(init_bare.status.success());
            run(&["remote", "add", "origin", &bare.to_string_lossy()]);
            if push_head {
                run(&["push", "-u", "origin", "main"]);
            }
        }
        if dirty {
            fs::write(
                dir.join("src/main.rs"),
                "fn main() { println!(\"dirty\"); }\n",
            )
            .unwrap();
        }
        head
    }

    #[test]
    fn dedup_fails_closed_for_opaque_and_deduplicates_aliases_and_attested_receipts() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        let libexec_dir = tmp.path().join("libexec");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&libexec_dir).unwrap();

        let tool_bytes = fake_elf_x86_64(b"attested-tool-v1");
        let tool_path = bin_dir.join("tool-a");
        let alias_path = libexec_dir.join("tool-a-copy");
        let opaque_path = bin_dir.join("mystery-bin");
        let boot_path = bin_dir.join("ttech-backup");
        let stale_path = bin_dir.join("tool-a.old");

        fs::write(&tool_path, &tool_bytes).unwrap();
        fs::write(&alias_path, &tool_bytes).unwrap();
        fs::write(&opaque_path, fake_elf_x86_64(b"unattributed")).unwrap();
        fs::write(&boot_path, fake_elf_x86_64(b"bootstrap-reader")).unwrap();
        fs::write(&stale_path, fake_elf_x86_64(b"stale-copy")).unwrap();

        let (tool_sha, _) = inspect_regular_file(&tool_path).unwrap();
        let (boot_sha, _) = inspect_regular_file(&boot_path).unwrap();

        let catalog_path = tmp.path().join("catalog.json");
        let catalog = ProvenanceCatalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            entries: vec![
                ProvenanceEntry {
                    binary_name: "tool-a".to_string(),
                    name: Some("tool-a".to_string()),
                    version: "1.2.3".to_string(),
                    artifact_class: ArtifactClass::GitHubReleaseAsset,
                    sha256: Some(tool_sha.clone()),
                    purl: None,
                    source_url: Some(
                        "https://github.com/example/tool-a/releases/download/v1.2.3/tool-a"
                            .to_string(),
                    ),
                    vcs_url: None,
                    commit_sha: None,
                    lockfile_sha256: None,
                    target_triple: Some("x86_64-unknown-linux-musl".to_string()),
                    command: None,
                    closure_proof: None,
                },
                // Even if bootstrap binary is in the catalog, bootstrap_names pins it to Capture.
                ProvenanceEntry {
                    binary_name: "ttech-backup".to_string(),
                    name: Some("ttech-backup".to_string()),
                    version: "0.7.0".to_string(),
                    artifact_class: ArtifactClass::CargoGit,
                    sha256: Some(boot_sha),
                    purl: None,
                    source_url: None,
                    vcs_url: Some("https://github.com/example/backup".to_string()),
                    commit_sha: Some("a".repeat(40)),
                    lockfile_sha256: None,
                    target_triple: None,
                    command: None,
                    closure_proof: None,
                },
            ],
        };
        fs::write(
            &catalog_path,
            serde_json::to_string_pretty(&catalog).unwrap(),
        )
        .unwrap();

        let cfg = ScanConfig {
            roots: vec![bin_dir.clone(), libexec_dir.clone()],
            pacman_db: None,
            git_roots: Vec::new(),
            catalog_files: vec![catalog_path],
            bootstrap_names: vec!["ttech-backup".to_string()],
            strict_attested: true,
            timestamp: None,
            inventory_name: "test-host".to_string(),
            inventory_version: "1".to_string(),
        };

        let report_a = build_dedup_report(&cfg).unwrap();
        let report_b = build_dedup_report(&cfg).unwrap();
        assert_eq!(report_a.sbom.to_bytes(), report_b.sbom.to_bytes());

        let by_name: BTreeMap<&str, &FileDecision> = report_a
            .plan
            .decisions
            .iter()
            .map(|d| (d.basename.as_str(), d))
            .collect();
        assert_eq!(by_name["tool-a"].disposition, Disposition::Reproduce);
        assert_eq!(
            by_name["tool-a-copy"].disposition,
            Disposition::DuplicateAlias
        );
        assert_eq!(by_name["mystery-bin"].disposition, Disposition::Capture);
        assert_eq!(by_name["ttech-backup"].disposition, Disposition::Capture);
        assert_eq!(report_a.plan.summary.reproducible_files, 1);
        assert_eq!(report_a.plan.summary.duplicate_alias_files, 1);
        assert_eq!(report_a.plan.summary.capture_files, 3);
        assert_eq!(report_a.plan.summary.stale_warnings.len(), 1);
        assert_eq!(
            report_a.plan.summary.saved_bytes,
            (tool_bytes.len() * 2) as u64
        );
        assert_eq!(report_a.rehydration.release_downloads.len(), 1);
        assert_eq!(report_a.rehydration.duplicate_aliases.len(), 1);
    }

    #[test]
    fn catalog_sha256_mismatch_fails_closed_with_drift_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("drifted"), fake_elf_x86_64(b"new-bytes")).unwrap();

        let catalog_path = tmp.path().join("catalog.json");
        let catalog = ProvenanceCatalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            entries: vec![ProvenanceEntry {
                binary_name: "drifted".to_string(),
                name: None,
                version: "1.0.0".to_string(),
                artifact_class: ArtifactClass::GitHubReleaseAsset,
                sha256: Some("0".repeat(64)),
                purl: None,
                source_url: Some(
                    "https://github.com/example/drifted/releases/download/v1/drifted".to_string(),
                ),
                vcs_url: None,
                commit_sha: None,
                lockfile_sha256: None,
                target_triple: None,
                command: None,
                closure_proof: None,
            }],
        };
        fs::write(
            &catalog_path,
            serde_json::to_string_pretty(&catalog).unwrap(),
        )
        .unwrap();

        let cfg = ScanConfig {
            roots: vec![bin_dir],
            catalog_files: vec![catalog_path],
            ..ScanConfig::default()
        };
        let report = build_dedup_report(&cfg).unwrap();
        assert_eq!(report.plan.decisions[0].disposition, Disposition::Capture);
        assert!(report
            .plan
            .summary
            .drift_warnings
            .iter()
            .any(|w| w.contains("does not match catalog receipt")));
    }

    #[test]
    fn git_workspace_strict_mode_attaches_recipe_and_export_enables_strict_dedup() {
        let tmp = tempfile::tempdir().unwrap();
        let git_root = tmp.path().join("src");
        let repo_dir = git_root.join("demo-tool");
        let head = init_git_repo(&repo_dir, true, true, false);

        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let elf = fake_elf_x86_64(b"compiled-demo-tool");
        fs::write(bin_dir.join("demo-tool"), &elf).unwrap();

        // Strict mode without catalog: discovers clean pushed recipe, fails closed to Capture.
        let strict_cfg = ScanConfig {
            roots: vec![bin_dir.clone()],
            git_roots: vec![git_root.clone()],
            strict_attested: true,
            ..ScanConfig::default()
        };
        let strict_report = build_dedup_report(&strict_cfg).unwrap();
        let decision = &strict_report.plan.decisions[0];
        assert_eq!(decision.disposition, Disposition::Capture);
        assert_eq!(decision.artifact_class, ArtifactClass::CargoGit);
        let recipe = decision.recipe.as_ref().expect("recipe");
        assert_eq!(recipe.commit_sha.as_deref(), Some(head.as_str()));
        assert!(recipe.remote_verified);

        // Export pinned receipt catalog, then re-scan in strict mode -> Reproduce!
        let exported = export_provenance_catalog(&strict_report);
        assert_eq!(exported.entries.len(), 1);
        let cat_path = tmp.path().join("exported-catalog.json");
        fs::write(&cat_path, serde_json::to_string_pretty(&exported).unwrap()).unwrap();

        let attested_cfg = ScanConfig {
            roots: vec![bin_dir],
            git_roots: vec![git_root],
            catalog_files: vec![cat_path],
            strict_attested: true,
            ..ScanConfig::default()
        };
        let attested_report = build_dedup_report(&attested_cfg).unwrap();
        assert_eq!(
            attested_report.plan.decisions[0].disposition,
            Disposition::Reproduce
        );
        assert_eq!(attested_report.plan.summary.saved_bytes, elf.len() as u64);
    }

    #[test]
    fn dirty_git_repo_always_fails_closed_even_when_not_strict() {
        let tmp = tempfile::tempdir().unwrap();
        let git_root = tmp.path().join("src");
        let repo_dir = git_root.join("demo-tool");
        init_git_repo(&repo_dir, true, true, true);

        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("demo-tool"), fake_elf_x86_64(b"dirty-build")).unwrap();

        let cfg = ScanConfig {
            roots: vec![bin_dir],
            git_roots: vec![git_root],
            strict_attested: false,
            ..ScanConfig::default()
        };
        let report = build_dedup_report(&cfg).unwrap();
        assert_eq!(report.plan.decisions[0].disposition, Disposition::Capture);
        assert!(report
            .plan
            .summary
            .drift_warnings
            .iter()
            .any(|w| w.contains("dirty Git checkout")));
    }

    #[test]
    fn pacman_local_db_parser_distinguishes_official_and_aur() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("pacman");
        let official_dir = db.join("ripgrep-14.1.0-1");
        let aur_dir = db.join("custom-aur-0.2.0-1");
        fs::create_dir_all(&official_dir).unwrap();
        fs::create_dir_all(&aur_dir).unwrap();

        let target_a = tmp.path().join("usr/bin/rg");
        let target_b = tmp.path().join("usr/bin/custom-aur");
        fs::create_dir_all(target_a.parent().unwrap()).unwrap();
        fs::write(&target_a, fake_elf_x86_64(b"rg")).unwrap();
        fs::write(&target_b, fake_elf_x86_64(b"aur")).unwrap();

        fs::write(
            official_dir.join("desc"),
            "%NAME%\nripgrep\n\n%VERSION%\n14.1.0-1\n\n%ARCH%\nx86_64\n\n%PACKAGER%\nArch Dev <dev@archlinux.org>\n\n%VALIDATION%\npgp\n",
        )
        .unwrap();
        fs::write(
            official_dir.join("files"),
            format!(
                "%FILES%\n{}\n",
                target_a.to_string_lossy().trim_start_matches('/')
            ),
        )
        .unwrap();

        fs::write(
            aur_dir.join("desc"),
            "%NAME%\ncustom-aur\n\n%VERSION%\n0.2.0-1\n\n%ARCH%\nx86_64\n\n%PACKAGER%\nUnknown Packager\n\n%VALIDATION%\nnone\n",
        )
        .unwrap();
        fs::write(
            aur_dir.join("files"),
            format!(
                "%FILES%\n{}\n",
                target_b.to_string_lossy().trim_start_matches('/')
            ),
        )
        .unwrap();

        let cfg = ScanConfig {
            roots: vec![tmp.path().join("usr/bin")],
            pacman_db: Some(db),
            ..ScanConfig::default()
        };
        let report = build_dedup_report(&cfg).unwrap();
        let by_name: BTreeMap<&str, &FileDecision> = report
            .plan
            .decisions
            .iter()
            .map(|d| (d.basename.as_str(), d))
            .collect();
        assert_eq!(by_name["rg"].artifact_class, ArtifactClass::PacmanPkg);
        assert_eq!(by_name["rg"].disposition, Disposition::Reproduce);
        assert_eq!(by_name["custom-aur"].artifact_class, ArtifactClass::AurPkg);
        assert_eq!(by_name["custom-aur"].disposition, Disposition::Reproduce);
        assert_eq!(report.rehydration.pacman_packages, vec!["ripgrep"]);
        assert_eq!(report.rehydration.aur_packages, vec!["custom-aur"]);
    }
}
