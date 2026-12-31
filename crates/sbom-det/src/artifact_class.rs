//! What kind of artifact a source URL or provenance entry denotes, and whether
//! a checksum seeded from one ecosystem describes the same bytes in another.
//!
//! A version number alone does not identify bytes. GitHub serves two distinct
//! tarballs for a single tag (`/archive/refs/tags/v1.2.3.tar.gz` versus
//! `/releases/download/v1.2.3/asset.tar.xz`), and local host binaries can come
//! from Cargo/Zig/Go source checkouts, Arch/pacman repositories, AUR builds,
//! signed closures, or opaque unattributed files. Classifying every source
//! refuses silent cross-class checksum transfer and drives fail-closed
//! reproducibility decisions.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The kind of artifact a source URL or binary provenance entry resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactClass {
    /// A tarball GitHub generates from a tag or branch: `/archive/...`.
    #[serde(rename = "github-tag-archive")]
    GitHubTagArchive,
    /// A file uploaded to a GitHub release: `/releases/download/...`.
    #[serde(rename = "github-release-asset")]
    GitHubReleaseAsset,
    /// A source distribution from the Python package index.
    #[serde(rename = "pypi-sdist")]
    PyPiSdist,
    /// A SourceForge file release.
    #[serde(rename = "sourceforge")]
    SourceForge,
    /// A generic Git checkout with no single archive hash.
    #[serde(rename = "git-checkout")]
    GitCheckout,
    /// A Rust binary built from a pinned Git commit and `Cargo.lock`.
    #[serde(rename = "cargo-git")]
    CargoGit,
    /// A Zig binary built from a pinned Git commit and `build.zig.zon`.
    #[serde(rename = "zig-git")]
    ZigGit,
    /// A Go binary built from a pinned Git commit and `go.sum`.
    #[serde(rename = "go-git")]
    GoGit,
    /// A file owned by an official Arch/pacman package database entry.
    #[serde(rename = "pacman-pkg")]
    PacmanPkg,
    /// A file built from a foreign or AUR package recipe.
    #[serde(rename = "aur-pkg")]
    AurPkg,
    /// A relocatable signed closure with a detached transparency proof.
    #[serde(rename = "eb-closure")]
    EbClosure,
    /// A recognised URL whose class carries no cross-ecosystem hazard.
    #[serde(rename = "other")]
    Other,
    /// An unattributed local file or binary; always fails closed to capture.
    #[serde(rename = "opaque")]
    Opaque,
    /// Nothing to classify: no URL, or one that parses as nothing useful.
    #[serde(rename = "unknown")]
    Unknown,
}

impl ArtifactClass {
    /// The stable lowercase name used in output and messages.
    pub fn as_str(self) -> &'static str {
        match self {
            ArtifactClass::GitHubTagArchive => "github-tag-archive",
            ArtifactClass::GitHubReleaseAsset => "github-release-asset",
            ArtifactClass::PyPiSdist => "pypi-sdist",
            ArtifactClass::SourceForge => "sourceforge",
            ArtifactClass::GitCheckout => "git-checkout",
            ArtifactClass::CargoGit => "cargo-git",
            ArtifactClass::ZigGit => "zig-git",
            ArtifactClass::GoGit => "go-git",
            ArtifactClass::PacmanPkg => "pacman-pkg",
            ArtifactClass::AurPkg => "aur-pkg",
            ArtifactClass::EbClosure => "eb-closure",
            ArtifactClass::Other => "other",
            ArtifactClass::Opaque => "opaque",
            ArtifactClass::Unknown => "unknown",
        }
    }

    /// Whether this class represents a known reproducible provenance route.
    ///
    /// `Opaque`, `Other`, and `Unknown` return `false` so unattributed files
    /// fail closed to raw blob capture.
    pub fn is_reproducible(self) -> bool {
        !matches!(
            self,
            ArtifactClass::Opaque | ArtifactClass::Other | ArtifactClass::Unknown
        )
    }

    /// Whether a checksum may be carried from `self` to `other`.
    ///
    /// Only equal known classes are compatible. `Unknown` and `Opaque` never
    /// certify a transfer.
    pub fn checksum_transfers_to(self, other: ArtifactClass) -> bool {
        !matches!(self, ArtifactClass::Unknown | ArtifactClass::Opaque) && self == other
    }

    /// Whether two different classes are known to serve different bytes for
    /// the same version.
    pub fn conflicts_with(self, other: ArtifactClass) -> bool {
        use ArtifactClass::*;
        if matches!(self, Unknown | Opaque) || matches!(other, Unknown | Opaque) || self == other {
            return false;
        }
        matches!(
            (self, other),
            (GitHubTagArchive, GitHubReleaseAsset)
                | (GitHubReleaseAsset, GitHubTagArchive)
                | (GitHubTagArchive, PyPiSdist)
                | (PyPiSdist, GitHubTagArchive)
                | (GitHubReleaseAsset, PyPiSdist)
                | (PyPiSdist, GitHubReleaseAsset)
                | (GitHubTagArchive, SourceForge)
                | (SourceForge, GitHubTagArchive)
                | (GitHubReleaseAsset, SourceForge)
                | (SourceForge, GitHubReleaseAsset)
                | (PyPiSdist, SourceForge)
                | (SourceForge, PyPiSdist)
        )
    }
}

impl fmt::Display for ArtifactClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classify a download URL by its path shape.
pub fn classify_url(url: &str) -> ArtifactClass {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return ArtifactClass::Unknown;
    }
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("git://")
        || lower.starts_with("git+")
        || lower.ends_with(".git")
        || lower.starts_with("ssh://git@")
    {
        return ArtifactClass::GitCheckout;
    }

    let host_and_path = lower
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&lower);
    let (host, path) = host_and_path.split_once('/').unwrap_or((host_and_path, ""));

    if host.contains("github.com") || host.contains("codeload.github.com") {
        if path.contains("/releases/download/") {
            return ArtifactClass::GitHubReleaseAsset;
        }
        if path.contains("/archive") || path.contains("/tar.gz/") || path.contains("/zip/") {
            return ArtifactClass::GitHubTagArchive;
        }
        return ArtifactClass::Other;
    }

    if host.contains("pythonhosted.org")
        || host.contains("pypi.python.org")
        || host.contains("pypi.io")
        || host.contains("pypi.org")
    {
        return ArtifactClass::PyPiSdist;
    }

    if host.contains("sourceforge.net") || host.ends_with(".sf.net") {
        return ArtifactClass::SourceForge;
    }

    ArtifactClass::Other
}

/// Classify a foreign recipe's source, which may name a checkout instead of a
/// download.
pub fn classify_foreign(url: Option<&str>, git: Option<&str>) -> ArtifactClass {
    if let Some(git) = git {
        if !git.trim().is_empty() {
            return ArtifactClass::GitCheckout;
        }
    }
    match url {
        Some(u) => classify_url(u),
        None => ArtifactClass::Unknown,
    }
}

/// How serious a source-verification finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingLevel {
    /// The checksum is known to describe different bytes than the source.
    Error,
    /// The question could not be answered, so the checksum is unverified.
    Warning,
}

/// One statement about a source and the checksum attached to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFinding {
    /// Whether this is a known mismatch or merely unverified.
    pub level: FindingLevel,
    /// What was found, in terms a reviewer can act on.
    pub message: String,
}

impl SourceFinding {
    fn error(message: String) -> Self {
        Self {
            level: FindingLevel::Error,
            message,
        }
    }

    fn warning(message: String) -> Self {
        Self {
            level: FindingLevel::Warning,
            message,
        }
    }
}

impl fmt::Display for SourceFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = match self.level {
            FindingLevel::Error => "err",
            FindingLevel::Warning => "warn",
        };
        write!(f, "[{tag}] {}", self.message)
    }
}

/// Where a checksum came from, when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededChecksum {
    /// Ecosystem the value was copied from, for the message.
    pub origin: String,
    /// The URL that value was computed over.
    pub source_url: Option<String>,
    /// A git remote, when the foreign recipe built from a checkout.
    pub git: Option<String>,
    /// The value copied across, quoted back in a mismatch message.
    pub sha256: Option<String>,
}

type VersionReader = fn(&str) -> Option<String>;

/// The version an upstream build system declares for itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredVersion {
    /// The version string as the build system writes it.
    pub value: String,
    /// The file and construct it came from.
    pub source: String,
}

/// Read the version an upstream source tree declares, if any build system in it
/// states one unambiguously.
pub fn declared_version(source_tree: &Path) -> Option<DeclaredVersion> {
    let readers: &[(&str, VersionReader)] = &[
        ("CMakeLists.txt", cmake_project_version),
        ("Cargo.toml", toml_package_version),
        ("pyproject.toml", toml_package_version),
        ("meson.build", meson_project_version),
        ("configure.ac", autoconf_init_version),
    ];
    for (name, read) in readers {
        let path = source_tree.join(name);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(value) = read(&text) {
            return Some(DeclaredVersion {
                value,
                source: (*name).to_string(),
            });
        }
    }
    None
}

fn cmake_project_version(text: &str) -> Option<String> {
    let re = regex::Regex::new(r"(?is)\bproject\s*\((.*?)\)").ok()?;
    let caps = re.captures(text)?;
    let body = caps.get(1)?.as_str();
    let ver = regex::Regex::new(r"(?i)\bVERSION\s+([0-9][0-9A-Za-z.\-+]*)").ok()?;
    Some(ver.captures(body)?.get(1)?.as_str().to_string())
}

fn toml_package_version(text: &str) -> Option<String> {
    let re = regex::Regex::new(r#"(?m)^\s*version\s*=\s*"([^"]+)""#).ok()?;
    Some(re.captures(text)?.get(1)?.as_str().to_string())
}

fn meson_project_version(text: &str) -> Option<String> {
    let re = regex::Regex::new(r"(?is)\bproject\s*\(.*?version\s*:\s*'([^']+)'").ok()?;
    Some(re.captures(text)?.get(1)?.as_str().to_string())
}

fn autoconf_init_version(text: &str) -> Option<String> {
    let re = regex::Regex::new(r"(?is)AC_INIT\s*\(\s*\[[^\]]*\]\s*,\s*\[([^\]]+)\]").ok()?;
    Some(re.captures(text)?.get(1)?.as_str().trim().to_string())
}

fn release_part(recipe_version: &str) -> &str {
    let re = regex::Regex::new(r"^(.*?)[-_.](?:dev_?)?(?:20\d{6}|[0-9a-f]{7,40})$").ok();
    match re.and_then(|r| {
        r.captures(recipe_version)
            .and_then(|c| c.get(1))
            .map(|m| m.start()..m.end())
    }) {
        Some(range) => &recipe_version[range],
        None => recipe_version,
    }
}

/// Compare a recipe's version against the version its source tree declares.
pub fn verify_declared_version(
    recipe_version: &str,
    declared: Option<&DeclaredVersion>,
) -> Vec<SourceFinding> {
    let mut findings = Vec::new();
    let Some(declared) = declared else {
        findings.push(SourceFinding::warning(
            "no build system in the source tree declares a version, so the recipe version \
             is unverified against what the code reports"
                .into(),
        ));
        return findings;
    };
    let release = release_part(recipe_version);
    if release != declared.value {
        findings.push(SourceFinding::warning(format!(
            "recipe version {recipe_version} names release {release}, while {} declares {}; \
             a module built from this source reports {} to whoever runs it",
            declared.source, declared.value, declared.value
        )));
    }
    findings
}

/// Verify a recipe's source URLs against a checksum seeded from another ecosystem.
pub fn verify_sources(
    source_urls: &[String],
    seeded: Option<&SeededChecksum>,
) -> Vec<SourceFinding> {
    let mut findings = Vec::new();

    if source_urls.is_empty() {
        findings.push(SourceFinding::warning(
            "no source_urls to classify: a seeded checksum cannot be verified against \
             the artifact this recipe downloads"
                .into(),
        ));
    }

    let classes: Vec<(String, ArtifactClass)> = source_urls
        .iter()
        .map(|u| (u.clone(), classify_url(u)))
        .collect();

    for (url, class) in &classes {
        if *class == ArtifactClass::Unknown {
            findings.push(SourceFinding::warning(format!(
                "source URL {url:?} could not be classified"
            )));
        }
    }

    let Some(seed) = seeded else {
        return findings;
    };

    let seed_class = classify_foreign(seed.source_url.as_deref(), seed.git.as_deref());
    if seed_class == ArtifactClass::Unknown {
        findings.push(SourceFinding::warning(format!(
            "checksum seeded from {} has no classifiable source, so it is unverified",
            seed.origin
        )));
        return findings;
    }

    if seed_class == ArtifactClass::GitCheckout {
        findings.push(SourceFinding::error(format!(
            "checksum seeded from {} was taken from a git checkout ({}), which has no \
             artifact hash; it cannot describe a downloaded file",
            seed.origin,
            seed.git.as_deref().unwrap_or("unknown remote")
        )));
        return findings;
    }

    if classes
        .iter()
        .any(|(_, class)| seed_class.checksum_transfers_to(*class))
    {
        return findings;
    }

    for (url, class) in &classes {
        if seed_class.conflicts_with(*class) {
            findings.push(SourceFinding::error(format!(
                "checksum seeded from {} is a {seed_class} hash ({}), but this recipe \
                 downloads a {class} from {url:?}; the same version serves different \
                 bytes for these two, so the value is wrong",
                seed.origin,
                seed.sha256.as_deref().unwrap_or("no value"),
            )));
        } else if *class != ArtifactClass::Unknown {
            findings.push(SourceFinding::warning(format!(
                "checksum seeded from {} is a {seed_class} hash but this recipe \
                 downloads a {class} from {url:?}; the classes differ and the value is \
                 unverified",
                seed.origin
            )));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_archive_and_release_conflict() {
        assert_eq!(
            classify_url(
                "https://github.com/llvm/llvm-project/archive/refs/tags/llvmorg-22.1.8.tar.gz"
            ),
            ArtifactClass::GitHubTagArchive
        );
        assert_eq!(
            classify_url(
                "https://github.com/llvm/llvm-project/releases/download/llvmorg-22.1.8/llvm-project-22.1.8.src.tar.xz"
            ),
            ArtifactClass::GitHubReleaseAsset
        );
        assert!(ArtifactClass::GitHubTagArchive.conflicts_with(ArtifactClass::GitHubReleaseAsset));
        assert!(!ArtifactClass::GitHubTagArchive
            .checksum_transfers_to(ArtifactClass::GitHubReleaseAsset));
    }

    #[test]
    fn opaque_and_unknown_never_certify_reproducibility() {
        assert!(!ArtifactClass::Opaque.is_reproducible());
        assert!(!ArtifactClass::Unknown.is_reproducible());
        assert!(!ArtifactClass::Other.is_reproducible());
        assert!(ArtifactClass::CargoGit.is_reproducible());
        assert!(ArtifactClass::PacmanPkg.is_reproducible());
        assert!(ArtifactClass::EbClosure.is_reproducible());
        assert!(!ArtifactClass::Opaque.checksum_transfers_to(ArtifactClass::Opaque));
    }
}
