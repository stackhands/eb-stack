//! Ordered local package source roots for robot-hole discovery.
//!
//! When a package-closure hole has no compatible target-robot candidate and no
//! explicit catalog override, these roots supply EasyBuild recipes at other
//! generations (annual-bump path) and unambiguous conda-forge, Spack, or Cargo
//! recipes (new-package path). Lookup uses package identity normalization and
//! version requirements only — never package-name control flow.

use crate::domain::{Candidate, Toolchain};
use crate::eb_parse::parse_easyconfig_tree;
use crate::foreign::{detect_foreign_format, parse_foreign_path, ForeignFormat};
use crate::hierarchy::{hierarchy_for, is_system_toolchain, known_hierarchy, ToolchainHierarchy};
use crate::package_catalog::{CatalogProviderKind, PackageSourceProvider};
use crate::package_config::PackageConfigLayer;
use crate::package_solve::UnsatisfiedDirectDependency;
use crate::version::{cmp_version, matches_req};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Schema version of a source-roots configuration.
pub const PACKAGE_SOURCE_ROOTS_SCHEMA_VERSION: u32 = 1;

/// Kind of local recipe index under a source root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceRootKind {
    /// EasyBuild easyconfig tree (`.eb` files, any generation).
    ///
    /// Public TOML spelling is `easybuild` (not `easy-build`).
    #[serde(rename = "easybuild", alias = "easy-build")]
    EasyBuild,
    /// conda-forge recipes or feedstocks (`meta.yaml` / `recipe.yaml`).
    CondaForge,
    /// Spack package tree (`package.py` files).
    Spack,
    /// Cargo.toml or crates.io JSON documents for crate / PyO3 leftovers.
    Cargo,
}

impl SourceRootKind {
    /// The stable kebab-case name used in configuration and output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EasyBuild => "easybuild",
            Self::CondaForge => "conda-forge",
            Self::Spack => "spack",
            Self::Cargo => "cargo",
        }
    }
}

/// One ordered local root in a package-sources configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRoot {
    /// What kind of recipes this root holds.
    pub kind: SourceRootKind,
    /// Directory to walk.
    pub path: PathBuf,
    /// Package-neutral authoring layers applied to foreign recipes discovered
    /// under this root. This is where shared provider aliases and exclusions
    /// live; package-specific policy remains an explicit catalog override.
    #[serde(default)]
    pub package_config: Vec<PathBuf>,
}

/// Layered ordered source roots (package-neutral public configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PackageSourceRoots {
    #[serde(default = "default_schema_version")]
    /// Must equal [`PACKAGE_SOURCE_ROOTS_SCHEMA_VERSION`].
    pub schema_version: u32,
    #[serde(default)]
    /// Roots searched for package sources, in order.
    pub source_roots: Vec<SourceRoot>,
}

fn default_schema_version() -> u32 {
    PACKAGE_SOURCE_ROOTS_SCHEMA_VERSION
}

/// One discovered recipe candidate with enough identity for selection evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCandidate {
    /// Package name as the recipe declares it.
    pub name: String,
    /// Version the recipe declares.
    pub version: String,
    /// Recipe file this was read from.
    pub path: PathBuf,
    /// Which root it came from.
    pub kind: SourceRootKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Foreign format, when the recipe is not an easyconfig.
    pub format: Option<ForeignFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Toolchain the recipe targets, for an easyconfig.
    pub toolchain: Option<Toolchain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Versionsuffix, when the recipe carries one.
    pub versionsuffix: Option<String>,
    #[serde(default)]
    /// Configuration layers to apply when this candidate is generated from.
    pub package_config: Vec<PathBuf>,
    #[serde(default)]
    /// Positional source checksums the root supplies for this candidate.
    pub source_checksums: Vec<String>,
}

/// A recipe that was found under a configured source root but could not be
/// parsed. `name` is retained when it can be inferred without interpreting the
/// invalid recipe, allowing lookup to distinguish relevant failures from
/// unrelated syntax that appears elsewhere in a broad source tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceParseFailure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Package name, when enough was parsed to learn it.
    pub name: Option<String>,
    /// Recipe that failed to parse.
    pub path: PathBuf,
    /// Root it came from.
    pub kind: SourceRootKind,
    /// Format it was read as.
    pub format: ForeignFormat,
    /// Why it failed. Kept so a missing provider can be explained by a
    /// parse failure rather than looking like an absent recipe.
    pub error: String,
}

/// Indexed view of all configured source roots for hole resolution.
#[derive(Debug, Clone, Default)]
pub struct PackageSourceIndex {
    easybuild: Vec<DiscoveredCandidate>,
    easybuild_solver: Vec<Candidate>,
    foreign: Vec<DiscoveredCandidate>,
    parse_failures: Vec<SourceParseFailure>,
    /// Easyconfigs directories and other source roots that were indexed.
    scanned_roots: Vec<PathBuf>,
}

#[derive(Debug, Error)]
/// Why source roots could not be configured or read.
pub enum PackageSourceError {
    #[error("unsupported package-sources schema version {0}")]
    /// The configuration declares a schema this build does not read.
    UnsupportedSchema(u32),
    #[error("package-sources TOML: {0}")]
    /// The configuration is not valid TOML.
    Toml(#[from] toml::de::Error),
    #[error("read package-sources {0}: {1}")]
    /// A configured path could not be read.
    Io(String, #[source] std::io::Error),
    #[error("package-sources entry path cannot be empty")]
    /// A root has an empty path.
    EmptyPath,
    #[error("package-sources package_config path cannot be empty")]
    /// A configuration layer path is empty.
    EmptyPackageConfigPath,
    #[error("EasyBuild source roots cannot declare package_config layers")]
    /// An easyconfig root was given configuration layers, which only apply
    /// when generating from a foreign recipe.
    EasyBuildPackageConfig,
    #[error("package-sources discovery: {0}")]
    /// A root could not be walked.
    Discovery(String),
    #[error("package-sources package config {0}: {1}")]
    /// A configuration layer for a discovered candidate was invalid.
    PackageConfig(String, String),
}

/// Typed discovery failure with candidate evidence for operators and tests.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProviderDiscoveryError {
    #[error(
        "no package source for {name}{version_req}: scanned roots but found no compatible recipe"
    )]
    /// No candidate matched the requirement.
    Missing {
        /// Package that was needed.
        name: String,
        /// Requirement it had to meet.
        version_req: String,
        /// Candidates considered and rejected.
        candidates: Vec<DiscoveredCandidate>,
    },
    #[error("ambiguous package sources for {name}{version_req}: {count} compatible candidates")]
    /// Several candidates matched and none is clearly right.
    Ambiguous {
        /// Package with several matches.
        name: String,
        /// Requirement they all meet.
        version_req: String,
        /// How many matched.
        count: usize,
        /// The candidates in question.
        candidates: Vec<DiscoveredCandidate>,
    },
    #[error(
        "discovered provider {name} version {provided} does not satisfy requirement {required}"
    )]
    /// A candidate exists but cannot satisfy the required version.
    Incompatible {
        /// Package whose candidate is the wrong version.
        name: String,
        /// Version available.
        provided: String,
        /// Version needed.
        required: String,
        /// Candidates considered.
        candidates: Vec<DiscoveredCandidate>,
    },
    #[error("package source for {name}{version_req} could not be parsed: {failures:?}")]
    /// Every candidate that could have matched failed to parse.
    SourceParseFailure {
        /// Package whose candidates all failed to parse.
        name: String,
        /// Requirement that had to be met.
        version_req: String,
        /// Why each candidate failed.
        failures: Vec<SourceParseFailure>,
    },
}

impl PackageSourceRoots {
    /// Parse source roots from TOML text.
    pub fn from_toml_str(input: &str) -> Result<Self, PackageSourceError> {
        let roots: Self = toml::from_str(input)?;
        roots.validate()?;
        Ok(roots)
    }

    /// Parse source roots from a file, resolving relative paths against it.
    pub fn from_path(path: &Path) -> Result<Self, PackageSourceError> {
        let input = std::fs::read_to_string(path)
            .map_err(|error| PackageSourceError::Io(path.display().to_string(), error))?;
        let mut roots: Self = toml::from_str(&input)?;
        let base = path.parent().map(Path::to_path_buf);
        for root in &mut roots.source_roots {
            if root.path.as_os_str().is_empty() {
                return Err(PackageSourceError::EmptyPath);
            }
            if !root.path.is_absolute() {
                if let Some(base_dir) = &base {
                    root.path = base_dir.join(&root.path);
                }
            }
            for config in &mut root.package_config {
                if config.as_os_str().is_empty() {
                    return Err(PackageSourceError::EmptyPackageConfigPath);
                }
                if !config.is_absolute() {
                    if let Some(base_dir) = &base {
                        *config = base_dir.join(&*config);
                    }
                }
            }
        }
        roots.validate()?;
        Ok(roots)
    }

    /// Whether any root is configured.
    pub fn is_empty(&self) -> bool {
        self.source_roots.is_empty()
    }

    fn validate(&self) -> Result<(), PackageSourceError> {
        if self.schema_version != PACKAGE_SOURCE_ROOTS_SCHEMA_VERSION {
            return Err(PackageSourceError::UnsupportedSchema(self.schema_version));
        }
        for root in &self.source_roots {
            if root.path.as_os_str().is_empty() {
                return Err(PackageSourceError::EmptyPath);
            }
            if root.kind == SourceRootKind::EasyBuild && !root.package_config.is_empty() {
                return Err(PackageSourceError::EasyBuildPackageConfig);
            }
            if root
                .package_config
                .iter()
                .any(|path| path.as_os_str().is_empty())
            {
                return Err(PackageSourceError::EmptyPackageConfigPath);
            }
        }
        Ok(())
    }

    /// Append roots from another layer; later roots retain later-list order.
    pub fn extend_from(&mut self, other: &PackageSourceRoots) {
        self.source_roots.extend(other.source_roots.iter().cloned());
    }

    /// Add a root with no configuration layers.
    pub fn push(&mut self, kind: SourceRootKind, path: PathBuf) {
        self.source_roots.push(SourceRoot {
            kind,
            path,
            package_config: Vec::new(),
        });
    }
}

impl PackageSourceIndex {
    /// Walk every configured root and index parseable package identities.
    pub fn build(roots: &PackageSourceRoots) -> Result<Self, PackageSourceError> {
        Self::build_with_easybuild_candidates(roots, &[], &[])
    }

    /// Build a closure index while reusing the robot parser's EasyBuild candidates.
    ///
    /// `covered_easybuild_roots` identifies source roots represented by
    /// `easybuild_candidates`. Other EasyBuild-only source roots are parsed,
    /// while foreign roots always retain their syntax-aware discovery path.
    pub(crate) fn build_with_easybuild_candidates(
        roots: &PackageSourceRoots,
        easybuild_candidates: &[Candidate],
        covered_easybuild_roots: &[PathBuf],
    ) -> Result<Self, PackageSourceError> {
        let mut index = Self {
            scanned_roots: covered_easybuild_roots.to_vec(),
            ..Self::default()
        };
        for candidate in easybuild_candidates {
            index.push_easybuild_candidate(candidate.clone());
        }
        for root in &roots.source_roots {
            if !index.scanned_roots.iter().any(|path| path == &root.path) {
                index.scanned_roots.push(root.path.clone());
            }
        }
        for root in &roots.source_roots {
            match root.kind {
                SourceRootKind::EasyBuild
                    if covered_easybuild_roots
                        .iter()
                        .any(|covered| covered == &root.path) => {}
                SourceRootKind::EasyBuild => index.index_easybuild(&root.path)?,
                SourceRootKind::CondaForge => index.index_conda(root)?,
                SourceRootKind::Spack => index.index_spack(root)?,
                SourceRootKind::Cargo => index.index_cargo(root)?,
            }
        }
        Ok(index)
    }

    /// Candidates parsed from easyconfig roots.
    pub fn easybuild_candidates(&self) -> &[DiscoveredCandidate] {
        &self.easybuild
    }

    /// Candidates parsed from foreign-recipe roots.
    pub fn foreign_candidates(&self) -> &[DiscoveredCandidate] {
        &self.foreign
    }

    /// Recipes that could not be parsed, so a gap can be explained.
    pub fn parse_failures(&self) -> &[SourceParseFailure] {
        &self.parse_failures
    }

    /// Directories this index was built from, in the order they were given.
    pub fn scanned_roots(&self) -> &[PathBuf] {
        &self.scanned_roots
    }

    /// Name foreign candidates through `policy`'s alias table when their root
    /// brought no package config of its own.
    ///
    /// A `--conda-source` root carries no layers, while the package being
    /// planned does: its alias `libmetatomic-torch = "metatomic-torch"` is
    /// what turned the dependency into the hole `metatomic-torch`, so the
    /// same table has to name `libmetatomic-torch-feedstock` for the hole to
    /// find it. Only aliases rename; a root's own layers still win.
    pub fn adopt_dependency_name_policy(&mut self, policy: &PackageConfigLayer) {
        let layers = std::slice::from_ref(policy);
        for candidate in &mut self.foreign {
            if candidate.package_config.is_empty() {
                candidate.name = provider_name_for_foreign(&candidate.name, layers);
            }
        }
        for failure in &mut self.parse_failures {
            if let Some(name) = failure.name.as_mut() {
                *name = provider_name_for_foreign(name, layers);
            }
        }
    }

    pub(crate) fn retargeted_candidates_for_providers(
        &self,
        providers: &[PackageSourceProvider],
        target_parent: &Toolchain,
        hierarchy: Option<&ToolchainHierarchy>,
    ) -> Vec<Candidate> {
        let paths = providers
            .iter()
            .filter(|provider| provider.provider == CatalogProviderKind::EasyBuildBump)
            .map(|provider| provider.source.clone())
            .collect::<HashSet<_>>();
        self.easybuild_solver
            .iter()
            .filter(|candidate| paths.contains(Path::new(&candidate.easyconfig_path)))
            .cloned()
            .map(|mut candidate| {
                candidate.toolchain = map_source_toolchain_to_target(
                    Some(&candidate.toolchain),
                    target_parent,
                    hierarchy,
                );
                for dependency in candidate
                    .dependencies
                    .iter_mut()
                    .chain(candidate.builddependencies.iter_mut())
                {
                    if let Some(toolchain) = dependency.toolchain.as_mut() {
                        *toolchain = map_source_toolchain_to_target(
                            Some(toolchain),
                            target_parent,
                            hierarchy,
                        );
                    }
                }
                candidate
            })
            .collect()
    }

    fn index_easybuild(&mut self, root: &Path) -> Result<(), PackageSourceError> {
        if !root.exists() {
            return Ok(());
        }
        let tree = parse_easyconfig_tree(root).map_err(|error| {
            PackageSourceError::Discovery(format!("easybuild root {}: {error}", root.display()))
        })?;
        for candidate in tree.candidates {
            self.push_easybuild_candidate(candidate);
        }
        Ok(())
    }

    fn push_easybuild_candidate(&mut self, candidate: Candidate) {
        self.easybuild
            .push(discovered_from_eb_candidate(candidate.clone()));
        self.easybuild_solver.push(candidate);
    }

    fn index_conda(&mut self, root: &SourceRoot) -> Result<(), PackageSourceError> {
        if !root.path.exists() {
            return Ok(());
        }
        let mut paths = Vec::new();
        collect_named_files(
            &root.path,
            &["meta.yaml", "meta.yml", "recipe.yaml", "recipe.yml"],
            &mut paths,
        )
        .map_err(|error| PackageSourceError::Io(root.path.display().to_string(), error))?;
        let config_layers = load_package_config_layers(&root.package_config)?;
        paths.sort();
        for path in paths {
            match parse_foreign_path(&path, Some(ForeignFormat::CondaForge)) {
                Ok(recipe) => {
                    let name = provider_name_for_foreign(&recipe.name, &config_layers);
                    self.foreign.push(DiscoveredCandidate {
                        name,
                        version: recipe.version,
                        path,
                        kind: SourceRootKind::CondaForge,
                        format: Some(ForeignFormat::CondaForge),
                        toolchain: None,
                        versionsuffix: None,
                        package_config: root.package_config.clone(),
                        source_checksums: foreign_checksums(&recipe.sha256, &recipe.sources),
                    });
                }
                Err(error) => self.record_foreign_parse_failure(
                    root,
                    path,
                    ForeignFormat::CondaForge,
                    &config_layers,
                    error.to_string(),
                ),
            }
        }
        Ok(())
    }

    fn index_spack(&mut self, root: &SourceRoot) -> Result<(), PackageSourceError> {
        if !root.path.exists() {
            return Ok(());
        }
        let mut paths = Vec::new();
        collect_named_files(&root.path, &["package.py"], &mut paths)
            .map_err(|error| PackageSourceError::Io(root.path.display().to_string(), error))?;
        let config_layers = load_package_config_layers(&root.package_config)?;
        paths.sort();
        for path in paths {
            // Only index paths that look like Spack package recipes.
            if detect_foreign_format(&path) != Some(ForeignFormat::Spack) {
                continue;
            }
            match parse_foreign_path(&path, Some(ForeignFormat::Spack)) {
                Ok(recipe) => {
                    let name = provider_name_for_foreign(&recipe.name, &config_layers);
                    self.foreign.push(DiscoveredCandidate {
                        name,
                        version: recipe.version,
                        path,
                        kind: SourceRootKind::Spack,
                        format: Some(ForeignFormat::Spack),
                        toolchain: None,
                        versionsuffix: None,
                        package_config: root.package_config.clone(),
                        source_checksums: foreign_checksums(&recipe.sha256, &recipe.sources),
                    });
                }
                Err(error) => self.record_foreign_parse_failure(
                    root,
                    path,
                    ForeignFormat::Spack,
                    &config_layers,
                    error.to_string(),
                ),
            }
        }
        Ok(())
    }

    fn index_cargo(&mut self, root: &SourceRoot) -> Result<(), PackageSourceError> {
        if !root.path.exists() {
            return Ok(());
        }
        let mut paths = Vec::new();
        collect_cargo_files(&root.path, &mut paths)
            .map_err(|error| PackageSourceError::Io(root.path.display().to_string(), error))?;
        let paths = prefer_cargo_json(paths);
        let config_layers = load_package_config_layers(&root.package_config)?;
        for path in paths {
            match parse_foreign_path(&path, Some(ForeignFormat::Cargo)) {
                Ok(recipe) => {
                    let name = provider_name_for_foreign(&recipe.name, &config_layers);
                    self.foreign.push(DiscoveredCandidate {
                        name,
                        version: recipe.version,
                        path,
                        kind: SourceRootKind::Cargo,
                        format: Some(ForeignFormat::Cargo),
                        toolchain: None,
                        versionsuffix: None,
                        package_config: root.package_config.clone(),
                        source_checksums: foreign_checksums(&recipe.sha256, &recipe.sources),
                    });
                }
                Err(error) => self.record_foreign_parse_failure(
                    root,
                    path,
                    ForeignFormat::Cargo,
                    &config_layers,
                    error.to_string(),
                ),
            }
        }
        Ok(())
    }

    fn record_foreign_parse_failure(
        &mut self,
        root: &SourceRoot,
        path: PathBuf,
        format: ForeignFormat,
        config_layers: &[PackageConfigLayer],
        error: String,
    ) {
        let name = infer_foreign_package_name(&path, &root.path, format)
            .map(|name| provider_name_for_foreign(&name, config_layers));
        let error = match format {
            ForeignFormat::CondaForge => format!("conda YAML parse: {error}"),
            ForeignFormat::Spack => format!("Spack package parse: {error}"),
            ForeignFormat::Pypi => format!("PyPI metadata parse: {error}"),
            ForeignFormat::Cran => format!("CRAN metadata parse: {error}"),
            ForeignFormat::Cargo => format!("Cargo metadata parse: {error}"),
            ForeignFormat::Luarocks => format!("LuaRocks rockspec parse: {error}"),
            ForeignFormat::Raku => format!("Raku META6 parse: {error}"),
        };
        self.parse_failures.push(SourceParseFailure {
            name,
            path,
            kind: root.kind,
            format,
            error,
        });
    }
}

fn infer_foreign_package_name(path: &Path, root: &Path, format: ForeignFormat) -> Option<String> {
    if format == ForeignFormat::CondaForge {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Some(name) = infer_conda_package_name(&text) {
                return Some(name);
            }
        }
    }
    infer_package_name_from_path(path, root, format)
}

fn infer_conda_package_name(text: &str) -> Option<String> {
    let mut in_package = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !in_package {
            if !indented && trimmed == "package:" {
                in_package = true;
            }
            continue;
        }
        if !indented {
            return None;
        }
        let Some(value) = trimmed.strip_prefix("name:") else {
            continue;
        };
        let value = value
            .split('#')
            .next()
            .unwrap_or_default()
            .trim()
            .trim_matches(['\'', '"']);
        if !value.is_empty()
            && value
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-_.+".contains(character))
        {
            return Some(value.to_string());
        }
        return None;
    }
    None
}

fn infer_package_name_from_path(path: &Path, root: &Path, format: ForeignFormat) -> Option<String> {
    let parent = path.parent()?;
    let package_dir = match format {
        ForeignFormat::CondaForge
            if parent
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("recipe")) =>
        {
            parent.parent()?
        }
        ForeignFormat::CondaForge
        | ForeignFormat::Spack
        | ForeignFormat::Pypi
        | ForeignFormat::Cran
        | ForeignFormat::Cargo
        | ForeignFormat::Luarocks
        | ForeignFormat::Raku => parent,
    };
    let package_dir = if package_dir == root {
        root.file_name()?.to_str()?
    } else {
        package_dir.file_name()?.to_str()?
    };
    let name = package_dir
        .strip_suffix("-feedstock")
        .unwrap_or(package_dir);
    (!name.is_empty()).then(|| name.to_string())
}

fn load_package_config_layers(
    paths: &[PathBuf],
) -> Result<Vec<PackageConfigLayer>, PackageSourceError> {
    paths
        .iter()
        .map(|path| {
            PackageConfigLayer::from_path(path).map_err(|error| {
                PackageSourceError::PackageConfig(path.display().to_string(), error.to_string())
            })
        })
        .collect()
}

fn provider_name_for_foreign(name: &str, layers: &[PackageConfigLayer]) -> String {
    let mut provider = name.to_string();
    for layer in layers {
        if let Some(alias) = layer.dependencies.as_ref().and_then(|dependencies| {
            dependencies.aliases.iter().find_map(|(foreign, alias)| {
                (package_identity(foreign) == package_identity(&provider)).then_some(alias)
            })
        }) {
            provider = alias.provider().to_string();
        }
    }
    provider
}

fn discovered_from_eb_candidate(candidate: Candidate) -> DiscoveredCandidate {
    DiscoveredCandidate {
        name: candidate.name,
        version: candidate.version,
        path: PathBuf::from(&candidate.easyconfig_path),
        kind: SourceRootKind::EasyBuild,
        format: None,
        toolchain: Some(candidate.toolchain),
        versionsuffix: candidate.versionsuffix,
        package_config: Vec::new(),
        source_checksums: Vec::new(),
    }
}

fn foreign_checksums(
    primary: &Option<String>,
    sources: &[crate::foreign::ForeignSource],
) -> Vec<String> {
    if sources.is_empty() {
        return primary.iter().cloned().collect();
    }
    // One source with no digest of its own still has the recipe's primary pin.
    // A later digest must not slide into an earlier empty slot.
    if sources.len() == 1 {
        return sources[0]
            .sha256
            .clone()
            .or_else(|| primary.clone())
            .into_iter()
            .collect();
    }
    if sources.iter().any(|source| source.sha256.is_none()) {
        return Vec::new();
    }
    sources
        .iter()
        .filter_map(|source| source.sha256.clone())
        .collect()
}

fn collect_cargo_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), std::io::Error> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if !crate::workspace_fs::link_stays_in_roots(&path) {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if detect_foreign_format(&path) == Some(ForeignFormat::Cargo) {
                out.push(path);
            }
        }
    }
    Ok(())
}

/// Prefer crates.io / `*.cargo.json` over a sibling `Cargo.toml` so one
/// identity is not indexed twice.
fn prefer_cargo_json(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut by_dir: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for path in paths {
        let parent = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        by_dir.entry(parent).or_default().push(path);
    }
    let mut chosen = Vec::new();
    for mut files in by_dir.into_values() {
        files.sort();
        let has_json = files.iter().any(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".json"))
        });
        for path in files {
            let is_toml = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("Cargo.toml"));
            if has_json && is_toml {
                continue;
            }
            chosen.push(path);
        }
    }
    chosen
}

fn collect_named_files(
    root: &Path,
    names: &[&str],
    out: &mut Vec<PathBuf>,
) -> Result<(), std::io::Error> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if !crate::workspace_fs::link_stays_in_roots(&path) {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if let Some(name) = path.file_name().and_then(|value| value.to_str()) {
                let lower = name.to_ascii_lowercase();
                if names.iter().any(|wanted| *wanted == lower) {
                    out.push(path);
                }
            }
        }
    }
    Ok(())
}

/// Map a source EasyBuild recipe's toolchain family onto the target generation.
///
/// Subtoolchains stay in-family: a `GCCcore` source becomes the `GCCcore`
/// member of the requested target hierarchy (for example `GCCcore-15.2.0` under
/// `foss-2026.1`), never the composite parent. Composite sources of the parent
/// family retarget to the parent. SYSTEM stays SYSTEM.
pub fn map_source_toolchain_to_target(
    source: Option<&Toolchain>,
    target_parent: &Toolchain,
    hierarchy: Option<&ToolchainHierarchy>,
) -> Toolchain {
    let Some(source) = source else {
        return target_parent.clone();
    };
    if is_system_toolchain(source) {
        return Toolchain {
            name: "system".into(),
            version: String::new(),
        };
    }
    if source.name == target_parent.name {
        return target_parent.clone();
    }
    if let Some(member) = hierarchy.and_then(|h| hierarchy_family_member(h, &source.name)) {
        return member;
    }
    if let Ok(built_in) = hierarchy_for(target_parent, None) {
        if let Some(member) = hierarchy_family_member(&built_in, &source.name) {
            return member;
        }
    }
    if let Some(known) = known_hierarchy(target_parent) {
        if let Some(member) = hierarchy_family_member(&known, &source.name) {
            return member;
        }
    }
    // Unknown family with no hierarchy member: do not invent a composite parent.
    // Keep the source family name and adopt the target parent version only when
    // the names already match (handled above); otherwise preserve the source
    // toolchain identity so admission/bump evidence stays honest.
    source.clone()
}

fn hierarchy_family_member(hierarchy: &ToolchainHierarchy, family: &str) -> Option<Toolchain> {
    hierarchy
        .members
        .iter()
        .find(|member| member.name == family)
        .cloned()
}

/// Resolve a hole to a single provider: EasyBuild cross-generation first, then
/// foreign. Fail with typed evidence when zero or many compatible candidates remain.
///
/// `target_parent` is the root package toolchain. EasyBuild bumps remap the
/// source recipe's toolchain family through `hierarchy` (see
/// [`map_source_toolchain_to_target`]).
pub fn discover_provider_for_hole(
    index: &PackageSourceIndex,
    hole: &UnsatisfiedDirectDependency,
    target_parent: &Toolchain,
    hierarchy: Option<&ToolchainHierarchy>,
) -> Result<PackageSourceProvider, ProviderDiscoveryError> {
    let providers = discover_provider_candidates_for_hole(index, hole, target_parent, hierarchy)?;
    match providers.as_slice() {
        [provider] => Ok(provider.clone()),
        many => {
            let paths = many
                .iter()
                .map(|provider| provider.source.as_path())
                .collect::<HashSet<_>>();
            let candidates = index
                .easybuild
                .iter()
                .filter(|candidate| paths.contains(candidate.path.as_path()))
                .cloned()
                .collect::<Vec<_>>();
            Err(ProviderDiscoveryError::Ambiguous {
                name: hole.name.clone(),
                version_req: format!(" ({})", hole.version_req),
                count: many.len(),
                candidates,
            })
        }
    }
}

/// Return every compatible provider version after variant and source-generation
/// ambiguity has been removed. Closure planning gives multiple EasyBuild
/// versions to Resolvo and emits only the selected annual bump.
pub fn discover_provider_candidates_for_hole(
    index: &PackageSourceIndex,
    hole: &UnsatisfiedDirectDependency,
    target_parent: &Toolchain,
    hierarchy: Option<&ToolchainHierarchy>,
) -> Result<Vec<PackageSourceProvider>, ProviderDiscoveryError> {
    let identity = package_identity(&hole.name);

    // Robot-first is enforced by the caller (only holes reach here). Prefer an
    // EasyBuild recipe at another generation over foreign archives.
    let eb_matches = index
        .easybuild
        .iter()
        .filter(|candidate| package_identity(&candidate.name) == identity)
        .filter(|candidate| matches_req(&candidate.version, &hole.version_req))
        .filter(|candidate| hole.matches_versionsuffix(candidate.versionsuffix.as_deref()))
        .filter(|candidate| {
            source_toolchain_family_is_admitted(candidate, target_parent, hierarchy)
        })
        .cloned()
        .collect::<Vec<_>>();

    if !eb_matches.is_empty() {
        return select_easybuild_providers(&eb_matches, hole, target_parent, hierarchy);
    }

    let foreign_named = |identity: &str| {
        index
            .foreign
            .iter()
            .filter(|candidate| package_identity(&candidate.name) == identity)
            .filter(|candidate| matches_req(&candidate.version, &hole.version_req))
            .filter(|candidate| hole.matches_versionsuffix(candidate.versionsuffix.as_deref()))
            .cloned()
            .collect::<Vec<_>>()
    };
    let failures_named = |identity: &str| {
        index
            .parse_failures
            .iter()
            .filter(|failure| {
                failure
                    .name
                    .as_deref()
                    .is_some_and(|name| package_identity(name) == identity)
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut foreign_matches = foreign_named(&identity);
    let mut parse_failures = failures_named(&identity);
    // conda-forge names a C or C++ library `lib<name>` (`libmetatensor`)
    // where EasyBuild names the package `<name>`. Fall back to that spelling
    // only when nothing answers to the name itself, and plan the companion
    // under the name the hole asked for.
    if foreign_matches.is_empty() && parse_failures.is_empty() {
        let prefixed = format!("lib{identity}");
        foreign_matches = foreign_named(&prefixed)
            .into_iter()
            .map(|mut candidate| {
                candidate.name.clone_from(&hole.name);
                candidate
            })
            .collect();
        parse_failures = failures_named(&prefixed);
    }
    if !parse_failures.is_empty() {
        return Err(ProviderDiscoveryError::SourceParseFailure {
            name: hole.name.clone(),
            version_req: format!(" ({})", hole.version_req),
            failures: parse_failures,
        });
    }

    select_foreign_provider(&foreign_matches, hole, target_parent).map(|provider| vec![provider])
}

fn source_toolchain_family_is_admitted(
    candidate: &DiscoveredCandidate,
    target_parent: &Toolchain,
    hierarchy: Option<&ToolchainHierarchy>,
) -> bool {
    let mapped =
        map_source_toolchain_to_target(candidate.toolchain.as_ref(), target_parent, hierarchy);
    if is_system_toolchain(&mapped) || mapped == *target_parent {
        return true;
    }
    if let Some(hierarchy) = hierarchy {
        return hierarchy.members.iter().any(|member| member == &mapped);
    }
    if let Ok(built_in) = hierarchy_for(target_parent, None) {
        if built_in.members.iter().any(|member| member == &mapped) {
            return true;
        }
    }
    known_hierarchy(target_parent)
        .is_some_and(|known| known.members.iter().any(|member| member == &mapped))
}

fn select_easybuild_providers(
    matches: &[DiscoveredCandidate],
    hole: &UnsatisfiedDirectDependency,
    target_parent: &Toolchain,
    hierarchy: Option<&ToolchainHierarchy>,
) -> Result<Vec<PackageSourceProvider>, ProviderDiscoveryError> {
    let mut unique = Vec::new();
    for candidate in matches {
        if !unique.contains(candidate) {
            unique.push(candidate.clone());
        }
    }

    let mut versions = unique
        .iter()
        .map(|candidate| candidate.version.clone())
        .collect::<Vec<_>>();
    versions.sort_by(|left, right| cmp_version(left, right));
    versions.dedup();

    let mut providers = Vec::new();
    for version in versions {
        let mut version_candidates = unique
            .iter()
            .filter(|candidate| candidate.version == version)
            .cloned()
            .collect::<Vec<_>>();
        // A dependency without a suffix or toolchain-family requirement cannot
        // choose between independently installable EasyBuild variants.
        let mut variants = version_candidates
            .iter()
            .map(|candidate| {
                (
                    candidate.versionsuffix.as_deref().unwrap_or(""),
                    candidate
                        .toolchain
                        .as_ref()
                        .map(|toolchain| toolchain.name.as_str())
                        .unwrap_or(""),
                )
            })
            .collect::<Vec<_>>();
        variants.sort();
        variants.dedup();
        if variants.len() > 1 {
            return Err(ProviderDiscoveryError::Ambiguous {
                name: hole.name.clone(),
                version_req: format!(" ({})", hole.version_req),
                count: version_candidates.len(),
                candidates: version_candidates,
            });
        }

        // Within one version/family/suffix identity, the newest source
        // toolchain generation is the most direct annual-bump baseline.
        version_candidates.sort_by(|left, right| {
            cmp_version(
                left.toolchain
                    .as_ref()
                    .map(|toolchain| toolchain.version.as_str())
                    .unwrap_or(""),
                right
                    .toolchain
                    .as_ref()
                    .map(|toolchain| toolchain.version.as_str())
                    .unwrap_or(""),
            )
        });
        let Some(selected) = version_candidates.last() else {
            continue;
        };
        let selected_generation = selected
            .toolchain
            .as_ref()
            .map(|toolchain| toolchain.version.as_str())
            .unwrap_or("");
        let same_generation = version_candidates
            .iter()
            .filter(|candidate| {
                candidate
                    .toolchain
                    .as_ref()
                    .map(|toolchain| toolchain.version.as_str())
                    .unwrap_or("")
                    == selected_generation
            })
            .cloned()
            .collect::<Vec<_>>();
        if same_generation.len() > 1 {
            return Err(ProviderDiscoveryError::Ambiguous {
                name: hole.name.clone(),
                version_req: format!(" ({})", hole.version_req),
                count: same_generation.len(),
                candidates: same_generation,
            });
        }
        providers.push(provider_from_easybuild(selected, target_parent, hierarchy));
    }
    Ok(providers)
}

fn provider_from_easybuild(
    selected: &DiscoveredCandidate,
    target_parent: &Toolchain,
    hierarchy: Option<&ToolchainHierarchy>,
) -> PackageSourceProvider {
    let bump_toolchain =
        map_source_toolchain_to_target(selected.toolchain.as_ref(), target_parent, hierarchy);
    PackageSourceProvider {
        name: selected.name.clone(),
        provider: CatalogProviderKind::EasyBuildBump,
        version: Some(selected.version.clone()),
        source: selected.path.clone(),
        format: None,
        package_config: Vec::new(),
        source_checksums: selected.source_checksums.clone(),
        profile: "default".into(),
        toolchain: bump_toolchain,
        stack_policy: None,
    }
}

fn select_foreign_provider(
    matches: &[DiscoveredCandidate],
    hole: &UnsatisfiedDirectDependency,
    toolchain: &Toolchain,
) -> Result<PackageSourceProvider, ProviderDiscoveryError> {
    let mut unique = Vec::new();
    for candidate in matches {
        if !unique.contains(candidate) {
            unique.push(candidate.clone());
        }
    }
    match unique.as_slice() {
        [] => Err(ProviderDiscoveryError::Missing {
            name: hole.name.clone(),
            version_req: format!(" ({})", hole.version_req),
            candidates: Vec::new(),
        }),
        [selected] => Ok(provider_from_foreign(selected, toolchain)),
        many => Err(ProviderDiscoveryError::Ambiguous {
            name: hole.name.clone(),
            version_req: format!(" ({})", hole.version_req),
            count: many.len(),
            candidates: many.to_vec(),
        }),
    }
}

fn provider_from_foreign(
    selected: &DiscoveredCandidate,
    toolchain: &Toolchain,
) -> PackageSourceProvider {
    PackageSourceProvider {
        name: selected.name.clone(),
        provider: CatalogProviderKind::Foreign,
        version: Some(selected.version.clone()),
        source: selected.path.clone(),
        format: selected.format,
        package_config: selected.package_config.clone(),
        source_checksums: selected.source_checksums.clone(),
        profile: "default".into(),
        toolchain: toolchain.clone(),
        stack_policy: None,
    }
}

/// A name reduced to lowercase alphanumerics, for matching across
/// ecosystems that punctuate differently.
///
/// `some-crate` and `Some_Crate` become the same identity.
pub fn package_identity(name: &str) -> String {
    name.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn foreign_checksums_do_not_shift_when_the_first_slot_is_empty() {
        let primary = Some("primary".to_string());
        let one = crate::foreign::ForeignSource {
            sha256: None,
            ..Default::default()
        };
        assert_eq!(
            foreign_checksums(&primary, &[one]),
            vec!["primary".to_string()]
        );
        let missing = crate::foreign::ForeignSource::default();
        let later = crate::foreign::ForeignSource {
            sha256: Some("later".into()),
            ..Default::default()
        };
        assert!(foreign_checksums(&primary, &[missing, later]).is_empty());
    }

    fn write(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }

    #[test]
    fn package_identity_normalizes_punctuation() {
        assert_eq!(package_identity("Foo-Bar"), package_identity("foobar"));
        assert_eq!(package_identity("Lib_X"), package_identity("libx"));
    }

    #[test]
    fn source_roots_toml_roundtrip_and_relative_paths() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let eb = root.join("eb");
        fs::create_dir_all(&eb).unwrap();
        let config = root.join("sources.toml");
        write(
            &config,
            r#"
schema_version = 1

[[source_roots]]
kind = "easybuild"
path = "eb"

[[source_roots]]
kind = "conda-forge"
path = "conda"

[[source_roots]]
kind = "spack"
path = "spack"
"#,
        );
        let roots = PackageSourceRoots::from_path(&config).expect("load");
        assert_eq!(roots.source_roots.len(), 3);
        assert_eq!(roots.source_roots[0].kind, SourceRootKind::EasyBuild);
        assert_eq!(roots.source_roots[0].path, eb);
        assert_eq!(roots.source_roots[1].kind, SourceRootKind::CondaForge);
        assert_eq!(roots.source_roots[2].kind, SourceRootKind::Spack);
    }

    #[test]
    fn index_discovers_one_cargo_crate_when_toml_and_json_share_a_directory() {
        let cargo = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/foreign_ingest/cargo_readcon");
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::Cargo, cargo);
        let index = PackageSourceIndex::build(&roots).expect("index cargo");
        assert_eq!(
            index.foreign_candidates().len(),
            1,
            "{:?}",
            index.foreign_candidates()
        );
        let candidate = &index.foreign_candidates()[0];
        assert_eq!(candidate.name, "readcon");
        assert_eq!(candidate.version, "0.13.1");
        assert_eq!(candidate.kind, SourceRootKind::Cargo);
        assert_eq!(candidate.format, Some(ForeignFormat::Cargo));
        assert!(
            !candidate.source_checksums.is_empty(),
            "crates.io JSON must win over Cargo.toml so the checksum is kept"
        );
    }

    #[test]
    fn index_discovers_easybuild_conda_and_spack_without_name_branches() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let eb = root.join("eb");
        let conda = root.join("conda");
        let spack = root.join("spack");
        write(
            &eb.join("LeafLib-1.2-foss-2023b.eb"),
            "name = 'LeafLib'\nversion = '1.2'\ntoolchain = {'name': 'foss', 'version': '2023b'}\n",
        );
        write(
            &conda.join("leaflib").join("meta.yaml"),
            r#"
package:
  name: leaflib
  version: "1.2"
source:
  url: https://example.invalid/leaflib-1.2.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"#,
        );
        write(
            &spack.join("packages").join("leaflib").join("package.py"),
            r#"
from spack.package import *
class Leaflib(Package):
    version("1.2", sha256="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
"#,
        );
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::EasyBuild, eb);
        roots.push(SourceRootKind::CondaForge, conda);
        roots.push(SourceRootKind::Spack, spack);
        let index = PackageSourceIndex::build(&roots).expect("index");
        assert_eq!(index.easybuild_candidates().len(), 1);
        assert_eq!(index.foreign_candidates().len(), 2);
        assert!(index
            .easybuild_candidates()
            .iter()
            .any(|c| package_identity(&c.name) == package_identity("LeafLib")));
    }

    #[test]
    fn closure_index_reuses_candidates_for_covered_easybuild_roots() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("robot");
        write(&root.join("broken.eb"), "name =\n");
        let candidate = Candidate {
            easyblock: None,
            name: "Reusable".into(),
            version: "1.0".into(),
            toolchain: Toolchain {
                name: "foss".into(),
                version: "2026.1".into(),
            },
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: root
                .join("Reusable-1.0-foss-2026.1.eb")
                .display()
                .to_string(),
            dependencies: Vec::new(),
            builddependencies: Vec::new(),
            exts_list: Vec::new(),
            moduleclass: None,
        };
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::EasyBuild, root.clone());
        let index = PackageSourceIndex::build_with_easybuild_candidates(
            &roots,
            std::slice::from_ref(&candidate),
            &[root],
        )
        .expect("covered root is not parsed twice");
        assert_eq!(index.easybuild_candidates().len(), 1);
        assert_eq!(index.easybuild_candidates()[0].name, candidate.name);
    }

    #[test]
    fn discovery_prefers_easybuild_over_foreign_for_same_identity() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let eb = root.join("eb");
        let conda = root.join("conda");
        write(
            &eb.join("MidLib-3.0-foss-2023b.eb"),
            "name = 'MidLib'\nversion = '3.0'\ntoolchain = {'name': 'foss', 'version': '2023b'}\n",
        );
        write(
            &conda.join("midlib").join("meta.yaml"),
            r#"
package:
  name: midlib
  version: "3.0"
source:
  url: https://example.invalid/midlib-3.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"#,
        );
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::EasyBuild, eb);
        roots.push(SourceRootKind::CondaForge, conda);
        let index = PackageSourceIndex::build(&roots).expect("index");
        let hole = UnsatisfiedDirectDependency {
            name: "MidLib".into(),
            version_req: ">=3.0".into(),
            build: false,
            versionsuffix: None,
        };
        let target = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let provider = discover_provider_for_hole(&index, &hole, &target, None).expect("discover");
        assert_eq!(provider.provider, CatalogProviderKind::EasyBuildBump);
        assert_eq!(provider.version.as_deref(), Some("3.0"));
        assert_eq!(provider.toolchain.name, "foss");
        assert_eq!(provider.toolchain.version, "2026.1");
    }

    #[test]
    fn easybuild_gcccore_source_maps_to_target_hierarchy_member() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let eb = root.join("eb");
        write(
            &eb.join("CoreLib-1.0-GCCcore-13.3.0.eb"),
            "name = 'CoreLib'\n\
             version = '1.0'\n\
             toolchain = {'name': 'GCCcore', 'version': '13.3.0'}\n\
             sources = ['CoreLib-1.0.tar.gz']\n\
             checksums = ['cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc']\n",
        );
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::EasyBuild, eb);
        let index = PackageSourceIndex::build(&roots).expect("index");
        let hole = UnsatisfiedDirectDependency {
            name: "CoreLib".into(),
            version_req: ">=1.0".into(),
            build: false,
            versionsuffix: None,
        };
        let target = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let hierarchy = known_hierarchy(&target).expect("foss-2026.1 hierarchy");
        let provider =
            discover_provider_for_hole(&index, &hole, &target, Some(&hierarchy)).expect("discover");
        assert_eq!(provider.provider, CatalogProviderKind::EasyBuildBump);
        assert_eq!(
            provider.toolchain.name, "GCCcore",
            "must stay in GCCcore family, not inherit foss"
        );
        assert_eq!(
            provider.toolchain.version, "15.2.0",
            "must use foss-2026.1 hierarchy GCCcore member"
        );
        // Direct mapper unit contract (same input as discovery).
        let mapped = map_source_toolchain_to_target(
            Some(&Toolchain {
                name: "GCCcore".into(),
                version: "13.3.0".into(),
            }),
            &target,
            Some(&hierarchy),
        );
        assert_eq!(mapped.name, "GCCcore");
        assert_eq!(mapped.version, "15.2.0");
    }

    #[test]
    fn foreign_only_conda_and_spack_are_selected_when_unique() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let conda = root.join("conda");
        write(
            &conda.join("uniquelib").join("recipe.yaml"),
            r#"
package:
  name: uniquelib
  version: "0.4"
source:
  url: https://example.invalid/uniquelib-0.4.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"#,
        );
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::CondaForge, conda);
        let index = PackageSourceIndex::build(&roots).expect("index");
        let hole = UnsatisfiedDirectDependency {
            name: "UniqueLib".into(),
            version_req: ">=0.4".into(),
            build: false,
            versionsuffix: None,
        };
        let target = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let provider = discover_provider_for_hole(&index, &hole, &target, None).expect("conda");
        assert_eq!(provider.provider, CatalogProviderKind::Foreign);
        assert_eq!(provider.format, Some(ForeignFormat::CondaForge));
    }

    #[test]
    fn ambiguous_foreign_providers_return_candidate_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let conda = root.join("conda");
        let spack = root.join("spack");
        write(
            &conda.join("dupe").join("meta.yaml"),
            r#"
package:
  name: dupe
  version: "1.0"
source:
  url: https://example.invalid/dupe-1.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"#,
        );
        write(
            &spack.join("packages").join("dupe").join("package.py"),
            r#"
from spack.package import *
class Dupe(Package):
    version("1.0", sha256="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
"#,
        );
        let mut roots = PackageSourceRoots {
            schema_version: 1,
            source_roots: Vec::new(),
        };
        roots.push(SourceRootKind::CondaForge, conda);
        roots.push(SourceRootKind::Spack, spack);
        let index = PackageSourceIndex::build(&roots).expect("index");
        let hole = UnsatisfiedDirectDependency {
            name: "dupe".into(),
            version_req: ">=1.0".into(),
            build: false,
            versionsuffix: None,
        };
        let target = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let err = discover_provider_for_hole(&index, &hole, &target, None).expect_err("ambiguous");
        match err {
            ProviderDiscoveryError::Ambiguous {
                count, candidates, ..
            } => {
                assert_eq!(count, 2);
                assert_eq!(candidates.len(), 2);
            }
            other => panic!("expected Ambiguous, got {other}"),
        }
    }
}
