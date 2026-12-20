//! Public layered package-source catalog for recursive package-closure planning.
//!
//! Catalog data maps a canonical EasyBuild provider identity onto authoring
//! inputs needed when the robot tree has no compatible candidate. Two provider
//! kinds are supported:
//!
//! - [`CatalogProviderKind::Foreign`] (TOML `foreign`, the default): conda-forge
//!   or Spack recipe path, optional format, package-config layers, positional
//!   source checksums, and product profile.
//! - [`CatalogProviderKind::EasyBuildBump`] (TOML `easybuild-bump`): an existing
//!   `.eb` recipe retargeted through the annual-bump pipeline. Foreign-only
//!   fields are rejected; at most one source checksum is allowed.
//!
//! Paths resolve relative to the catalog file. Package names never appear as
//! Rust control flow.

use crate::domain::Toolchain;
use crate::foreign::ForeignFormat;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Schema version of a package catalog.
pub const PACKAGE_CATALOG_SCHEMA_VERSION: u32 = 1;

/// How a catalog entry authors a missing EasyBuild provider.
///
/// Public TOML spellings are `foreign` (default) and `easybuild-bump`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogProviderKind {
    /// Plan from a conda-forge or Spack recipe (default for schema-1 entries).
    #[default]
    Foreign,
    /// Retarget an existing EasyBuild recipe through the annual-bump pipeline.
    #[serde(rename = "easybuild-bump")]
    EasyBuildBump,
}

impl CatalogProviderKind {
    /// The stable kebab-case name used in configuration and output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Foreign => "foreign",
            Self::EasyBuildBump => "easybuild-bump",
        }
    }
}

/// One public TOML layer of package-source providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageCatalogLayer {
    /// Must equal [`PACKAGE_CATALOG_SCHEMA_VERSION`].
    pub schema_version: u32,
    #[serde(default)]
    /// Declared providers, merged by name across layers.
    pub packages: Vec<PackageSourcePatch>,
    /// Directory used to resolve relative paths when this layer was loaded from disk.
    #[serde(skip)]
    pub base_directory: Option<PathBuf>,
}

/// Partial or complete provider description inside a catalog layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PackageSourcePatch {
    /// Package this entry provides.
    pub name: String,
    /// Provider kind; omitted entries resolve to [`CatalogProviderKind::Foreign`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<CatalogProviderKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Version it provides, when the entry pins one.
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Recipe to generate from.
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Format of that recipe, when it cannot be detected.
    pub format: Option<ForeignFormat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    /// Configuration layers applied when generating.
    pub package_config: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    /// Positional source checksums for the generated package.
    pub source_checksums: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Profile to build. Defaults to the package's own default.
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Toolchain to generate for.
    pub toolchain: Option<Toolchain>,
    /// Optional stack-policy TOML/JSON path used when planning this provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_policy: Option<String>,
}

/// Fully resolved provider ready for recursive package planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSourceProvider {
    /// Package provided.
    pub name: String,
    /// Whether this generates a new package or bumps an existing one.
    pub provider: CatalogProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Version provided, when pinned.
    pub version: Option<String>,
    /// Recipe to generate from.
    pub source: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Format of that recipe.
    pub format: Option<ForeignFormat>,
    #[serde(default)]
    /// Configuration layers, resolved to paths.
    pub package_config: Vec<PathBuf>,
    #[serde(default)]
    /// Positional source checksums.
    pub source_checksums: Vec<String>,
    /// Profile to build.
    pub profile: String,
    /// Toolchain to generate for.
    pub toolchain: Toolchain,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Stack policy governing this provider's own solve.
    pub stack_policy: Option<PathBuf>,
}

/// Resolved catalog of unique package-source providers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackageSourceCatalog {
    providers: Vec<PackageSourceProvider>,
}

#[derive(Debug, Error)]
/// Why a catalog could not be read or resolved.
pub enum PackageCatalogError {
    #[error("unsupported package catalog schema version {0}")]
    /// The catalog declares a schema this build does not read.
    UnsupportedSchema(u32),
    #[error("package catalog TOML: {0}")]
    /// The catalog is not valid TOML.
    Toml(#[from] toml::de::Error),
    #[error("read package catalog {0}: {1}")]
    /// A catalog file could not be read.
    Io(String, #[source] std::io::Error),
    #[error("package catalog entry name cannot be empty")]
    /// An entry has no package name.
    EmptyPackageName,
    #[error("package catalog entry {name} source checksum must be exactly 64 hexadecimal characters, got {checksum:?}")]
    /// A `source_checksums` entry is not a SHA-256 hex digest.
    InvalidSourceChecksum {
        /// Entry that declared the digest.
        name: String,
        /// The rejected digest text.
        checksum: String,
    },
    #[error("package catalog entry {name} is missing a recipe source path")]
    /// An entry names no recipe to generate from.
    MissingSource {
        /// Entry with no recipe.
        name: String,
    },
    #[error("package catalog entry {name} is missing toolchain policy")]
    /// An entry names no toolchain and none could be inferred.
    MissingToolchain {
        /// Entry with no toolchain.
        name: String,
    },
    #[error("package catalog entry {name} is incomplete: {reason}")]
    /// An entry is missing something it needs to be usable.
    IncompleteProvider {
        /// Entry that is unusable.
        name: String,
        /// What it is missing.
        reason: String,
    },
    #[error(
        "package catalog entry {name}: field {field} is incompatible with provider easybuild-bump"
    )]
    /// A bump entry sets a field that only applies when generating anew.
    IncompatibleBumpField {
        /// Bump entry at fault.
        name: String,
        /// Field that does not apply to a bump.
        field: String,
    },
    #[error(
        "package catalog entry {name}: easybuild-bump accepts at most one source checksum (annual-bump semantics)"
    )]
    /// A bump entry gave more than one checksum; a bump has one source.
    MultipleBumpChecksums {
        /// Bump entry at fault.
        name: String,
    },
    #[error("duplicate package-source providers for {name}{version}: entries are ambiguous")]
    /// Two entries provide the same package and version.
    DuplicateProvider {
        /// Package declared twice.
        name: String,
        /// Version they both claim.
        version: String,
    },
    #[error(
        "ambiguous package-source providers for {name}{version}: {count} catalog entries match"
    )]
    /// Several entries could provide it and none is clearly right.
    AmbiguousProvider {
        /// Package with several providers.
        name: String,
        /// Version required.
        version: String,
        /// How many entries matched.
        count: usize,
    },
    #[error("no package-source catalog entry for {name}{version}")]
    /// Nothing in the catalog provides what was asked for.
    MissingProvider {
        /// Package nothing provides.
        name: String,
        /// Version that was required.
        version: String,
    },
}

impl PackageCatalogLayer {
    /// Parse a catalog from TOML text.
    pub fn from_toml_str(input: &str) -> Result<Self, PackageCatalogError> {
        let mut layer: Self = toml::from_str(input)?;
        layer.base_directory = None;
        layer.validate()?;
        Ok(layer)
    }

    /// Parse a catalog from a file, resolving relative paths against it.
    pub fn from_path(path: &Path) -> Result<Self, PackageCatalogError> {
        let input = std::fs::read_to_string(path)
            .map_err(|error| PackageCatalogError::Io(path.display().to_string(), error))?;
        let mut layer: Self = toml::from_str(&input)?;
        layer.base_directory = path.parent().map(Path::to_path_buf);
        layer.validate()?;
        Ok(layer)
    }

    fn validate(&self) -> Result<(), PackageCatalogError> {
        if self.schema_version != PACKAGE_CATALOG_SCHEMA_VERSION {
            return Err(PackageCatalogError::UnsupportedSchema(self.schema_version));
        }
        for package in &self.packages {
            if package.name.trim().is_empty() {
                return Err(PackageCatalogError::EmptyPackageName);
            }
            for checksum in &package.source_checksums {
                if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(PackageCatalogError::InvalidSourceChecksum {
                        name: package.name.clone(),
                        checksum: checksum.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

impl PackageSourceCatalog {
    /// Every resolved provider, in declaration order.
    pub fn providers(&self) -> &[PackageSourceProvider] {
        &self.providers
    }

    /// Look up a provider by EasyBuild name and optional exact version.
    ///
    /// Names match after case/punctuation normalization. When `version` is
    /// `None`, exactly one catalog entry must match the name.
    pub fn lookup(
        &self,
        name: &str,
        version: Option<&str>,
    ) -> Result<&PackageSourceProvider, PackageCatalogError> {
        let identity = package_identity(name);
        let matches: Vec<&PackageSourceProvider> = self
            .providers
            .iter()
            .filter(|provider| package_identity(&provider.name) == identity)
            .filter(|provider| match version {
                Some(requested) => match provider.version.as_deref() {
                    Some(provided) => provided.trim() == requested.trim(),
                    None => true,
                },
                None => true,
            })
            .collect();

        if let Some(requested) = version {
            let requested = requested.trim();
            let exact: Vec<&PackageSourceProvider> = matches
                .iter()
                .copied()
                .filter(|provider| {
                    provider
                        .version
                        .as_deref()
                        .is_some_and(|provided| provided.trim() == requested)
                })
                .collect();
            match exact.as_slice() {
                [provider] => return Ok(*provider),
                [] => {}
                many => {
                    return Err(PackageCatalogError::AmbiguousProvider {
                        name: name.to_string(),
                        version: version_suffix(version),
                        count: many.len(),
                    });
                }
            }
        }

        match matches.as_slice() {
            [provider] => Ok(*provider),
            [] => Err(PackageCatalogError::MissingProvider {
                name: name.to_string(),
                version: version_suffix(version),
            }),
            many => Err(PackageCatalogError::AmbiguousProvider {
                name: name.to_string(),
                version: version_suffix(version),
                count: many.len(),
            }),
        }
    }
}

/// Merge layered catalog patches into unique resolved providers.
///
/// Later layers override earlier fields for the same identity
/// (`normalized name` + optional version). Within a single layer, a repeated
/// identity is an error.
pub fn resolve_package_catalog_layers(
    layers: &[PackageCatalogLayer],
) -> Result<PackageSourceCatalog, PackageCatalogError> {
    let mut order: Vec<String> = Vec::new();
    let mut merged: HashMap<String, MergedEntry> = HashMap::new();

    for layer in layers {
        layer.validate()?;
        let mut seen_in_layer: HashMap<String, ()> = HashMap::new();
        for patch in &layer.packages {
            if patch.name.trim().is_empty() {
                return Err(PackageCatalogError::EmptyPackageName);
            }
            let key = provider_key(&patch.name, patch.version.as_deref());
            if seen_in_layer.insert(key.clone(), ()).is_some() {
                return Err(PackageCatalogError::DuplicateProvider {
                    name: patch.name.clone(),
                    version: version_suffix(patch.version.as_deref()),
                });
            }
            if !merged.contains_key(&key) {
                order.push(key.clone());
                merged.insert(
                    key.clone(),
                    MergedEntry {
                        name: patch.name.clone(),
                        provider: None,
                        version: patch.version.clone(),
                        source: None,
                        format: None,
                        package_config: Vec::new(),
                        source_checksums: Vec::new(),
                        profile: None,
                        toolchain: None,
                        stack_policy: None,
                    },
                );
            }
            let Some(entry) = merged.get_mut(&key) else {
                return Err(PackageCatalogError::IncompleteProvider {
                    name: patch.name.clone(),
                    reason: "catalog entry was not recorded".into(),
                });
            };
            entry.name = patch.name.clone();
            if let Some(provider) = patch.provider {
                let switching_to_bump = provider == CatalogProviderKind::EasyBuildBump
                    && entry.provider != Some(CatalogProviderKind::EasyBuildBump);
                entry.provider = Some(provider);
                if provider == CatalogProviderKind::EasyBuildBump {
                    // Drop inherited foreign-authoring fields unless this patch
                    // re-states them (which validation then rejects). A
                    // restated easybuild-bump keeps a legal inherited digest;
                    // only a kind switch drops checksums the overlay omitted.
                    if patch.format.is_none() {
                        entry.format = None;
                    }
                    if patch.package_config.is_empty() {
                        entry.package_config.clear();
                    }
                    if patch.profile.is_none() {
                        entry.profile = None;
                    }
                    if switching_to_bump && patch.source_checksums.is_empty() {
                        entry.source_checksums.clear();
                    }
                }
            }
            if let Some(version) = &patch.version {
                let version = version.trim();
                entry.version = if version.is_empty() {
                    None
                } else {
                    Some(version.to_string())
                };
            }
            if let Some(source) = &patch.source {
                if source.trim().is_empty() {
                    return Err(PackageCatalogError::MissingSource {
                        name: patch.name.clone(),
                    });
                }
                entry.source = Some(resolve_path(layer.base_directory.as_deref(), source));
                if patch.source_checksums.is_empty() {
                    entry.source_checksums.clear();
                }
                // A new recipe does not inherit the previous format; omit
                // `format` to auto-detect (recipe.yaml is not Spack).
                if patch.format.is_none() {
                    entry.format = None;
                }
            }
            if patch.format.is_some() {
                entry.format = patch.format;
            }
            if !patch.package_config.is_empty() {
                entry.package_config = patch
                    .package_config
                    .iter()
                    .map(|path| resolve_path(layer.base_directory.as_deref(), path))
                    .collect();
            }
            if !patch.source_checksums.is_empty() {
                entry.source_checksums = patch.source_checksums.clone();
            }
            if let Some(profile) = &patch.profile {
                entry.profile = Some(profile.clone());
            }
            if let Some(toolchain) = &patch.toolchain {
                entry.toolchain = Some(toolchain.clone());
            }
            if let Some(stack_policy) = &patch.stack_policy {
                if stack_policy.trim().is_empty() {
                    entry.stack_policy = None;
                } else {
                    entry.stack_policy =
                        Some(resolve_path(layer.base_directory.as_deref(), stack_policy));
                }
            }
        }
    }

    let mut providers = Vec::with_capacity(order.len());
    for key in order {
        let Some(entry) = merged.remove(&key) else {
            return Err(PackageCatalogError::IncompleteProvider {
                name: key,
                reason: "catalog entry was not recorded".into(),
            });
        };
        providers.push(entry.into_provider()?);
    }

    Ok(PackageSourceCatalog { providers })
}

#[derive(Debug, Clone)]
struct MergedEntry {
    name: String,
    provider: Option<CatalogProviderKind>,
    version: Option<String>,
    source: Option<PathBuf>,
    format: Option<ForeignFormat>,
    package_config: Vec<PathBuf>,
    source_checksums: Vec<String>,
    profile: Option<String>,
    toolchain: Option<Toolchain>,
    stack_policy: Option<PathBuf>,
}

impl MergedEntry {
    fn into_provider(self) -> Result<PackageSourceProvider, PackageCatalogError> {
        if self.name.trim().is_empty() {
            return Err(PackageCatalogError::EmptyPackageName);
        }
        let provider = self.provider.unwrap_or(CatalogProviderKind::Foreign);
        let source = self
            .source
            .ok_or_else(|| PackageCatalogError::MissingSource {
                name: self.name.clone(),
            })?;
        let toolchain = self
            .toolchain
            .ok_or_else(|| PackageCatalogError::MissingToolchain {
                name: self.name.clone(),
            })?;
        if toolchain.name.trim().is_empty() || toolchain.version.trim().is_empty() {
            return Err(PackageCatalogError::IncompleteProvider {
                name: self.name.clone(),
                reason: "toolchain name and version must be non-empty".into(),
            });
        }
        let profile = self
            .profile
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "default".into());

        if provider == CatalogProviderKind::EasyBuildBump {
            validate_bump_fields(&self.name, self.format, &self.package_config, &profile)?;
            if self.source_checksums.len() > 1 {
                return Err(PackageCatalogError::MultipleBumpChecksums {
                    name: self.name.clone(),
                });
            }
        }

        Ok(PackageSourceProvider {
            name: self.name.trim().to_string(),
            provider,
            version: self.version.filter(|value| !value.trim().is_empty()),
            source,
            format: self.format,
            package_config: self.package_config,
            source_checksums: self.source_checksums,
            profile,
            toolchain: Toolchain {
                name: toolchain.name.trim().to_string(),
                version: toolchain.version.trim().to_string(),
            },
            stack_policy: self.stack_policy,
        })
    }
}

fn validate_bump_fields(
    name: &str,
    format: Option<ForeignFormat>,
    package_config: &[PathBuf],
    profile: &str,
) -> Result<(), PackageCatalogError> {
    if format.is_some() {
        return Err(PackageCatalogError::IncompatibleBumpField {
            name: name.to_string(),
            field: "format".into(),
        });
    }
    if !package_config.is_empty() {
        return Err(PackageCatalogError::IncompatibleBumpField {
            name: name.to_string(),
            field: "package_config".into(),
        });
    }
    if profile != "default" {
        return Err(PackageCatalogError::IncompatibleBumpField {
            name: name.to_string(),
            field: "profile".into(),
        });
    }
    Ok(())
}

fn resolve_path(base_directory: Option<&Path>, path: &str) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_directory {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

fn provider_key(name: &str, version: Option<&str>) -> String {
    format!(
        "{}@{}",
        package_identity(name),
        version.unwrap_or("").trim()
    )
}

fn package_identity(name: &str) -> String {
    name.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn version_suffix(version: Option<&str>) -> String {
    match version {
        Some(version) if !version.is_empty() => format!(" {version}"),
        _ => String::new(),
    }
}
