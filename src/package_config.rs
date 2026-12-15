//! Layered TOML configuration for public package-profile definitions.

use crate::package::{
    is_easyconfig_parameter_name, ConditionExpr, ConditionPredicate, DependencyIntent,
    DependencyRole, EasyblockArtifact, EasyconfigValue, OutputRequest, PackagePlan, PatchArtifact,
    ProductProfile, SourceArtifact, VerificationCommand,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use thiserror::Error;

/// Schema version this build reads. A layer declaring anything else is
/// rejected rather than interpreted.
pub const PACKAGE_CONFIG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One TOML layer of package configuration.
///
/// Layers apply in order over a plan extracted from a foreign recipe; a later
/// layer overrides an earlier one. Every section is optional, so a layer states
/// only what it changes.
pub struct PackageConfigLayer {
    /// Must equal [`PACKAGE_CONFIG_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Package identity and metadata overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackagePatch>,
    /// Build-system and easyconfig-parameter overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildPatch>,
    /// Dependency mapping, exclusions and additions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<DependencyPatch>,
    /// Profile definitions, matched to existing profiles by name.
    #[serde(default)]
    pub profiles: Vec<ProfilePatch>,
    /// SHA-256 digests for source artifacts, in source order. Empty leaves the
    /// plan's checksums alone. A non-empty list must name one digest per plan
    /// source. A bump uses the last layer's first digest when the command line
    /// does not pass one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_checksums: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
/// Package identity overrides. `None` leaves the extracted value alone.
pub struct PackagePatch {
    /// Rename the package, e.g. to EasyBuild's capitalisation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Override the version. Changing it records the recipe's version as the
    /// upstream one, so the difference stays visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Project homepage for the emitted easyconfig.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Description for the emitted easyconfig.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// License string for the emitted easyconfig.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
/// Build-side overrides. Each `None` leaves the extracted value alone; a
/// `Some` list replaces rather than appends, except where `patches_mode` says
/// otherwise.
pub struct BuildPatch {
    /// EasyBuild easyblock class, e.g. `CMakeMake`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub easyblock: Option<String>,
    /// Build systems the recipe uses, when the extraction guessed wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_systems: Option<Vec<String>>,
    /// Subdirectory of the unpacked source to build from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root: Option<String>,
    /// Configure flags, replacing any extracted set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_options: Option<Vec<String>>,
    /// Configure flags added after the recipe's own, for a bump whose recipe
    /// builds `configopts` from an expression a replacement would lose.
    /// Each layer's list is appended in layer order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_config_options: Option<Vec<String>>,
    /// EasyBuild moduleclass, e.g. `lib`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moduleclass: Option<String>,
    /// Whether `patches` replaces the existing list or merges into it.
    #[serde(default)]
    pub patches_mode: PatchMergeMode,
    /// Patch artifacts. An explicitly empty list under `Replace` clears the
    /// patches the source recipe carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patches: Option<Vec<PatchArtifact>>,
    /// Easyblock modules the recipe needs and EasyBuild does not ship. A
    /// layer that sets this owns the complete list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub easyblocks: Option<Vec<EasyblockArtifact>>,
    /// Source artifacts, in place of the ones the foreign recipe names. A
    /// layer that sets this owns the complete list: a release the foreign
    /// recipe does not carry, or an archive where it names a checkout. The
    /// layer source_checksums, when given, still replace these positionally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<SourceArtifact>>,
    /// Raw easyconfig parameters written through verbatim. Keys are validated
    /// against the known EasyBuild parameter names.
    #[serde(default)]
    pub easyconfig_parameters: BTreeMap<String, EasyconfigValue>,
    /// Easyconfig parameters removed from the build level and from every
    /// profile, for what a shipped easyblock derives itself (a sanity block,
    /// a test command, a module path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_easyconfig_parameters: Option<Vec<String>>,
}

/// How a package layer combines its patches with artifacts extracted from the
/// source recipe or preceding configuration layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PatchMergeMode {
    /// The layer owns the complete patch list, including an explicitly empty
    /// list used to clear source-recipe patches.
    #[default]
    Replace,
    /// Preserve existing patches, append new filenames, and replace an
    /// existing artifact when the layer supplies the same filename.
    Merge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
/// How foreign dependency names become EasyBuild ones.
pub struct DependencyPatch {
    /// Foreign name to EasyBuild provider, keyed by the foreign name.
    #[serde(default)]
    pub aliases: BTreeMap<String, DependencyAlias>,
    /// Virtual package to the concrete provider that satisfies it.
    #[serde(default)]
    pub virtuals: BTreeMap<String, String>,
    /// Foreign names the solve ignores entirely, for things the toolchain
    /// already supplies.
    #[serde(default)]
    pub exclude_from_solve: Vec<String>,
    /// Requirements EasyBuild needs that the foreign recipe never declared.
    #[serde(default)]
    pub requirements: Vec<DependencyRequirement>,
}

/// An EasyBuild-side requirement that foreign metadata may not declare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyRequirement {
    /// EasyBuild package name required.
    pub name: String,
    /// Version constraint, or `None` for any version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
    /// Build, run, or both. Defaults to run-only, and must not be empty.
    #[serde(default = "default_requirement_roles")]
    pub roles: Vec<DependencyRole>,
    /// Feature flags gating this requirement: it applies only to a profile
    /// whose features match every entry.
    #[serde(default)]
    pub features: BTreeMap<String, bool>,
}

fn default_requirement_roles() -> Vec<DependencyRole> {
    vec![DependencyRole::Run]
}

/// Foreign dependency identity mapped to an EasyBuild provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DependencyAlias {
    /// Preserve the foreign version constraint when provider versions have the
    /// same meaning.
    Direct(String),
    /// Control how a component constraint applies to a containing provider.
    Provider(ProviderAlias),
}

/// Table form of [`DependencyAlias`]. Unknown keys are rejected so a typo
/// such as `constraints` cannot silently keep the pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAlias {
    /// EasyBuild package that provides the foreign dependency.
    pub provider: String,
    /// Whether the foreign version constraint carries over.
    #[serde(default)]
    pub constraint: AliasConstraint,
}

impl DependencyAlias {
    /// The EasyBuild package this alias resolves to, either spelling.
    pub fn provider(&self) -> &str {
        match self {
            Self::Direct(provider) => provider,
            Self::Provider(alias) => &alias.provider,
        }
    }

    fn drops_constraint(&self) -> bool {
        matches!(
            self,
            Self::Provider(ProviderAlias {
                constraint: AliasConstraint::Drop,
                ..
            })
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
/// Whether a foreign version constraint survives an alias mapping.
pub enum AliasConstraint {
    /// Keep the constraint: the provider's versions mean the same thing.
    #[default]
    Preserve,
    /// Discard it: the provider is a bundle whose versions do not correspond
    /// to the component's, so carrying the constraint would be wrong.
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One build variant of the package, matched to an existing profile by name.
pub struct ProfilePatch {
    /// Profile name, the key layers are matched on. Must not be empty.
    pub name: String,
    /// Profile to inherit settings from. The parent must exist in the plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherits: Option<String>,
    /// Whether this is the default profile. Exactly one profile must be the
    /// default once every layer has applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<bool>,
    /// Versionsuffix fragments, concatenated in order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versionsuffix: Option<Vec<String>>,
    /// Platform this profile targets, when it is restricted to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Architecture this profile targets, when it is restricted to one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Feature flags, which gate conditional dependencies and rules.
    #[serde(default)]
    pub features: BTreeMap<String, bool>,
    /// Free-form parameters consumed by conditions.
    #[serde(default)]
    pub parameters: BTreeMap<String, String>,
    /// EasyBuild toolchain options such as `pic` or `openmp`.
    #[serde(default)]
    pub toolchain_options: BTreeMap<String, bool>,
    /// Configure flags for this profile, replacing the build-level set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_options: Option<Vec<String>>,
    /// Raw easyconfig parameters for this profile only.
    #[serde(default)]
    pub easyconfig_parameters: BTreeMap<String, EasyconfigValue>,
    /// Commands proving the build works, run after installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_commands: Option<Vec<VerificationCommand>>,
}

impl PackageConfigLayer {
    /// Parse a layer from TOML text, resolving patch sources against no
    /// directory and validating the result.
    pub fn from_toml_str(input: &str) -> Result<Self, PackageConfigError> {
        let mut layer: Self = toml::from_str(input)?;
        layer.resolve_patch_sources(None);
        layer.validate()?;
        Ok(layer)
    }

    /// The name-mapping policy of `layers` as one layer: their aliases,
    /// virtuals and solve exclusions, later layers winning on one name.
    ///
    /// Nothing package-specific comes along (no package identity, build
    /// settings, profiles or added requirements), so the result can be
    /// applied to other packages, such as the companions a closure plans.
    /// `None` when no layer maps a name.
    pub fn dependency_name_policy(layers: &[PackageConfigLayer]) -> Option<PackageConfigLayer> {
        let mut policy = DependencyPatch::default();
        for dependencies in layers
            .iter()
            .filter_map(|layer| layer.dependencies.as_ref())
        {
            policy.aliases.extend(
                dependencies
                    .aliases
                    .iter()
                    .map(|(name, alias)| (name.clone(), alias.clone())),
            );
            policy.virtuals.extend(
                dependencies
                    .virtuals
                    .iter()
                    .map(|(name, capability)| (name.clone(), capability.clone())),
            );
            for name in &dependencies.exclude_from_solve {
                if !policy.exclude_from_solve.contains(name) {
                    policy.exclude_from_solve.push(name.clone());
                }
            }
        }
        if policy.aliases.is_empty()
            && policy.virtuals.is_empty()
            && policy.exclude_from_solve.is_empty()
        {
            return None;
        }
        Some(PackageConfigLayer {
            schema_version: PACKAGE_CONFIG_SCHEMA_VERSION,
            package: None,
            build: None,
            dependencies: Some(policy),
            profiles: Vec::new(),
            source_checksums: Vec::new(),
        })
    }

    /// Parse a layer from a file, resolving relative patch paths against the
    /// file's own directory so a layer is movable with its patches.
    pub fn from_path(path: &Path) -> Result<Self, PackageConfigError> {
        let input = std::fs::read_to_string(path)
            .map_err(|error| PackageConfigError::Io(path.display().to_string(), error))?;
        let mut layer: Self = toml::from_str(&input)?;
        layer.resolve_patch_sources(path.parent());
        layer.validate()?;
        Ok(layer)
    }

    fn resolve_patch_sources(&mut self, base_directory: Option<&Path>) {
        let resolve = |source: &str| {
            let source = Path::new(source);
            if source.is_absolute() {
                source.to_path_buf()
            } else if let Some(base_directory) = base_directory {
                base_directory.join(source)
            } else {
                source.to_path_buf()
            }
        };
        if let Some(easyblocks) = self
            .build
            .as_mut()
            .and_then(|build| build.easyblocks.as_mut())
        {
            for easyblock in easyblocks {
                let source = easyblock.source.as_deref().unwrap_or(&easyblock.filename);
                easyblock.resolved_source = Some(resolve(source));
            }
        }
        let Some(patches) = self.build.as_mut().and_then(|build| build.patches.as_mut()) else {
            return;
        };
        for patch in patches {
            let Some(source) = patch.source.as_deref() else {
                continue;
            };
            let source = Path::new(source);
            patch.resolved_source = Some(if source.is_absolute() {
                source.to_path_buf()
            } else if let Some(base_directory) = base_directory {
                base_directory.join(source)
            } else {
                source.to_path_buf()
            });
        }
    }

    fn validate(&self) -> Result<(), PackageConfigError> {
        if self.schema_version != PACKAGE_CONFIG_SCHEMA_VERSION {
            return Err(PackageConfigError::UnsupportedSchema(self.schema_version));
        }
        for profile in &self.profiles {
            if profile.name.trim().is_empty() {
                return Err(PackageConfigError::EmptyProfileName);
            }
        }
        if self
            .package
            .as_ref()
            .and_then(|package| package.name.as_deref())
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(PackageConfigError::EmptyPackageName);
        }
        if self
            .package
            .as_ref()
            .and_then(|package| package.version.as_deref())
            .is_some_and(|version| version.trim().is_empty())
        {
            return Err(PackageConfigError::EmptyPackageVersion);
        }
        if self
            .build
            .as_ref()
            .and_then(|build| build.easyblock.as_deref())
            .is_some_and(|easyblock| easyblock.trim().is_empty())
        {
            return Err(PackageConfigError::EmptyEasyblock);
        }
        if self
            .build
            .as_ref()
            .and_then(|build| build.moduleclass.as_deref())
            .is_some_and(|moduleclass| moduleclass.trim().is_empty())
        {
            return Err(PackageConfigError::EmptyModuleclass);
        }
        if let Some(build) = &self.build {
            validate_easyconfig_parameter_names(&build.easyconfig_parameters)?;
            if let Some(patches) = &build.patches {
                for patch in patches {
                    let path = Path::new(&patch.filename);
                    if path.file_name().and_then(|name| name.to_str())
                        != Some(patch.filename.as_str())
                    {
                        return Err(PackageConfigError::InvalidPatchFilename(
                            patch.filename.clone(),
                        ));
                    }
                    if let Some(checksum) = &patch.sha256 {
                        if !is_sha256_hex(checksum) {
                            return Err(PackageConfigError::InvalidPatchChecksum(checksum.clone()));
                        }
                    }
                }
            }
            for easyblock in build.easyblocks.iter().flatten() {
                let path = Path::new(&easyblock.filename);
                if path.file_name().and_then(|name| name.to_str())
                    != Some(easyblock.filename.as_str())
                    || path.extension().and_then(|extension| extension.to_str()) != Some("py")
                {
                    return Err(PackageConfigError::InvalidEasyblockFilename(
                        easyblock.filename.clone(),
                    ));
                }
            }
        }
        for profile in &self.profiles {
            validate_easyconfig_parameter_names(&profile.easyconfig_parameters)?;
        }
        for checksum in &self.source_checksums {
            if !is_sha256_hex(checksum) {
                return Err(PackageConfigError::InvalidSourceChecksum(checksum.clone()));
            }
        }
        if let Some(dependencies) = &self.dependencies {
            for requirement in &dependencies.requirements {
                if requirement.name.trim().is_empty() {
                    return Err(PackageConfigError::EmptyDependencyRequirement);
                }
                if requirement.roles.is_empty() {
                    return Err(PackageConfigError::EmptyDependencyRoles(
                        requirement.name.clone(),
                    ));
                }
            }
            for (name, capability) in &dependencies.virtuals {
                if name.trim().is_empty() {
                    return Err(PackageConfigError::EmptyVirtualName);
                }
                if capability.trim().is_empty() {
                    return Err(PackageConfigError::EmptyVirtualCapability(name.clone()));
                }
            }
            for (name, alias) in &dependencies.aliases {
                if name.trim().is_empty() {
                    return Err(PackageConfigError::EmptyAliasName);
                }
                if alias.provider().trim().is_empty() {
                    return Err(PackageConfigError::EmptyAliasProvider(name.clone()));
                }
            }
        }
        Ok(())
    }
}

/// Apply layers to a plan in order, later layers overriding earlier ones.
///
/// Every layer is validated before it is applied, so a malformed layer fails
/// the call rather than half-modifying the plan.
pub fn apply_package_layers(
    plan: &mut PackagePlan,
    layers: &[PackageConfigLayer],
) -> Result<(), PackageConfigError> {
    for (layer_index, layer) in layers.iter().enumerate() {
        layer.validate()?;
        if let Some(package) = &layer.package {
            if let Some(name) = &package.name {
                plan.package.name = name.clone();
            }
            if let Some(version) = &package.version {
                if version != &plan.package.version && plan.package.upstream_version.is_none() {
                    plan.package.upstream_version = Some(plan.package.version.clone());
                }
                plan.package.version = version.clone();
            }
            if let Some(homepage) = &package.homepage {
                plan.package.homepage = Some(homepage.clone());
            }
            if let Some(description) = &package.description {
                plan.package.description = Some(description.clone());
            }
            if let Some(license) = &package.license {
                plan.package.license = Some(license.clone());
            }
        }
        if let Some(build) = &layer.build {
            if let Some(easyblock) = &build.easyblock {
                plan.build.easyblock = if easyblock.eq_ignore_ascii_case("auto") {
                    None
                } else {
                    Some(easyblock.clone())
                };
            }
            if let Some(build_systems) = &build.build_systems {
                plan.build.build_systems = build_systems.clone();
            }
            if let Some(source_root) = &build.source_root {
                plan.build.source_root = Some(source_root.clone());
            }
            if let Some(config_options) = &build.config_options {
                plan.build.config_options = config_options.clone();
            }
            if let Some(moduleclass) = &build.moduleclass {
                plan.build.moduleclass = Some(moduleclass.clone());
            }
            if let Some(patches) = &build.patches {
                match build.patches_mode {
                    PatchMergeMode::Replace => plan.build.patches = patches.clone(),
                    PatchMergeMode::Merge => {
                        for patch in patches {
                            if let Some(existing) = plan
                                .build
                                .patches
                                .iter_mut()
                                .find(|existing| existing.filename == patch.filename)
                            {
                                let resolved_source = existing.resolved_source.clone();
                                let source = existing.source.clone();
                                let url = existing.url.clone();
                                let condition = existing.condition.clone();
                                let sha256 = existing.sha256.clone();
                                *existing = patch.clone();
                                if existing.resolved_source.is_none() {
                                    existing.resolved_source = resolved_source;
                                }
                                if existing.source.is_none() {
                                    existing.source = source;
                                }
                                if existing.url.is_none() {
                                    existing.url = url;
                                }
                                if existing.sha256.is_none() {
                                    existing.sha256 = sha256;
                                }
                                if existing.condition == ConditionExpr::Always
                                    && condition != ConditionExpr::Always
                                {
                                    existing.condition = condition;
                                }
                            } else {
                                plan.build.patches.push(patch.clone());
                            }
                        }
                    }
                }
            }
            if let Some(easyblocks) = &build.easyblocks {
                plan.build.easyblocks = easyblocks.clone();
            }
            if let Some(sources) = &build.sources {
                plan.sources = sources.clone();
            }
            plan.build
                .easyconfig_parameters
                .extend(build.easyconfig_parameters.clone());
            for name in build.drop_easyconfig_parameters.iter().flatten() {
                plan.build.easyconfig_parameters.remove(name);
                for profile in &mut plan.profiles {
                    profile.easyconfig_parameters.remove(name);
                }
            }
        }
        apply_one_layer_dependency_policy(plan, layer, layer_index);
        apply_layer_source_checksums(plan, &layer.source_checksums)?;
        apply_profile_patches(plan, &layer.profiles)?;
    }
    let default_count = plan
        .profiles
        .iter()
        .filter(|profile| profile.default)
        .count();
    if default_count != 1 {
        return Err(PackageConfigError::DefaultProfileCount(default_count));
    }
    let stack = plan.build.toolchain.label();
    plan.outputs = plan
        .profiles
        .iter()
        .map(|profile| OutputRequest {
            profile: profile.name.clone(),
            stack: stack.clone(),
        })
        .collect();
    Ok(())
}

fn validate_easyconfig_parameter_names(
    parameters: &BTreeMap<String, EasyconfigValue>,
) -> Result<(), PackageConfigError> {
    for name in parameters.keys() {
        if !is_easyconfig_parameter_name(name) {
            return Err(PackageConfigError::InvalidEasyconfigParameter(name.clone()));
        }
    }
    Ok(())
}

fn ensure_dependency_requirement(
    plan: &mut PackagePlan,
    requirement: &DependencyRequirement,
    layer_index: usize,
    requirement_index: usize,
) {
    let condition = requirement_condition(&requirement.features);
    let identity = package_identity(&requirement.name);
    let mut found = false;
    for dependency in &mut plan.dependencies {
        let effective_name = dependency.eb_name.as_deref().unwrap_or(&dependency.name);
        if package_identity(effective_name) != identity
            || !(condition == ConditionExpr::Always || dependency.condition == condition)
        {
            continue;
        }
        // A virtual fftw row is not EasyBuild FFTW. Matching it would mark
        // found and leave virtual_capability set, so SAT never sees FFTW.
        if dependency.virtual_capability.is_some() {
            continue;
        }
        found = true;
        if dependency
            .eb_name
            .as_deref()
            .is_none_or(|name| name.is_empty())
        {
            dependency.eb_name = Some(requirement.name.clone());
        }
        if let Some(constraint) = &requirement.constraint {
            dependency.constraint = Some(constraint.clone());
        }
        // A build-only or test-only requirement is the whole role set. Merging
        // it onto a runtime edge would leave the tuple in `dependencies`.
        let build_only = !requirement.roles.is_empty()
            && requirement
                .roles
                .iter()
                .all(|role| matches!(role, DependencyRole::Build | DependencyRole::Test));
        if build_only {
            dependency.roles = requirement.roles.clone();
        } else {
            for role in &requirement.roles {
                if !dependency.roles.contains(role) {
                    dependency.roles.push(*role);
                }
            }
        }
        dependency.condition = condition.clone();
        dependency.solver_excluded = false;
    }
    if found {
        return;
    }

    plan.dependencies.push(DependencyIntent {
        id: format!(
            "package-policy:{layer_index}:{requirement_index}:{}",
            package_identity(&requirement.name)
        ),
        name: requirement.name.clone(),
        eb_name: Some(requirement.name.clone()),
        constraint: requirement.constraint.clone(),
        toolchain: None,
        roles: requirement.roles.clone(),
        condition,
        virtual_capability: None,
        solver_excluded: false,
        provenance: Vec::new(),
        versionsuffix: None,
    });
}

fn is_sha256_hex(checksum: &str) -> bool {
    checksum.len() == 64 && checksum.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn apply_profile_patches(
    plan: &mut PackagePlan,
    patches: &[ProfilePatch],
) -> Result<(), PackageConfigError> {
    let mut remaining: BTreeSet<&str> = patches.iter().map(|patch| patch.name.as_str()).collect();
    let mut leftover: Vec<&ProfilePatch> = patches.iter().collect();
    while !leftover.is_empty() {
        let (ready, rest): (Vec<&ProfilePatch>, Vec<&ProfilePatch>) =
            leftover.into_iter().partition(|patch| {
                patch
                    .inherits
                    .as_deref()
                    .is_none_or(|parent| !remaining.contains(parent) || parent == patch.name)
            });
        let batch = if ready.is_empty() {
            let Some((first, rest)) = rest.split_first() else {
                break;
            };
            leftover = rest.to_vec();
            vec![*first]
        } else {
            leftover = rest;
            ready
        };
        for patch in batch {
            apply_one_profile_patch(plan, patch)?;
            remaining.remove(patch.name.as_str());
        }
    }
    Ok(())
}

fn apply_one_profile_patch(
    plan: &mut PackagePlan,
    patch: &ProfilePatch,
) -> Result<(), PackageConfigError> {
    let existing_index = plan
        .profiles
        .iter()
        .position(|profile| profile.name == patch.name);
    let mut profile = match patch.inherits.as_deref() {
        Some(parent) if parent == patch.name => match existing_index {
            Some(index) => plan.profiles[index].clone(),
            None => ProductProfile {
                name: patch.name.clone(),
                default: false,
                versionsuffix: Vec::new(),
                platform: None,
                architecture: None,
                features: BTreeMap::new(),
                parameters: BTreeMap::new(),
                toolchain_options: BTreeMap::new(),
                config_options: Vec::new(),
                easyconfig_parameters: BTreeMap::new(),
                verification_commands: Vec::new(),
            },
        },
        Some(parent) => {
            let mut inherited = plan
                .profiles
                .iter()
                .find(|profile| profile.name == parent)
                .cloned()
                .ok_or_else(|| PackageConfigError::MissingParent {
                    profile: patch.name.clone(),
                    parent: parent.to_string(),
                })?;
            inherited.name = patch.name.clone();
            inherited.default = false;
            inherited
        }
        None => match existing_index {
            Some(index) => plan.profiles[index].clone(),
            None => ProductProfile {
                name: patch.name.clone(),
                default: false,
                versionsuffix: Vec::new(),
                platform: None,
                architecture: None,
                features: BTreeMap::new(),
                parameters: BTreeMap::new(),
                toolchain_options: BTreeMap::new(),
                config_options: Vec::new(),
                easyconfig_parameters: BTreeMap::new(),
                verification_commands: Vec::new(),
            },
        },
    };

    if let Some(default) = patch.default {
        profile.default = default;
    }
    if let Some(versionsuffix) = &patch.versionsuffix {
        profile.versionsuffix = versionsuffix.clone();
    }
    if let Some(platform) = &patch.platform {
        profile.platform = Some(platform.clone());
    }
    if let Some(architecture) = &patch.architecture {
        profile.architecture = Some(architecture.clone());
    }
    profile.features.extend(patch.features.clone());
    profile.parameters.extend(patch.parameters.clone());
    profile
        .toolchain_options
        .extend(patch.toolchain_options.clone());
    if let Some(config_options) = &patch.config_options {
        profile.config_options = config_options.clone();
    }
    profile
        .easyconfig_parameters
        .extend(patch.easyconfig_parameters.clone());
    if let Some(verification_commands) = &patch.verification_commands {
        profile.verification_commands = verification_commands.clone();
    }

    match existing_index {
        Some(index) => plan.profiles[index] = profile,
        None => plan.profiles.push(profile),
    }
    Ok(())
}

fn apply_layer_source_checksums(
    plan: &mut PackagePlan,
    checksums: &[String],
) -> Result<(), PackageConfigError> {
    if checksums.is_empty() {
        return Ok(());
    }
    if checksums.len() != plan.sources.len() {
        return Err(PackageConfigError::SourceChecksumCount {
            expected: plan.sources.len(),
            actual: checksums.len(),
        });
    }
    for (source, checksum) in plan.sources.iter_mut().zip(checksums) {
        source.sha256 = Some(checksum.clone());
    }
    Ok(())
}

fn requirement_condition(features: &BTreeMap<String, bool>) -> ConditionExpr {
    if features.is_empty() {
        ConditionExpr::Always
    } else {
        ConditionExpr::All(
            features
                .iter()
                .map(|(name, enabled)| {
                    ConditionExpr::Predicate(ConditionPredicate::Feature {
                        name: name.clone(),
                        enabled: *enabled,
                    })
                })
                .collect(),
        )
    }
}

/// Apply alias, virtual, exclude, and requirement policy from `layers`.
///
/// [`apply_package_layers`] runs this per layer. A bump merge that adds
/// foreign inspect intents calls it again so those rows see the same policy.
pub(crate) fn apply_package_dependency_policy(
    plan: &mut PackagePlan,
    layers: &[PackageConfigLayer],
) {
    for (layer_index, layer) in layers.iter().enumerate() {
        apply_one_layer_dependency_policy(plan, layer, layer_index);
    }
}

fn apply_one_layer_dependency_policy(
    plan: &mut PackagePlan,
    layer: &PackageConfigLayer,
    layer_index: usize,
) {
    let Some(dependencies) = &layer.dependencies else {
        return;
    };
    for dependency in &mut plan.dependencies {
        if let Some(alias) = alias_policy_value(&dependencies.aliases, &dependency.name) {
            dependency.eb_name = Some(alias.provider().to_string());
            if alias.drops_constraint() {
                dependency.constraint = None;
            }
        }
        if let Some(capability) = policy_value(&dependencies.virtuals, &dependency.name) {
            dependency.virtual_capability = Some(capability.clone());
        }
        if dependencies
            .exclude_from_solve
            .iter()
            .any(|name| exclude_matches_dependency(name, dependency))
        {
            dependency.solver_excluded = true;
        }
    }
    for (requirement_index, requirement) in dependencies.requirements.iter().enumerate() {
        ensure_dependency_requirement(plan, requirement, layer_index, requirement_index);
    }
}

fn exclude_matches_dependency(excluded: &str, dependency: &DependencyIntent) -> bool {
    let excluded = package_identity(excluded);
    package_identity(&dependency.name) == excluded
        || dependency
            .eb_name
            .as_deref()
            .is_some_and(|name| package_identity(name) == excluded)
}

fn policy_value<'a>(policy: &'a BTreeMap<String, String>, name: &str) -> Option<&'a String> {
    policy.get(name).or_else(|| {
        let identity = package_identity(name);
        policy
            .iter()
            .find(|(key, _)| package_identity(key) == identity)
            .map(|(_, value)| value)
    })
}

fn alias_policy_value<'a>(
    policy: &'a BTreeMap<String, DependencyAlias>,
    name: &str,
) -> Option<&'a DependencyAlias> {
    policy.get(name).or_else(|| {
        let identity = package_identity(name);
        policy
            .iter()
            .find(|(key, _)| package_identity(key) == identity)
            .map(|(_, value)| value)
    })
}

fn package_identity(name: &str) -> String {
    name.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[derive(Debug, Error)]
/// Why a package configuration layer could not be read or applied.
pub enum PackageConfigError {
    /// The layer declares a schema this build does not read.
    #[error("unsupported package config schema version {0}")]
    UnsupportedSchema(u32),
    /// The file is not valid TOML, or has a field this schema rejects.
    #[error("package config TOML: {0}")]
    Toml(#[from] toml::de::Error),
    /// The file could not be read.
    #[error("read package config {0}: {1}")]
    Io(String, std::io::Error),
    /// A profile has no name, so no layer could ever match it.
    #[error("profile name cannot be empty")]
    EmptyProfileName,
    /// The package override blanks the name.
    #[error("package name cannot be empty")]
    EmptyPackageName,
    /// The package override blanks the version.
    #[error("package version cannot be empty")]
    EmptyPackageVersion,
    /// The build override blanks the easyblock.
    #[error("EasyBuild easyblock cannot be empty")]
    EmptyEasyblock,
    /// The build override blanks the moduleclass.
    #[error("EasyBuild moduleclass cannot be empty")]
    EmptyModuleclass,
    /// A raw easyconfig parameter is not a name EasyBuild recognises, which
    /// would emit a recipe eb rejects.
    #[error("invalid EasyBuild parameter name {0:?}")]
    InvalidEasyconfigParameter(String),
    /// An added requirement has no package name.
    #[error("dependency requirement name cannot be empty")]
    EmptyDependencyRequirement,
    /// An added requirement lists no roles, so it would apply nowhere.
    #[error("dependency requirement {0} must have at least one role")]
    EmptyDependencyRoles(String),
    /// A virtual mapping blanks the capability, which would drop the dep.
    #[error("virtual capability for {0} cannot be empty")]
    EmptyVirtualCapability(String),
    /// A virtual mapping has no foreign name to rewrite.
    #[error("virtual name cannot be empty")]
    EmptyVirtualName,
    /// An alias blanks the provider, which would write an empty eb_name.
    #[error("alias provider for {0} cannot be empty")]
    EmptyAliasProvider(String),
    /// An alias has no foreign name to rewrite.
    #[error("alias name cannot be empty")]
    EmptyAliasName,
    /// A patch names a path rather than a filename; EasyBuild takes the
    /// basename only.
    #[error("patch filename must not contain a directory: {0:?}")]
    InvalidPatchFilename(String),
    /// An easyblock is not named by a bare Python module filename, which is
    /// what `--include-easyblocks` and the easyblocks package both expect.
    #[error("easyblock filename must be a bare module name ending in .py: {0:?}")]
    InvalidEasyblockFilename(String),
    /// A `source_checksums` entry is not a SHA-256 hex digest.
    #[error("source checksum {0:?} is not a SHA-256 hex digest")]
    InvalidSourceChecksum(String),
    /// A `[[build.patches]]` sha256 is not a SHA-256 hex digest.
    #[error("patch checksum must be exactly 64 hexadecimal characters, got {0:?}")]
    InvalidPatchChecksum(String),
    /// `source_checksums` must name one digest per plan source.
    #[error("source_checksums has {actual} digest(s), plan has {expected} source(s)")]
    SourceChecksumCount {
        /// Sources on the plan.
        expected: usize,
        /// Digests the layer listed.
        actual: usize,
    },
    /// A profile inherits from one that does not exist in the plan.
    #[error("profile {profile} inherits missing profile {parent}")]
    MissingParent {
        /// Profile declaring the inheritance.
        profile: String,
        /// Parent it names, which is absent.
        parent: String,
    },
    /// After every layer applied, the plan has no single default profile.
    #[error("package plan must contain exactly one default profile, found {0}")]
    DefaultProfileCount(usize),
}
