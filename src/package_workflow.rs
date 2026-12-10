//! Canonical foreign-package planning bundle: manifest, SBOM, locks, recipes.

use crate::domain::Toolchain;
use crate::eb_emit::{emit_next_generation_from_path, EmitParams};
use crate::eb_parse::{
    easyconfig_letter_dir, parse_easyconfig_trees, resolve_easyconfig_file, resolve_easyconfig_str,
    ResolvedDep, ResolvedEasyconfig,
};
use crate::foreign::{parse_foreign_path, ForeignFormat};
use crate::hierarchy::{filter_candidates_in_hierarchy, hierarchy_for_with_tree};
use crate::manifest::package_plan_from_foreign;
use crate::package::{
    package_plan_to_cyclonedx, BuildSpec, ConditionExpr, DependencyIntent, DependencyRole,
    EasyblockArtifact, OutputRequest, OverlayExtension, PackageMetadata, PackageOrigin,
    PackagePlan, PatchArtifact, ProductProfile, ProfileLock, Provenance, Residual,
    ResidualSeverity, ResidualStage, SourceArtifact, StackPin, StackPinMode, StackPolicy,
    PACKAGE_SCHEMA_VERSION,
};
use crate::package_config::{apply_package_layers, PackageConfigLayer};
use crate::package_emit::{emit_profile_easyconfigs, EmittedEasyconfig};
use crate::package_solve::{
    solve_package_profile_with_hierarchy, unsatisfied_direct_dependencies_with_hierarchy,
};
use crate::package_sources::map_source_toolchain_to_target;
use crate::provides::{existing_language_provider, refuses_pip_overlay};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone)]
/// Everything needed to turn a foreign recipe into an installable bundle.
pub struct NewPackageRequest {
    /// Foreign recipe to ingest: a conda-forge meta.yaml or a spack package.py.
    pub source: PathBuf,
    /// Force a format instead of detecting it from the file.
    pub format: Option<ForeignFormat>,
    /// Toolchain generation the emitted recipes target.
    pub toolchain: Toolchain,
    /// Positional SHA-256 overrides, one for every canonical source artifact.
    pub source_checksums: Vec<String>,
    /// Configuration layers applied over the extracted plan, in order.
    pub package_layers: Vec<PackageConfigLayer>,
    /// Package name to version, for leftovers whose own metadata states no
    /// version. A dependency written as a bare name is normal in CRAN and on
    /// PyPI, and an `exts_list` entry still needs one concrete version.
    pub package_index: std::collections::BTreeMap<String, crate::ecosystem::IndexEntry>,
    /// Robot trees searched for dependency providers. At least one is
    /// required; an empty list is rejected rather than solved against nothing.
    pub easyconfig_roots: Vec<PathBuf>,
    /// Policy governing the dependency solve.
    pub stack_policy: StackPolicy,
}

#[derive(Debug, Clone)]
/// Everything needed to carry an existing easyconfig to a new generation.
pub struct BumpPackageRequest {
    /// The easyconfig being bumped.
    pub source: PathBuf,
    /// Toolchain generation to move to.
    pub toolchain: Toolchain,
    /// New package version. `None` keeps the source version and changes only
    /// the toolchain.
    pub version: Option<String>,
    /// SHA-256 of the new source tarball. Absent leaves the existing checksum
    /// in place and marks it stale, because a version change invalidates it.
    pub source_checksum: Option<String>,
    /// Robot trees searched for dependency providers.
    pub easyconfig_roots: Vec<PathBuf>,
    /// Toolchain hierarchy to resolve against, when not derived from the tree.
    pub hierarchy_fixture: Option<PathBuf>,
    /// Dependency name to version, pinning what the solve may pick.
    pub overrides: HashMap<String, String>,
    /// Policy governing the dependency solve.
    pub stack_policy: StackPolicy,
    /// Fail the bump when a patch's applicability to the new version cannot
    /// be decided from tree evidence, instead of carrying it with a flag.
    pub strict_patches: bool,
    /// Optional package-config layers applied after the source recipe is
    /// parsed, so a version bump can drop vanished deps or add CMake extras
    /// the old file never declared.
    pub package_layers: Vec<PackageConfigLayer>,
    /// Spack `package.py` or conda-forge recipe files, inspected for
    /// dependencies the source easyconfig never declared. Empty finds a
    /// `package.py` beside the robot copy, when there is one.
    pub foreign_sources: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
/// A planned package, in memory and not yet written anywhere.
///
/// `locks` and `easyconfigs` are both empty for an inspection-only run, which
/// is how a caller tells the two apart.
pub struct PackageBundle {
    /// Canonical plan after ingest and every configuration layer.
    pub plan: PackagePlan,
    /// Planned CycloneDX SBOM. Records intent, not an installed filesystem.
    pub sbom: Value,
    /// One dependency lock per profile.
    pub locks: Vec<ProfileLock>,
    /// Emitted easyconfigs, one per profile.
    pub easyconfigs: Vec<EmittedEasyconfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
/// Choices that change what planning emits, beyond what the request says.
pub struct PackageEmitOptions {
    /// Bundle root under which a rendered easyblock skeleton is written, as
    /// `easyblocks/<letter>/<module>.py`. `None` leaves the plan's easyblock
    /// as it is and raises the `missing-easyblock` residual when one is owed.
    pub easyblock_skeleton_root: Option<PathBuf>,
    /// Recipes planned beside this one and not yet in any robot tree, such as
    /// a companion bump a dependency needs. The solve sees them as candidates
    /// alongside the parsed trees.
    pub extra_candidates: Vec<crate::domain::Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Where a written bundle landed, so a caller can report or verify the paths.
pub struct WrittenPackageBundle {
    /// The package plan as written.
    pub manifest: PathBuf,
    /// The planned SBOM as written.
    pub sbom: PathBuf,
    /// One lock file per profile.
    pub locks: Vec<PathBuf>,
    /// Emitted easyconfigs, inside the robot-shaped overlay.
    pub easyconfigs: Vec<PathBuf>,
    /// Patch files copied next to the recipes that apply them.
    pub patches: Vec<PathBuf>,
    /// Easyblock modules, under `easyblocks/<letter>/` in the bundle.
    pub easyblocks: Vec<PathBuf>,
}

/// Ingest a foreign recipe and apply configuration layers, without solving.
///
/// Returns the plan and its planned SBOM. Nothing is written and no robot tree
/// is consulted, so this is the cheap look before committing to a bundle.
pub fn inspect_new_package(
    source: &Path,
    format: Option<ForeignFormat>,
    toolchain: &Toolchain,
    package_layers: &[PackageConfigLayer],
) -> Result<(PackagePlan, Value), PackageWorkflowError> {
    let mut recipe = parse_foreign_path(source, format)
        .map_err(|error| PackageWorkflowError::Foreign(error.to_string()))?;
    if recipe.format == ForeignFormat::Pypi {
        crate::source_tree::enrich_from_source_tree(&mut recipe, source);
    }
    let mut plan = package_plan_from_foreign(&recipe, toolchain);
    materialize_foreign_local_patches(&mut plan, source)?;
    if !package_layers.is_empty() {
        apply_package_layers(&mut plan, package_layers)
            .map_err(|error| PackageWorkflowError::Config(error.to_string()))?;
    }
    refresh_checksum_residuals(&mut plan);
    raise_default_sanity_check(&mut plan);
    if recipe.format == ForeignFormat::CondaForge {
        crate::conda_build_script::raise_conda_script_residuals(&mut plan, &recipe, source);
    }
    let sbom = package_plan_to_cyclonedx(&plan)
        .map_err(|error| PackageWorkflowError::Sbom(error.to_string()))?;
    Ok((plan, sbom))
}

/// Easyblocks whose own sanity check replaces EasyBuild's `bin`/`lib` default.
const OWN_SANITY_EASYBLOCKS: [&str; 6] = [
    "PythonPackage",
    "PythonBundle",
    "RPackage",
    "Cargo",
    "CargoPythonPackage",
    "CargoPythonBundle",
];

/// Report a conda-forge or Spack plan that leaves EasyBuild's default sanity
/// check in place.
///
/// With no `sanity_check_paths`, a generic easyblock checks for a non-empty
/// `bin/` and `lib/` or `lib64/`. A header-only or library package has no
/// `bin/` and fails that check on the build host, so the gap is stated in the
/// plan rather than found there. Neither the recipe's tests nor any package
/// config gave paths when this fires.
fn raise_default_sanity_check(plan: &mut PackagePlan) {
    if !matches!(
        plan.origin,
        PackageOrigin::CondaForge | PackageOrigin::Spack
    ) {
        return;
    }
    let easyblock = plan.build.easyblock.as_deref().unwrap_or("ConfigureMake");
    if easyblock.starts_with("EB_") || OWN_SANITY_EASYBLOCKS.contains(&easyblock) {
        return;
    }
    let stated = plan
        .build
        .easyconfig_parameters
        .contains_key("sanity_check_paths")
        || plan.profiles.iter().any(|profile| {
            profile
                .easyconfig_parameters
                .contains_key("sanity_check_paths")
        });
    if stated {
        return;
    }
    let id = "sanity:default-bin-lib".to_string();
    if plan.residuals.iter().any(|residual| residual.id == id) {
        return;
    }
    plan.residuals.push(Residual {
        id,
        stage: ResidualStage::Emit,
        category: "sanity-check".into(),
        severity: ResidualSeverity::Judgment,
        summary: format!(
            "no sanity_check_paths: {easyblock} falls back to EasyBuild's default, a non-empty \
             bin/ and lib/ or lib64/, which a library or header-only package fails; set \
             sanity_check_paths in a package config"
        ),
        evidence: None,
        provenance: None,
    });
}

fn materialize_foreign_local_patches(
    plan: &mut PackagePlan,
    recipe_source: &Path,
) -> Result<(), PackageWorkflowError> {
    let Some(recipe_directory) = recipe_source.parent() else {
        return Ok(());
    };
    for patch in &mut plan.build.patches {
        if patch.url.is_some() || patch.resolved_source.is_some() {
            continue;
        }
        let declared_source = PathBuf::from(patch.source.as_deref().unwrap_or(&patch.filename));
        let resolved_source = if declared_source.is_absolute() {
            declared_source.clone()
        } else {
            recipe_directory.join(&declared_source)
        };
        if !resolved_source.is_file() {
            continue;
        }
        let bytes = std::fs::read(&resolved_source)
            .map_err(|error| PackageWorkflowError::PatchIo(resolved_source.clone(), error))?;
        let filename = resolved_source
            .file_name()
            .and_then(|filename| filename.to_str())
            .ok_or_else(|| PackageWorkflowError::MissingPatchSource(patch.filename.clone()))?
            .to_string();
        patch.filename = filename;
        if patch.sha256.is_none() {
            patch.sha256 = Some(sha256_hex(&bytes));
        }
        patch.source = Some(declared_source.display().to_string());
        patch.resolved_source = Some(resolved_source);
    }
    Ok(())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut checksum = String::with_capacity(64);
    for byte in digest {
        write!(&mut checksum, "{byte:02x}")
            .expect("writing a SHA-256 digest to String cannot fail");
    }
    checksum
}

/// Parse foreign source, apply package layers and optional checksum overrides.
///
/// Does not solve profiles or emit recipes. Used by both single-package planning
/// and recursive package-closure expansion against a shared robot universe.
/// [`inspect_new_package`] for a request, then apply the positional source
/// checksums it carries.
pub fn prepare_new_package_plan(
    request: &NewPackageRequest,
) -> Result<(PackagePlan, Value), PackageWorkflowError> {
    let (mut plan, mut sbom) = inspect_new_package(
        &request.source,
        request.format,
        &request.toolchain,
        &request.package_layers,
    )?;
    if !request.source_checksums.is_empty() {
        apply_source_checksums(&mut plan, &request.source_checksums)?;
        sbom = package_plan_to_cyclonedx(&plan)
            .map_err(|error| PackageWorkflowError::Sbom(error.to_string()))?;
    }
    plan.package_index = request.package_index.clone();
    Ok((plan, sbom))
}

/// Solve every plan output profile and emit easyconfigs against a candidate universe.
/// Solve every profile against `candidates` and emit its easyconfig.
pub fn complete_package_bundle(
    plan: PackagePlan,
    sbom: Value,
    candidates: &[crate::domain::Candidate],
    stack_policy: &StackPolicy,
) -> Result<PackageBundle, PackageWorkflowError> {
    complete_package_bundle_with_hierarchy(plan, sbom, candidates, stack_policy, None)
}

/// Like [`complete_package_bundle`], with an optional hierarchy fixture path.
pub fn complete_package_bundle_with_hierarchy(
    plan: PackagePlan,
    sbom: Value,
    candidates: &[crate::domain::Candidate],
    stack_policy: &StackPolicy,
    hierarchy_fixture: Option<&Path>,
) -> Result<PackageBundle, PackageWorkflowError> {
    complete_package_bundle_with_options(
        plan,
        sbom,
        candidates,
        stack_policy,
        hierarchy_fixture,
        &PackageEmitOptions::default(),
    )
}

/// Like [`complete_package_bundle_with_hierarchy`], with emission options.
pub fn complete_package_bundle_with_options(
    plan: PackagePlan,
    sbom: Value,
    candidates: &[crate::domain::Candidate],
    stack_policy: &StackPolicy,
    hierarchy_fixture: Option<&Path>,
    options: &PackageEmitOptions,
) -> Result<PackageBundle, PackageWorkflowError> {
    if matches!(
        plan.origin,
        PackageOrigin::Pypi | PackageOrigin::Cran | PackageOrigin::Cargo
    ) {
        if let Some(provider) = already_provided_language_root(&plan, candidates, hierarchy_fixture)
        {
            return Ok(already_provided_bundle(plan, sbom, provider));
        }
        if refuses_pip_overlay(&plan.package.name) {
            return Err(PackageWorkflowError::RefusePipOverlay {
                name: plan.package.name.clone(),
                version: plan.package.version.clone(),
            });
        }
    }
    let mut plan = plan;
    // Both language overlays leave the same kind of hole: a package the robot
    // does not carry, which becomes an extension of the emitted bundle rather
    // than an unsatisfiable solve. The build-tool injection below is specific
    // to Python build backends.
    if matches!(plan.origin, PackageOrigin::Pypi | PackageOrigin::Cran) {
        promote_language_overlay_extras(&mut plan, candidates, stack_policy, hierarchy_fixture)?;
    }
    // Availability is generation-scoped: the later solve admits only
    // hierarchy members, so a CMake that exists only on foss-2023a must
    // not look available to a foss-2026.1 plan.
    let available = candidates_available_for_plan(&plan, candidates, hierarchy_fixture);
    let providers = crate::provides::language_provider_index(&available);
    if plan.origin == PackageOrigin::Pypi {
        inject_overlay_build_tools(&mut plan, &providers);
    }
    if plan.origin == PackageOrigin::Cargo {
        pin_binutils_to_gcccore(&mut plan, candidates, hierarchy_fixture);
    }
    adopt_moduleclass_from_tree(&mut plan, candidates);
    note_inferred_moduleclass(&mut plan);
    add_gcccore_binutils(&mut plan);
    add_build_backend_dependency(&mut plan, &providers);
    drop_unavailable_build_requirements(&mut plan, candidates);
    let mut locks = Vec::new();
    for output in &plan.outputs {
        locks.push(
            solve_package_profile_with_hierarchy(
                &plan,
                &output.profile,
                &Default::default(),
                candidates,
                stack_policy,
                hierarchy_fixture,
            )
            .map_err(|error| PackageWorkflowError::Solve(error.to_string()))?,
        );
    }
    if let Some(bundle_root) = options.easyblock_skeleton_root.as_deref() {
        emit_easyblock_skeleton(&mut plan, bundle_root)?;
    }
    materialize_easyblocks(&mut plan)?;
    raise_missing_easyblock(&mut plan);
    require_source_checksums(&plan)?;
    let easyconfigs = emit_profile_easyconfigs(&plan, &locks)
        .map_err(|error| PackageWorkflowError::Emit(error.to_string()))?;
    Ok(PackageBundle {
        plan,
        sbom,
        locks,
        easyconfigs,
    })
}

fn promote_language_overlay_extras(
    plan: &mut PackagePlan,
    candidates: &[crate::domain::Candidate],
    stack_policy: &StackPolicy,
    hierarchy_fixture: Option<&Path>,
) -> Result<(), PackageWorkflowError> {
    let profile = plan
        .outputs
        .first()
        .map(|output| output.profile.as_str())
        .unwrap_or("default");
    let holes = unsatisfied_direct_dependencies_with_hierarchy(
        plan,
        profile,
        &Default::default(),
        candidates,
        stack_policy,
        hierarchy_fixture,
    )
    .map_err(|error| PackageWorkflowError::Solve(error.to_string()))?;
    for hole in holes {
        if hole.name.eq_ignore_ascii_case("python") || hole.name.eq_ignore_ascii_case("r") {
            continue;
        }
        if hole.build {
            continue;
        }
        if refuses_pip_overlay(&hole.name) {
            continue;
        }
        let (version, checksum) = overlay_extension_entry(plan, &hole.name).ok_or_else(|| {
            PackageWorkflowError::OverlayExtraNeedsVersion {
                name: hole.name.clone(),
                requirement: hole.version_req.clone(),
            }
        })?;
        for dependency in &mut plan.dependencies {
            let identity = dependency
                .eb_name
                .as_deref()
                .unwrap_or(dependency.name.as_str());
            if crate::provides::overlay_package_identity(identity)
                == crate::provides::overlay_package_identity(&hole.name)
            {
                dependency.solver_excluded = true;
            }
        }
        plan.overlay_extensions.push(OverlayExtension {
            name: hole.name.clone(),
            version: version.clone(),
            checksum,
        });
        plan.residuals.push(Residual {
            id: format!("pypi-overlay-ext:{}", hole.name),
            stage: ResidualStage::Resolve,
            category: "pypi-overlay-ext".into(),
            severity: ResidualSeverity::Judgment,
            summary: format!(
                "{} {} is not in the robot; emit it as a PythonBundle extension",
                hole.name, version
            ),
            evidence: Some(hole.version_req),
            provenance: None,
        });
    }
    Ok(())
}

/// Build requirements the tree cannot provide, dropped with a residual.
///
/// A `pyproject.toml` states what pip would install to build the package, and
/// a site's robot path carries only some of those as modules: `setuptools-scm`
/// is an ordinary build requirement and no upstream GCCcore recipe names it.
/// Keeping one the tree does not carry turns a buildable recipe into an
/// unsatisfiable solve, and dropping it in silence would hide a real
/// difference, so it leaves a residual behind.
fn drop_unavailable_build_requirements(
    plan: &mut PackagePlan,
    candidates: &[crate::domain::Candidate],
) {
    let mut dropped = Vec::new();
    plan.dependencies.retain(|dependency| {
        if !dependency.roles.contains(&DependencyRole::Build) {
            return true;
        }
        let name = dependency
            .eb_name
            .as_deref()
            .unwrap_or(dependency.name.as_str());
        let available = crate::provides::existing_language_provider(name, candidates).is_some()
            || candidates.iter().any(|candidate| {
                crate::provides::overlay_package_identity(&candidate.name)
                    == crate::provides::overlay_package_identity(name)
            });
        if !available {
            dropped.push(dependency.name.clone());
        }
        available
    });
    for name in dropped {
        plan.residuals.push(Residual {
            id: format!("build-requirement:{name}"),
            stage: ResidualStage::Resolve,
            category: "build-requirement".into(),
            severity: ResidualSeverity::Judgment,
            summary: format!(
                "{name} is a stated build requirement and this tree carries no module for it, \
                 so the recipe does not name it"
            ),
            evidence: None,
            provenance: None,
        });
    }
}

/// The module that provides the build backend a project declares.
///
/// A PEP 517 backend has to be installed to build the package, so upstream
/// names it: archspec declares `poetry.core.masonry.api` and its recipe
/// carries `('poetry', '2.1.2')` beside binutils. `setuptools` is the
/// exception, because the Python module already ships it.
fn add_build_backend_dependency(
    plan: &mut PackagePlan,
    providers: &std::collections::HashMap<String, &crate::domain::Candidate>,
) {
    const BACKEND_MODULES: &[(&str, &str)] = &[
        ("poetry", "poetry"),
        ("hatchling", "hatchling"),
        ("flit", "flit"),
        ("maturin", "maturin"),
        ("scikit_build_core", "scikit-build-core"),
        ("mesonpy", "meson-python"),
        ("pdm", "pdm"),
    ];
    let Some(backend) = plan
        .build
        .build_systems
        .iter()
        .find_map(|hint| hint.strip_prefix("backend:"))
        .map(str::to_ascii_lowercase)
    else {
        return;
    };
    let Some((_, module)) = BACKEND_MODULES
        .iter()
        .find(|(needle, _)| backend.contains(needle))
    else {
        return;
    };
    let already = plan.dependencies.iter().any(|dependency| {
        crate::provides::overlay_package_identity(
            dependency
                .eb_name
                .as_deref()
                .unwrap_or(dependency.name.as_str()),
        ) == crate::provides::overlay_package_identity(module)
    });
    // Only what this generation can actually provide: a backend shipped
    // only as a bundle extension still counts, and a first-class recipe
    // on another generation does not.
    let available = crate::provides::existing_language_provider_in(module, providers).is_some();
    if already || !available {
        return;
    }
    plan.dependencies.push(DependencyIntent {
        id: format!("build-backend:{module}"),
        name: module.to_string(),
        eb_name: Some(module.to_string()),
        constraint: None,
        toolchain: None,
        roles: vec![DependencyRole::Build],
        condition: ConditionExpr::Always,
        virtual_capability: None,
        solver_excluded: false,
        provenance: Vec::new(),
        versionsuffix: None,
    });
}

/// The moduleclass the tree already gives this package.
///
/// A moduleclass says what a module is for, and upstream's answer for a
/// package often is not derivable from its metadata: archspec and cppy state
/// no Trove topic at all, and upstream classes both as `tools`. When the robot
/// path already carries the package at some version, the answer is right
/// there, and taking it keeps a regenerated recipe consistent with the tree it
/// will live in.
fn adopt_moduleclass_from_tree(plan: &mut PackagePlan, candidates: &[crate::domain::Candidate]) {
    let identity = crate::provides::overlay_package_identity(&plan.package.name);
    let Some(existing) = candidates
        .iter()
        .filter(|candidate| {
            crate::provides::overlay_package_identity(&candidate.name) == identity
                && candidate.moduleclass.is_some()
        })
        .max_by(|left, right| crate::version::cmp_version(&left.version, &right.version))
        .and_then(|candidate| candidate.moduleclass.clone())
    else {
        return;
    };
    if plan.build.moduleclass.as_deref() == Some(existing.as_str()) {
        return;
    }
    plan.residuals.push(Residual {
        id: "moduleclass:from-tree".into(),
        stage: ResidualStage::Resolve,
        category: "moduleclass".into(),
        severity: ResidualSeverity::Mechanical,
        summary: format!(
            "moduleclass {existing} taken from the recipe this tree already carries for {}",
            plan.package.name
        ),
        evidence: None,
        provenance: None,
    });
    plan.build.moduleclass = Some(existing);
    plan.residuals
        .retain(|residual| residual.id != "moduleclass:inferred");
}

/// Say plainly that a moduleclass was inferred rather than known.
///
/// Upstream's class for a package is a judgement: `einops` is classed `math`
/// and `fonttools` `devel`, and neither follows from the Trove classifiers.
/// Where the tree cannot answer, the class comes from those classifiers, and
/// a maintainer should be told which of the two happened.
fn note_inferred_moduleclass(plan: &mut PackagePlan) {
    if plan
        .residuals
        .iter()
        .any(|residual| residual.id == "moduleclass:from-tree")
    {
        return;
    }
    let Some(moduleclass) = plan.build.moduleclass.clone() else {
        return;
    };
    plan.residuals.push(Residual {
        id: "moduleclass:inferred".into(),
        stage: ResidualStage::Resolve,
        category: "moduleclass".into(),
        severity: ResidualSeverity::Judgment,
        summary: format!(
            "moduleclass {moduleclass} is inferred from the package's own classifiers; \
             this tree carries no other recipe for {} to take it from",
            plan.package.name
        ),
        evidence: None,
        provenance: None,
    });
}

/// The `binutils` a GCCcore-level recipe builds against.
///
/// EasyBuild's GCCcore level exists so that a package can be built once for a
/// whole compiler generation, and every recipe there carries
/// `builddependencies = [('binutils', ...)]`: tqdm at GCCcore-14.2.0 names
/// binutils 2.42, as does every one of its neighbours. A generated recipe
/// without it is not the recipe a maintainer would accept.
fn add_gcccore_binutils(plan: &mut PackagePlan) {
    if !plan.build.toolchain.name.eq_ignore_ascii_case("GCCcore") {
        return;
    }
    if plan
        .dependencies
        .iter()
        .any(|dependency| dependency.name.eq_ignore_ascii_case("binutils"))
    {
        return;
    }
    plan.dependencies.push(DependencyIntent {
        id: format!("toolchain:{}:binutils", plan.build.toolchain.name),
        name: "binutils".into(),
        eb_name: Some("binutils".into()),
        // The version is the generation's own, which the solve picks from the
        // candidates at this level.
        constraint: None,
        toolchain: Some(plan.build.toolchain.clone()),
        roles: vec![DependencyRole::Build],
        condition: ConditionExpr::Always,
        virtual_capability: None,
        solver_excluded: false,
        provenance: Vec::new(),
        versionsuffix: None,
    });
}

fn pin_binutils_to_gcccore(
    plan: &mut PackagePlan,
    candidates: &[crate::domain::Candidate],
    hierarchy_fixture: Option<&Path>,
) {
    let Ok(hierarchy) =
        hierarchy_for_with_tree(&plan.build.toolchain, hierarchy_fixture, candidates)
    else {
        return;
    };
    let Some(gcccore) = hierarchy
        .members
        .iter()
        .find(|toolchain| toolchain.name.eq_ignore_ascii_case("GCCcore"))
        .cloned()
    else {
        return;
    };
    for dependency in &mut plan.dependencies {
        if dependency.name.eq_ignore_ascii_case("binutils") {
            dependency.toolchain = Some(gcccore.clone());
        }
    }
}

/// Candidates the plan's generation admits: its toolchain hierarchy only.
fn candidates_available_for_plan(
    plan: &PackagePlan,
    candidates: &[crate::domain::Candidate],
    hierarchy_fixture: Option<&Path>,
) -> Vec<crate::domain::Candidate> {
    match hierarchy_for_with_tree(&plan.build.toolchain, hierarchy_fixture, candidates) {
        Ok(hierarchy) => filter_candidates_in_hierarchy(candidates, &hierarchy),
        Err(_) => Vec::new(),
    }
}

fn inject_overlay_build_tools(
    plan: &mut PackagePlan,
    providers: &std::collections::HashMap<String, &crate::domain::Candidate>,
) {
    let meson = plan.build.build_systems.iter().any(|hint| {
        let hint = hint.to_ascii_lowercase();
        hint.contains("meson")
    });
    if plan.overlay_extensions.is_empty() && !meson {
        return;
    }
    for name in [
        "CMake",
        "Meson",
        "Ninja",
        "pkgconf",
        "Rust",
        "hatchling",
        "Python-bundle-PyPI",
    ] {
        let already = plan.dependencies.iter().any(|dependency| {
            crate::provides::overlay_package_identity(
                dependency
                    .eb_name
                    .as_deref()
                    .unwrap_or(dependency.name.as_str()),
            ) == crate::provides::overlay_package_identity(name)
        });
        let available = crate::provides::existing_language_provider_in(name, providers).is_some();
        if already || !available {
            continue;
        }
        plan.dependencies.push(DependencyIntent {
            id: format!("dep:overlay-build:{name}"),
            name: name.to_string(),
            eb_name: None,
            constraint: None,
            toolchain: None,
            roles: vec![DependencyRole::Build],
            condition: ConditionExpr::Always,
            virtual_capability: None,
            solver_excluded: false,
            provenance: Vec::new(),
            versionsuffix: None,
        });
    }
}

fn overlay_extension_entry(plan: &PackagePlan, name: &str) -> Option<(String, Option<String>)> {
    if let Some(entry) = plan
        .package_index
        .get(&crate::package_sources::package_identity(name))
    {
        return Some((entry.version.clone(), entry.checksum.clone()));
    }
    overlay_extension_version(plan, name).map(|version| (version, None))
}

fn overlay_extension_version(plan: &PackagePlan, name: &str) -> Option<String> {
    let mut exact = None;
    let mut fallback = None;
    for dependency in &plan.dependencies {
        let identity = dependency
            .eb_name
            .as_deref()
            .unwrap_or(dependency.name.as_str());
        if crate::provides::overlay_package_identity(identity)
            != crate::provides::overlay_package_identity(name)
        {
            continue;
        }
        let Some(version) = version_from_constraint(dependency.constraint.as_deref()) else {
            continue;
        };
        if dependency
            .constraint
            .as_deref()
            .is_some_and(|constraint| constraint.trim().starts_with("=="))
        {
            exact = Some(version);
        } else {
            fallback = Some(version);
        }
    }
    exact.or(fallback)
}

/// The concrete version an extension entry gets from a constraint.
///
/// Same parse the solver uses, so what a requirement selects and what it emits
/// cannot disagree. An exact pin gives its version; anything with a floor
/// gives the floor, which is the version the foreign metadata named.
fn version_from_constraint(constraint: Option<&str>) -> Option<String> {
    let constraint = constraint
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    crate::version::parse_requirement(constraint)
        .ok()?
        .lower_bound()
        .map(ToString::to_string)
}

fn already_provided_language_root<'a>(
    plan: &PackagePlan,
    candidates: &'a [crate::domain::Candidate],
    hierarchy_fixture: Option<&Path>,
) -> Option<&'a crate::domain::Candidate> {
    let admitted =
        match hierarchy_for_with_tree(&plan.build.toolchain, hierarchy_fixture, candidates) {
            Ok(hierarchy) => filter_candidates_in_hierarchy(candidates, &hierarchy),
            Err(_) => return existing_language_provider(&plan.package.name, candidates),
        };
    let provider_path = existing_language_provider(&plan.package.name, &admitted)
        .map(|provider| provider.easyconfig_path.clone())?;
    candidates
        .iter()
        .find(|candidate| candidate.easyconfig_path == provider_path)
}

fn already_provided_bundle(
    mut plan: PackagePlan,
    sbom: Value,
    provider: &crate::domain::Candidate,
) -> PackageBundle {
    let provided_ext = provider.exts_list.iter().find(|ext| {
        crate::provides::overlay_package_identity(&ext.name)
            == crate::provides::overlay_package_identity(&plan.package.name)
    });
    let provided_version = provided_ext
        .map(|ext| ext.version.as_str())
        .unwrap_or(provider.version.as_str());
    plan.residuals.push(Residual {
        id: "already-provided".into(),
        stage: ResidualStage::Resolve,
        category: "already-provided".into(),
        severity: ResidualSeverity::Judgment,
        summary: format!(
            "{} {} is already provided by {} {} ({} {}); do not emit a pip overlay",
            plan.package.name,
            plan.package.version,
            provider.name,
            provider.version,
            plan.package.name,
            provided_version
        ),
        evidence: Some(provider.easyconfig_path.clone()),
        provenance: None,
    });
    PackageBundle {
        plan,
        sbom,
        locks: Vec::new(),
        easyconfigs: Vec::new(),
    }
}

/// The whole new-package path: ingest, layer, solve, emit.
///
/// Fails with [`PackageWorkflowError::NoEasyconfigRoots`] rather than solving
/// against an empty universe, which would silently produce a bundle whose
/// dependencies resolve to nothing.
pub fn plan_new_package(
    request: &NewPackageRequest,
) -> Result<PackageBundle, PackageWorkflowError> {
    plan_new_package_with(request, &PackageEmitOptions::default())
}

/// Like [`plan_new_package`], with emission options.
pub fn plan_new_package_with(
    request: &NewPackageRequest,
    options: &PackageEmitOptions,
) -> Result<PackageBundle, PackageWorkflowError> {
    if request.easyconfig_roots.is_empty() {
        return Err(PackageWorkflowError::NoEasyconfigRoots);
    }
    let (plan, sbom) = prepare_new_package_plan(request)?;
    let roots = request
        .easyconfig_roots
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let tree = parse_easyconfig_trees(&roots)
        .map_err(|error| PackageWorkflowError::Robot(error.to_string()))?;
    complete_package_bundle_with_options(
        plan,
        sbom,
        &tree.candidates,
        &request.stack_policy,
        None,
        options,
    )
}

fn apply_source_checksums(
    plan: &mut PackagePlan,
    checksums: &[String],
) -> Result<(), PackageWorkflowError> {
    if checksums.len() != plan.sources.len() {
        return Err(PackageWorkflowError::SourceChecksumCount {
            expected: plan.sources.len(),
            actual: checksums.len(),
        });
    }
    for (index, (source, checksum)) in plan.sources.iter_mut().zip(checksums.iter()).enumerate() {
        validate_source_checksum(index, checksum)?;
        source.sha256 = Some(checksum.clone());
    }
    refresh_checksum_residuals(plan);
    Ok(())
}

fn require_source_checksums(plan: &PackagePlan) -> Result<(), PackageWorkflowError> {
    if plan.sources.is_empty() && plan.origin != PackageOrigin::EasyBuild {
        return Err(PackageWorkflowError::NoSourceArtifacts);
    }
    let missing = plan
        .sources
        .iter()
        .enumerate()
        .filter_map(|(index, source)| source.sha256.is_none().then_some(index))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(PackageWorkflowError::MissingSourceChecksums(missing));
    }
    for (index, source) in plan.sources.iter().enumerate() {
        validate_source_checksum(index, source.sha256.as_deref().unwrap_or_default())?;
    }
    let missing_patches = plan
        .build
        .patches
        .iter()
        .filter(|patch| patch.sha256.is_none())
        .map(|patch| patch.filename.clone())
        .collect::<Vec<_>>();
    if !missing_patches.is_empty() {
        return Err(PackageWorkflowError::MissingPatchChecksums(missing_patches));
    }
    for patch in &plan.build.patches {
        validate_patch_checksum(patch)?;
        if patch.url.is_none()
            && (plan.origin != PackageOrigin::EasyBuild
                || patch.resolved_source.is_some()
                || patch.source.is_some())
        {
            validate_patch_source(patch)?;
        }
    }
    Ok(())
}

/// The Python a recipe depends on before and after a bump, when it moved.
/// Runtime dependencies are read first, then build dependencies.
fn python_versions_moved(source: &ResolvedEasyconfig, emitted: &str) -> Option<(String, String)> {
    fn python(recipe: &ResolvedEasyconfig) -> Option<String> {
        recipe
            .dependencies
            .iter()
            .chain(recipe.builddependencies.iter())
            .find(|dependency| dependency.name == "Python")
            .map(|dependency| dependency.version.clone())
    }
    let old = python(source)?;
    let new = python(&crate::eb_parse::resolve_easyconfig_str(emitted).ok()?)?;
    (old != new).then_some((old, new))
}

fn refresh_checksum_residuals(plan: &mut PackagePlan) {
    plan.residuals.retain(|residual| {
        !matches!(
            residual.id.as_str(),
            "source:missing-sha256" | "patch:missing-sha256" | "patch:missing-source"
        )
    });
    if plan.sources.iter().any(|source| source.sha256.is_none()) {
        plan.residuals.push(Residual {
            id: "source:missing-sha256".into(),
            stage: ResidualStage::Normalize,
            category: "checksum".into(),
            severity: ResidualSeverity::Blocking,
            summary: "one or more source artifacts have no sha256".into(),
            evidence: None,
            provenance: None,
        });
    }
    let missing_patches = plan
        .build
        .patches
        .iter()
        .filter(|patch| patch.sha256.is_none())
        .map(|patch| patch.filename.as_str())
        .collect::<Vec<_>>();
    if !missing_patches.is_empty() {
        plan.residuals.push(Residual {
            id: "patch:missing-sha256".into(),
            stage: ResidualStage::Normalize,
            category: "checksum".into(),
            severity: ResidualSeverity::Blocking,
            summary: "one or more patch artifacts have no sha256".into(),
            evidence: Some(missing_patches.join(", ")),
            provenance: None,
        });
    }
    let missing_patch_sources = plan
        .build
        .patches
        .iter()
        .filter(|patch| {
            patch.url.is_none() && patch.resolved_source.is_none() && patch.source.is_none()
        })
        .map(|patch| patch.filename.as_str())
        .collect::<Vec<_>>();
    if !missing_patch_sources.is_empty() {
        plan.residuals.push(Residual {
            id: "patch:missing-source".into(),
            stage: ResidualStage::Normalize,
            category: "patch-asset".into(),
            severity: if plan.origin == PackageOrigin::EasyBuild {
                ResidualSeverity::Judgment
            } else {
                ResidualSeverity::Blocking
            },
            summary: if plan.origin == PackageOrigin::EasyBuild {
                "one or more imported patch artifacts are not available beside the easyconfig"
                    .into()
            } else {
                "one or more patch artifacts have no source file".into()
            },
            evidence: Some(missing_patch_sources.join(", ")),
            provenance: None,
        });
    }
}

fn validate_source_checksum(index: usize, checksum: &str) -> Result<(), PackageWorkflowError> {
    if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PackageWorkflowError::InvalidSourceChecksum {
            index,
            checksum: checksum.to_string(),
        });
    }
    Ok(())
}

/// Read every shipped easyblock, check its bytes, and record its classes.
///
/// The recipe must resolve to a class one of the modules defines: the class
/// it names, or for a recipe that names none, the class EasyBuild derives
/// from the software name. A module nothing resolves to would be copied into
/// the bundle and never imported, which is a configuration mistake rather
/// than a harmless extra.
fn materialize_easyblocks(plan: &mut PackagePlan) -> Result<(), PackageWorkflowError> {
    if plan.build.easyblocks.is_empty() {
        return Ok(());
    }
    for easyblock in &mut plan.build.easyblocks {
        let (_, classes) = verify_easyblock(easyblock)?;
        easyblock.classes = classes;
    }
    let wanted = plan
        .build
        .easyblock
        .clone()
        .unwrap_or_else(|| crate::eb_easyblock::encode_class_name(&plan.package.name));
    let defined = plan
        .build
        .easyblocks
        .iter()
        .flat_map(|easyblock| easyblock.classes.iter().map(|class| class.name.clone()))
        .collect::<Vec<_>>();
    if !defined.contains(&wanted) {
        return Err(PackageWorkflowError::UnusedEasyblocks { wanted, defined });
    }
    Ok(())
}

/// The `missing-easyblock` residual a plan owes, or `None`.
///
/// Raised when the recipe resolves to a generic easyblock and the plan carries
/// variant options, a binary name that follows them, or hand-written test and
/// sanity parameters. See [`crate::easyblock_skeleton::owed_easyblock`] for the
/// triggers. The id is `missing-easyblock:<class>`, where the class is the one
/// EasyBuild derives from the software name.
pub fn missing_easyblock_residual(plan: &PackagePlan) -> Option<Residual> {
    let owed = crate::easyblock_skeleton::owed_easyblock(plan)?;
    Some(Residual {
        id: format!("missing-easyblock:{}", owed.class_name),
        stage: ResidualStage::Emit,
        category: "missing-easyblock".into(),
        severity: ResidualSeverity::Judgment,
        summary: format!(
            "{} is owed: the recipes carry variant options, variant binary names or hand-written \
             test and sanity parameters that belong in a software-specific easyblock",
            owed.class_name
        ),
        evidence: Some(owed.evidence()),
        provenance: None,
    })
}

/// Record the `missing-easyblock` residual on the plan, once.
pub fn raise_missing_easyblock(plan: &mut PackagePlan) {
    if let Some(residual) = missing_easyblock_residual(plan) {
        if !plan
            .residuals
            .iter()
            .any(|existing| existing.id == residual.id)
        {
            plan.residuals.push(residual);
        }
    }
}

/// Render an easyblock skeleton for the plan and ship it with the bundle.
///
/// Writes the module to `easyblocks/<letter>/<module>.py` under `bundle_root`,
/// records it in `plan.build.easyblocks` with its SHA-256, names the derived
/// class as the plan's easyblock, and moves the options and parameters the
/// class owns out of the recipes. Returns the written path, or `None` when the
/// plan already names the derived class or ships a module that defines it.
pub fn emit_easyblock_skeleton(
    plan: &mut PackagePlan,
    bundle_root: &Path,
) -> Result<Option<PathBuf>, PackageWorkflowError> {
    let class = crate::easyblock_skeleton::derived_class(plan);
    if plan.build.easyblock.as_deref() == Some(class.as_str())
        || crate::easyblock_skeleton::ships_class(plan, &class)
    {
        return Ok(None);
    }
    let filename = crate::easyblock_skeleton::module_filename(plan);
    validate_path_segment(&filename, "easyblock filename")?;
    if plan
        .build
        .easyblocks
        .iter()
        .any(|easyblock| easyblock.filename == filename)
    {
        return Err(PackageWorkflowError::EasyblockSkeleton(format!(
            "the plan already ships a module named {filename} that does not define {class}"
        )));
    }
    let text =
        crate::easyblock_skeleton::render(plan).map_err(PackageWorkflowError::EasyblockSkeleton)?;
    let classes = crate::eb_easyblock::defined_classes(&text, &filename)
        .map_err(PackageWorkflowError::EasyblockSkeleton)?;
    let directory = bundle_root
        .join("easyblocks")
        .join(crate::eb_easyblock::easyblock_letter_dir(&filename));
    std::fs::create_dir_all(&directory)
        .map_err(|error| PackageWorkflowError::Io(directory.clone(), error))?;
    let path = directory.join(&filename);
    std::fs::write(&path, &text).map_err(|error| PackageWorkflowError::Io(path.clone(), error))?;
    plan.build.easyblocks.push(EasyblockArtifact {
        filename,
        sha256: Some(sha256_hex(text.as_bytes())),
        source: Some(path.display().to_string()),
        classes,
        resolved_source: Some(path.clone()),
    });
    crate::easyblock_skeleton::apply_takeover(plan);
    plan.build.easyblock = Some(class);
    Ok(Some(path))
}

/// Check one easyblock module against its declared checksum and parse it.
fn verify_easyblock(
    easyblock: &EasyblockArtifact,
) -> Result<(PathBuf, Vec<crate::eb_easyblock::EasyblockClass>), PackageWorkflowError> {
    let checksum = easyblock.sha256.as_deref().unwrap_or_default();
    if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PackageWorkflowError::InvalidEasyblockChecksum {
            filename: easyblock.filename.clone(),
            checksum: checksum.to_string(),
        });
    }
    let source = easyblock
        .resolved_source
        .clone()
        .or_else(|| easyblock.source.as_deref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(&easyblock.filename));
    let bytes = std::fs::read(&source)
        .map_err(|error| PackageWorkflowError::EasyblockIo(source.clone(), error))?;
    let actual = sha256_hex(&bytes);
    if actual != checksum {
        return Err(PackageWorkflowError::EasyblockChecksumMismatch {
            filename: easyblock.filename.clone(),
            expected: checksum.to_string(),
            actual,
        });
    }
    let text = String::from_utf8_lossy(&bytes);
    let classes =
        crate::eb_easyblock::defined_classes(&text, &easyblock.filename).map_err(|message| {
            PackageWorkflowError::EasyblockParse {
                filename: easyblock.filename.clone(),
                message,
            }
        })?;
    if classes.is_empty() {
        return Err(PackageWorkflowError::EasyblockDefinesNoClass(
            easyblock.filename.clone(),
        ));
    }
    Ok((source, classes))
}

fn validate_patch_checksum(patch: &PatchArtifact) -> Result<(), PackageWorkflowError> {
    let checksum = patch.sha256.as_deref().unwrap_or_default();
    if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PackageWorkflowError::InvalidPatchChecksum {
            filename: patch.filename.clone(),
            checksum: checksum.to_string(),
        });
    }
    Ok(())
}

fn validate_patch_source(patch: &PatchArtifact) -> Result<PathBuf, PackageWorkflowError> {
    let source = patch
        .resolved_source
        .clone()
        .or_else(|| patch.source.as_deref().map(PathBuf::from))
        .ok_or_else(|| PackageWorkflowError::MissingPatchSource(patch.filename.clone()))?;
    let bytes = std::fs::read(&source)
        .map_err(|error| PackageWorkflowError::PatchIo(source.clone(), error))?;
    let actual = sha256_hex(&bytes);
    let expected = patch.sha256.as_deref().unwrap_or_default();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(PackageWorkflowError::PatchChecksumMismatch {
            filename: patch.filename.clone(),
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(source)
}

/// Parse an existing EasyBuild recipe into a retargeted EasyBuild-origin plan.
///
/// Does not solve dependencies or emit the next-generation recipe. Used by both
/// standalone `package bump` and catalog-backed closure planning for
/// `easybuild-bump` providers.
/// Read the source easyconfig and build the plan for its new generation.
pub fn prepare_package_bump(
    request: &BumpPackageRequest,
) -> Result<(PackagePlan, Value), PackageWorkflowError> {
    let resolved = resolve_easyconfig_file(&request.source)
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    let mut plan = package_plan_from_easyconfig(
        &resolved,
        &request.toolchain,
        request.version.as_deref(),
        resolved_bump_source_checksum(request),
    );
    pin_version_derived_dependencies(&mut plan, request, &resolved);
    apply_dependency_overrides(&mut plan, &request.overrides);
    apply_package_layers(&mut plan, &request.package_layers)
        .map_err(|error| PackageWorkflowError::Config(error.to_string()))?;
    // Layers write [package] version onto the plan. A CLI --version is the
    // later word and must win here too, or the plan and the emitted recipe
    // disagree.
    if let Some(version) = request.version.as_deref() {
        if version != plan.package.version {
            plan.package.version = version.to_string();
        }
    }
    // Layers write source_checksums onto every source. A CLI digest is the
    // later word and must win on the first source, which is what emit rewrites.
    if let Some(checksum) = request.source_checksum.as_deref() {
        if let Some(source) = plan.sources.first_mut() {
            source.sha256 = Some(checksum.to_string());
        } else {
            plan.sources.push(SourceArtifact {
                sha256: Some(checksum.to_string()),
                ..SourceArtifact::default()
            });
        }
    }
    merge_foreign_inspect_deps(&mut plan, request)?;
    refresh_checksum_residuals(&mut plan);
    let sbom = package_plan_to_cyclonedx(&plan)
        .map_err(|error| PackageWorkflowError::Sbom(error.to_string()))?;
    Ok((plan, sbom))
}

/// Pin each dependency whose version the recipe computes from its own
/// `version` to what that expression gives at the new version.
///
/// `('Boost', version)` in the Boost Python bindings and `('protobuf', version[2:])`
/// in protobuf-python move with the package: the emitted text keeps the
/// expression, so at 1.92.0 the recipe asks for Boost 1.92.0 whatever the
/// plan locks. Read as the value it had at the old version, the lock and the
/// SBOM named the old Boost while the recipe needed a Boost the tree may not
/// have. Re-resolving the text with only the version literal changed finds
/// these dependencies without evaluating Python: a dependency whose resolved
/// version moves with it is derived from it.
fn pin_version_derived_dependencies(
    plan: &mut PackagePlan,
    request: &BumpPackageRequest,
    resolved: &ResolvedEasyconfig,
) {
    for (name, version) in version_derived_dependencies(request, resolved) {
        for dependency in &mut plan.dependencies {
            let identity = dependency.eb_name.as_deref().unwrap_or(&dependency.name);
            if identity == name {
                dependency.constraint = Some(format!("=={version}"));
            }
        }
    }
}

/// Dependencies whose resolved version changes when only the recipe's
/// `version` literal changes, with the version each resolves to at the
/// requested one. Empty for a toolchain-only bump, or when the version is not
/// a literal the text can be re-resolved with.
pub fn version_derived_dependencies(
    request: &BumpPackageRequest,
    resolved: &ResolvedEasyconfig,
) -> Vec<(String, String)> {
    let Some(new_version) = request.version.as_deref() else {
        return Vec::new();
    };
    if new_version == resolved.version {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(&request.source) else {
        return Vec::new();
    };
    let Ok(rewritten) = crate::eb_emit::rewrite_version_assignment(&text, new_version) else {
        return Vec::new();
    };
    let Ok(moved) = resolve_easyconfig_str(&rewritten) else {
        return Vec::new();
    };
    let before = resolved
        .dependencies
        .iter()
        .chain(resolved.builddependencies.iter());
    let after = moved
        .dependencies
        .iter()
        .chain(moved.builddependencies.iter())
        .collect::<Vec<_>>();
    let mut derived = Vec::new();
    for old in before {
        let Some(new) = after.iter().find(|new| new.name == old.name) else {
            continue;
        };
        if new.version != old.version
            && !derived
                .iter()
                .any(|(name, _): &(String, String)| *name == old.name)
        {
            derived.push((old.name.clone(), new.version.clone()));
        }
    }
    derived
}

/// Make each `--dep` override the dependency's own constraint as well.
/// Within one generation a recipe dependency is pinned to the version the
/// recipe names, so an override pin alone contradicts it and the solve fails.
///
/// A dependency pinned to SYSTEM is kept as written and left out of the solve.
/// Naming it in `--dep` asks for it to move, so the override also brings it
/// into the solve: a CUDA build asks for `('CUDA', '12.9.1', '', SYSTEM)` and for
/// UCX-CUDA under `-CUDA-%(cudaver)s`, and only a solved CUDA keeps the two
/// on one CUDA version.
fn apply_dependency_overrides(plan: &mut PackagePlan, overrides: &HashMap<String, String>) {
    for dependency in &mut plan.dependencies {
        let name = dependency.eb_name.as_deref().unwrap_or(&dependency.name);
        if let Some(version) = overrides.get(name) {
            dependency.constraint = Some(format!("=={version}"));
            if dependency
                .virtual_capability
                .as_deref()
                .is_some_and(|capability| capability.starts_with("external:system:"))
            {
                dependency.virtual_capability = None;
            }
        }
    }
}

/// Fold package-specific `--dep` overrides into locked stack pins.
/// The policy with each override applied as an exact pin, replacing any pin
/// the policy already held for that package.
pub fn stack_policy_with_bump_overrides(
    stack_policy: &StackPolicy,
    overrides: &HashMap<String, String>,
) -> StackPolicy {
    let mut policy = stack_policy.clone();
    for (name, version) in overrides {
        policy.pins.retain(|pin| pin.name != *name);
        policy.pins.push(StackPin {
            name: name.clone(),
            version_requirement: format!("=={version}"),
            toolchain: None,
            versionsuffix: None,
            mode: StackPinMode::Locked,
            source: Some("package bump override".into()),
        });
    }
    policy
}

/// Solve the bump plan against a candidate universe and emit the retargeted `.eb`.
///
/// Preserves source recipe build mechanics, source/patch identity, and checksum
/// order via the annual-bump emitter. Stack-policy preferred pins remain a
/// Resolvo input; lock evidence records selection and fallback outcomes.
/// Solve the bumped plan and emit the new easyconfig.
pub fn complete_package_bump(
    request: &BumpPackageRequest,
    plan: PackagePlan,
    candidates: &[crate::domain::Candidate],
    stack_policy: &StackPolicy,
) -> Result<PackageBundle, PackageWorkflowError> {
    complete_package_bump_with_options(
        request,
        plan,
        candidates,
        stack_policy,
        &PackageEmitOptions::default(),
    )
}

/// Like [`complete_package_bump`], with emission options.
pub fn complete_package_bump_with_options(
    request: &BumpPackageRequest,
    mut plan: PackagePlan,
    candidates: &[crate::domain::Candidate],
    stack_policy: &StackPolicy,
    options: &PackageEmitOptions,
) -> Result<PackageBundle, PackageWorkflowError> {
    if let Some(bundle_root) = options.easyblock_skeleton_root.as_deref() {
        emit_easyblock_skeleton(&mut plan, bundle_root)?;
    }
    materialize_easyblocks(&mut plan)?;
    raise_missing_easyblock(&mut plan);
    let source_recipe = resolve_easyconfig_file(&request.source)
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    let emit_version = bump_emit_version(request, &plan, &source_recipe.version);
    let version_changed = emit_version
        .as_deref()
        .is_some_and(|version| version != source_recipe.version);
    let mut dropped_dep_names = Vec::new();
    let profile_name = default_profile_name(&plan).to_string();
    if version_changed {
        let holes = unsatisfied_direct_dependencies_with_hierarchy(
            &plan,
            &profile_name,
            &Default::default(),
            candidates,
            stack_policy,
            request.hierarchy_fixture.as_deref(),
        )
        .map_err(|error| PackageWorkflowError::Solve(error.to_string()))?;
        for (index, hole) in holes.into_iter().enumerate() {
            for dependency in &mut plan.dependencies {
                if hole.matches_intent(dependency) {
                    dependency.solver_excluded = true;
                }
            }
            dropped_dep_names.push(hole.name.clone());
            plan.residuals.push(Residual {
                id: format!("version-bump-dropped-dep:{index}"),
                stage: ResidualStage::Resolve,
                category: "version-bump-dropped-dep".into(),
                severity: ResidualSeverity::Judgment,
                summary: format!(
                    "{} {} has no candidate on this generation after the version bump; \
                     dropped from the emitted recipe",
                    hole.name, hole.version_req
                ),
                evidence: None,
                provenance: None,
            });
        }
    }
    let lock = solve_package_profile_with_hierarchy(
        &plan,
        &profile_name,
        &Default::default(),
        candidates,
        stack_policy,
        request.hierarchy_fixture.as_deref(),
    )
    .map_err(|error| PackageWorkflowError::Solve(error.to_string()))?;
    let source_recipe = resolve_easyconfig_file(&request.source)
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    // What the recipe states for each dependency, so a selection that agrees
    // with it changes nothing. A dependency may name the module rather than
    // the version: `('OpenMPI', '5.0.3-GCC-13.3.0')` says exactly what the
    // solve picked, and rewriting it into a four-element tuple is churn.
    let stated_run: HashMap<&str, &str> = source_recipe
        .dependencies
        .iter()
        .map(|dependency| (dependency.name.as_str(), dependency.version.as_str()))
        .collect();
    let stated_build: HashMap<&str, &str> = source_recipe
        .builddependencies
        .iter()
        .map(|dependency| (dependency.name.as_str(), dependency.version.as_str()))
        .collect();
    let names_the_selected_module = |dependency: &crate::package::LockedDependency| {
        let suffix = dependency.versionsuffix.as_deref().unwrap_or("");
        let module_version = if crate::hierarchy::is_system_toolchain(&dependency.toolchain) {
            format!("{}{suffix}", dependency.version)
        } else {
            format!(
                "{}-{}-{}{suffix}",
                dependency.version, dependency.toolchain.name, dependency.toolchain.version
            )
        };
        // One lock row can stand for both lists. Skip the rewrite only when
        // every stated occurrence already names this module; otherwise a
        // matching build pin would leave a disagreeing runtime line in place.
        let run_matches = named_lookup(&stated_run, &dependency.name)
            .is_none_or(|stated| stated == module_version);
        let build_matches = named_lookup(&stated_build, &dependency.name)
            .is_none_or(|stated| stated == module_version);
        run_matches && build_matches
    };
    let dependency_versions = lock
        .dependencies
        .iter()
        .filter(|dependency| !names_the_selected_module(dependency))
        .map(|dependency| (dependency.name.clone(), dependency.version.clone()))
        .collect::<HashMap<_, _>>();
    // Only the selections that differ from what the recipe already states. A
    // dependency may name its toolchain through a local variable, as
    // `('binutils', '2.42', '', ('GCCcore', local_gccver))` does, and that
    // expression cannot be rewritten by editing tokens. It also does not need
    // to be when the selection is the toolchain already named: a bump that
    // changes nothing should leave the line alone rather than refuse the
    // recipe.
    let stated_run_tc: HashMap<&str, &Toolchain> = source_recipe
        .dependencies
        .iter()
        .filter_map(|dependency| {
            dependency
                .toolchain
                .as_ref()
                .map(|toolchain| (dependency.name.as_str(), toolchain))
        })
        .collect();
    let stated_build_tc: HashMap<&str, &Toolchain> = source_recipe
        .builddependencies
        .iter()
        .filter_map(|dependency| {
            dependency
                .toolchain
                .as_ref()
                .map(|toolchain| (dependency.name.as_str(), toolchain))
        })
        .collect();
    let dependency_toolchains = lock
        .dependencies
        .iter()
        .filter(|dependency| !names_the_selected_module(dependency))
        .filter(|dependency| {
            let stated = if dependency.build {
                named_lookup(&stated_build_tc, &dependency.name)
            } else {
                named_lookup(&stated_run_tc, &dependency.name)
            };
            stated.is_none_or(|already| {
                !crate::hierarchy::toolchains_match(already, &dependency.toolchain)
            })
        })
        .map(|dependency| (dependency.name.clone(), dependency.toolchain.clone()))
        .collect::<HashMap<_, _>>();
    // The selected build's versionsuffix, where it is not what the recipe
    // states: ('ANTLR', '2.7.7') at foss-2025b becomes the -Java-21 build at
    // GCCcore 15.2.0, and a tuple without the suffix names nothing there.
    let stated_suffixes: HashMap<&str, Option<&str>> = source_recipe
        .dependencies
        .iter()
        .chain(source_recipe.builddependencies.iter())
        .map(|dependency| {
            (
                dependency.name.as_str(),
                dependency.versionsuffix.as_deref(),
            )
        })
        .collect();
    let dependency_versionsuffixes = lock
        .dependencies
        .iter()
        .filter_map(|dependency| {
            let selected = dependency
                .versionsuffix
                .as_deref()
                .filter(|s| !s.is_empty())?;
            let stated = stated_suffixes
                .get(dependency.name.as_str())
                .copied()
                .flatten();
            (stated != Some(selected)).then(|| (dependency.name.clone(), selected.to_string()))
        })
        .collect::<HashMap<_, _>>();
    let mut result = emit_next_generation_from_path(
        &request.source,
        &EmitParams {
            toolchain: request.toolchain.clone(),
            version: emit_version.clone(),
            dep_versions: dependency_versions,
            dep_toolchains: dependency_toolchains,
            dep_versionsuffixes: dependency_versionsuffixes,
            // What the solve itself derived, so the emitter can tell an
            // ordinary dependency inside the generation from one that really
            // does need its toolchain spelled out.
            hierarchy: crate::hierarchy::hierarchy_for_with_tree(
                &request.toolchain,
                request.hierarchy_fixture.as_deref(),
                candidates,
            )
            .map(|hierarchy| hierarchy.members)
            .unwrap_or_default(),
            source_checksum: resolved_bump_source_checksum(request).map(str::to_string),
        },
    )
    .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;

    let mut drop_names = dropped_dep_names;
    for dependency in &plan.dependencies {
        if !dependency.solver_excluded {
            continue;
        }
        let name = dependency
            .eb_name
            .as_deref()
            .unwrap_or(dependency.name.as_str());
        if !drop_names
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(name))
        {
            drop_names.push(name.to_string());
        }
    }
    if !drop_names.is_empty() {
        result.text = crate::eb_emit::remove_named_dependencies(&result.text, &drop_names)
            .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    for dependency in lock
        .dependencies
        .iter()
        .filter(|dependency| !dependency.build)
    {
        result.text = crate::eb_emit::insert_runtime_dependency(
            &result.text,
            &dependency.name,
            &dependency.version,
        )
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    // A build requirement a package-config layer adds (a new build backend,
    // say) is in the lock and nowhere in the recipe until it is written.
    for dependency in lock
        .dependencies
        .iter()
        .filter(|dependency| dependency.build)
    {
        result.text = crate::eb_emit::move_dependency_to_build(
            &result.text,
            &dependency.name,
            &dependency.version,
        )
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    for (name, value) in &plan.build.easyconfig_parameters {
        // A concatenation keeps its fragments as `+=` lines when they do not
        // fit one, as the easyconfigs tree writes a long command.
        let rhs = match value {
            crate::package::EasyconfigValue::Concat(fragments) => {
                crate::eb_emit::concat_assignment_rhs(name, &fragments.concat)
            }
            _ => crate::package_emit::render_easyconfig_value(value, 0),
        };
        result.text = crate::eb_emit::upsert_raw_assignment(&result.text, name, &rhs)
            .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    if crate::provides::missing_mpi_test_rank_pin(&plan.package.name, &result.text) {
        if let Some(ranks) = crate::provides::mpi_test_rank_pin(&plan.package.name) {
            result.text = crate::eb_emit::upsert_raw_assignment(
                &result.text,
                "mpi_numprocs",
                &ranks.to_string(),
            )
            .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
        }
    }
    if crate::provides::missing_gpu_mpi_test_env(&plan.package.name, &result.text) {
        result.text = crate::eb_emit::upsert_raw_assignment(
            &result.text,
            "pretestopts",
            crate::provides::gpu_mpi_test_pretestopts(),
        )
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    if let Some(config_options) = request.package_layers.iter().rev().find_map(|layer| {
        layer
            .build
            .as_ref()
            .and_then(|build| build.config_options.clone())
    }) {
        // One option per `+=` line when the set does not fit one line.
        let last = config_options.len().saturating_sub(1);
        let fragments: Vec<String> = config_options
            .iter()
            .enumerate()
            .map(|(index, option)| {
                if index == last {
                    option.clone()
                } else {
                    format!("{option} ")
                }
            })
            .collect();
        let rhs = crate::eb_emit::concat_assignment_rhs("configopts", &fragments);
        result.text = crate::eb_emit::upsert_raw_assignment(&result.text, "configopts", &rhs)
            .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    result.text = apply_derived_cmake_locals(&result.text, &plan)
        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    let extra: Vec<String> = request
        .package_layers
        .iter()
        .filter_map(|layer| {
            layer
                .build
                .as_ref()
                .and_then(|build| build.extra_config_options.clone())
        })
        .flatten()
        .collect();
    if !extra.is_empty() {
        result.text = crate::eb_emit::append_configopts(&result.text, &extra)
            .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
    }
    if let Some(profile) = plan.profiles.iter().find(|profile| profile.default) {
        if !profile.toolchain_options.is_empty() {
            let table = profile
                .toolchain_options
                .iter()
                .map(|(name, value)| (name.clone(), crate::package::EasyconfigValue::Bool(*value)))
                .collect();
            let rhs = crate::package_emit::render_easyconfig_value(
                &crate::package::EasyconfigValue::Table(table),
                0,
            );
            result.text =
                crate::eb_emit::upsert_raw_assignment(&result.text, "toolchainopts", &rhs)
                    .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
        }
    }

    // A version bump decides its patch set from tree evidence: a recipe for
    // the new version under another toolchain is what a maintainer already
    // ships, so its patch block is adopted verbatim and each patch carries a
    // recorded decision. Without a sibling, version-pinned patch names are
    // flagged rather than silently carried.
    let mut patch_calls: Vec<crate::patch_evolution::PatchCall> = Vec::new();
    if let Some(new_version) = emit_version.as_deref() {
        if new_version != source_recipe.version {
            let sibling = crate::patch_evolution::sibling_paths(
                &source_recipe.name,
                new_version,
                candidates,
                &request.toolchain,
                source_recipe.versionsuffix.as_deref(),
            )
            .into_iter()
            .find_map(|path| {
                resolve_easyconfig_file(Path::new(&path))
                    .ok()
                    .map(|recipe| (path, recipe))
            });
            let sibling_evidence =
                sibling
                    .as_ref()
                    .map(|(path, recipe)| crate::patch_evolution::SiblingRecipe {
                        easyconfig_path: path.clone(),
                        toolchain: recipe.toolchain.clone(),
                        patch_names: recipe.patch_names.clone(),
                    });
            let patch_plan = crate::patch_evolution::plan_patch_evolution(
                new_version,
                &source_recipe.patch_names,
                sibling_evidence.as_ref(),
            );
            if request.strict_patches && !patch_plan.undecided().is_empty() {
                return Err(PackageWorkflowError::UndecidedPatches(
                    patch_plan.undecided().join(", "),
                ));
            }
            if let Some((sibling_path, sibling_recipe)) = &sibling {
                result.text =
                    crate::patch_evolution::adopt_sibling_patch_block(&result.text, sibling_path)
                        .map_err(|error| PackageWorkflowError::EasyBuild(error.to_string()))?;
                plan.build.patches = patches_from_final_names(
                    &patch_plan.final_patches(),
                    sibling_recipe,
                    &request.source,
                    &plan.build.patches,
                );
                refresh_checksum_residuals(&mut plan);
                // Per-patch evidence supersedes the blanket review warning.
                result
                    .warnings
                    .retain(|w| !w.contains("patches were not modified"));
            }
            patch_calls = patch_plan.calls;
        }
    }

    // A wheel named from `cp%(pymajver)s%(pyminver)s` follows the Python the
    // bump selected, while a checksum dict keyed by file name still names the
    // old wheel and its digest. Rename those keys and empty the digests so the
    // stale value cannot pass for the new file.
    if let Some((old_python, new_python)) = python_versions_moved(&source_recipe, &result.text) {
        if let (Some(old_tag), Some(new_tag)) = (
            crate::wheel_tags::cpython_tag(&old_python),
            crate::wheel_tags::cpython_tag(&new_python),
        ) {
            let retag = crate::wheel_tags::retag_wheel_checksums(&result.text, &old_tag, &new_tag);
            plan.residuals.extend(crate::wheel_tags::retag_residuals(
                &retag,
                &old_python,
                &new_python,
            ));
            result.text = retag.text;
        }
    }

    for (index, warning) in result.warnings.iter().enumerate() {
        plan.residuals.push(Residual {
            id: format!("bump-warning:{index}"),
            stage: ResidualStage::Emit,
            category: "bump-warning".into(),
            severity: ResidualSeverity::Judgment,
            summary: warning.clone(),
            evidence: None,
            provenance: None,
        });
    }
    for (index, call) in patch_calls.iter().enumerate() {
        plan.residuals.push(Residual {
            id: format!("patch-decision:{index}"),
            stage: ResidualStage::Emit,
            category: "patch-decision".into(),
            severity: match call.decision {
                crate::patch_evolution::PatchDecision::Undecided => ResidualSeverity::Judgment,
                _ => ResidualSeverity::Mechanical,
            },
            summary: format!(
                "{} {}: {}",
                call.decision.as_str(),
                call.patch,
                call.evidence
            ),
            evidence: None,
            provenance: None,
        });
    }
    let sbom = package_plan_to_cyclonedx(&plan_with_locked_versions(&plan, &lock))
        .map_err(|error| PackageWorkflowError::Sbom(error.to_string()))?;
    Ok(PackageBundle {
        plan,
        sbom,
        locks: vec![lock],
        easyconfigs: vec![EmittedEasyconfig {
            profile: profile_name,
            filename: result.filename,
            text: result.text,
        }],
    })
}

/// Write the bump's planned SBOM again from its plan and lock, after a step
/// past the solve (a patch the new source drops) changed the plan.
pub(crate) fn refresh_bump_sbom(bundle: &mut PackageBundle) -> Result<(), PackageWorkflowError> {
    let Some(lock) = bundle.locks.first() else {
        return Ok(());
    };
    bundle.sbom = package_plan_to_cyclonedx(&plan_with_locked_versions(&bundle.plan, lock))
        .map_err(|error| PackageWorkflowError::Sbom(error.to_string()))?;
    Ok(())
}

/// The plan as the SBOM should describe it once the solve has run: every
/// dependency the lock selected carries the selected version.
///
/// A bump plan keeps the source recipe's pins as constraints, and drops them
/// when the toolchain generation moves, so the planned SBOM named the old
/// generation's versions or `unresolved`. The emitted recipe already uses the
/// lock; the SBOM written next to it has to say the same thing, the way a
/// stack SBOM is written from its lock.
fn plan_with_locked_versions(plan: &PackagePlan, lock: &ProfileLock) -> PackagePlan {
    let mut plan = plan.clone();
    for dependency in &mut plan.dependencies {
        let name = dependency
            .eb_name
            .as_deref()
            .unwrap_or(dependency.name.as_str());
        if let Some(locked) = lock
            .dependencies
            .iter()
            .find(|locked| locked.name.eq_ignore_ascii_case(name))
        {
            dependency.constraint = Some(locked.version.clone());
        }
    }
    plan
}

/// The whole bump path: read, re-target, solve, emit.
///
/// Fails with [`PackageWorkflowError::NoEasyconfigRoots`] rather than solving
/// against an empty universe.
pub fn plan_package_bump(
    request: &BumpPackageRequest,
) -> Result<PackageBundle, PackageWorkflowError> {
    plan_package_bump_with(request, &PackageEmitOptions::default())
}

/// Like [`plan_package_bump`], with emission options.
pub fn plan_package_bump_with(
    request: &BumpPackageRequest,
    options: &PackageEmitOptions,
) -> Result<PackageBundle, PackageWorkflowError> {
    if request.easyconfig_roots.is_empty() {
        return Err(PackageWorkflowError::NoEasyconfigRoots);
    }
    let (plan, _sbom) = prepare_package_bump(request)?;
    let roots = request
        .easyconfig_roots
        .iter()
        .map(PathBuf::as_path)
        .collect::<Vec<_>>();
    let tree = parse_easyconfig_trees(&roots)
        .map_err(|error| PackageWorkflowError::Robot(error.to_string()))?;
    let stack_policy = stack_policy_with_bump_overrides(&request.stack_policy, &request.overrides);
    let mut candidates = tree.candidates;
    candidates.extend(options.extra_candidates.iter().cloned());
    complete_package_bump_with_options(request, plan, &candidates, &stack_policy, options)
}

/// CLI checksum wins. Otherwise the last package layer that lists digests
/// supplies the first one, which is the archive a single-source bump injects.
fn resolved_bump_source_checksum(request: &BumpPackageRequest) -> Option<&str> {
    request.source_checksum.as_deref().or_else(|| {
        request
            .package_layers
            .iter()
            .rev()
            .find_map(|layer| layer.source_checksums.first().map(String::as_str))
    })
}

fn package_plan_from_easyconfig(
    recipe: &crate::eb_parse::ResolvedEasyconfig,
    toolchain: &Toolchain,
    version: Option<&str>,
    source_checksum: Option<&str>,
) -> PackagePlan {
    let version = version.unwrap_or(&recipe.version).to_string();
    let source_count = if recipe.sources_count > 0 {
        recipe.sources_count
    } else {
        recipe
            .checksums
            .len()
            .saturating_sub(recipe.patch_names.len())
    };
    let mut sources = recipe
        .checksums
        .iter()
        .take(source_count)
        .map(|checksum| SourceArtifact {
            sha256: Some(checksum.clone()),
            ..SourceArtifact::default()
        })
        .collect::<Vec<_>>();
    if let Some(checksum) = source_checksum {
        if let Some(source) = sources.first_mut() {
            source.sha256 = Some(checksum.to_string());
        } else {
            sources.push(SourceArtifact {
                sha256: Some(checksum.to_string()),
                ..SourceArtifact::default()
            });
        }
    }
    let retarget = is_generation_retarget(&recipe.toolchain, toolchain);
    let mut dependencies = Vec::new();
    dependencies.extend(
        recipe
            .dependencies
            .iter()
            .enumerate()
            .map(|(index, dependency)| {
                dependency_from_easyconfig(
                    dependency,
                    DependencyRole::Run,
                    index,
                    toolchain,
                    retarget,
                    recipe.versionsuffix.as_deref(),
                )
            }),
    );
    let runtime_count = dependencies.len();
    dependencies.extend(
        recipe
            .builddependencies
            .iter()
            .enumerate()
            .map(|(index, dependency)| {
                dependency_from_easyconfig(
                    dependency,
                    DependencyRole::Build,
                    runtime_count + index,
                    toolchain,
                    retarget,
                    recipe.versionsuffix.as_deref(),
                )
            }),
    );
    let versionsuffix = recipe.versionsuffix.iter().cloned().collect::<Vec<_>>();
    let patches = recipe
        .patch_names
        .iter()
        .enumerate()
        .map(|(index, filename)| {
            let resolved_source = Path::new(&recipe.easyconfig_path)
                .parent()
                .map(|directory| directory.join(filename))
                .filter(|source| source.is_file());
            PatchArtifact {
                filename: filename.clone(),
                // By name when the recipe states it that way, because one
                // entry carrying several hashes moves every position after it.
                sha256: recipe
                    .checksums_by_filename
                    .get(filename)
                    .cloned()
                    .or_else(|| recipe.checksums.get(source_count + index).cloned()),
                url: None,
                source: resolved_source
                    .as_deref()
                    .map(|source| source.display().to_string()),
                condition: ConditionExpr::Always,
                resolved_source,
            }
        })
        .collect::<Vec<_>>();
    // Patches an extension names in its own options sit beside the recipe as
    // well. The recipe text keeps referring to them, so the bundle has to carry
    // the files; the checksum is the file's own, checked again on copy.
    let mut patches = patches;
    for extension in &recipe.exts_list {
        for filename in &extension.patches {
            if patches
                .iter()
                .any(|patch: &PatchArtifact| &patch.filename == filename)
            {
                continue;
            }
            let Some(resolved_source) = Path::new(&recipe.easyconfig_path)
                .parent()
                .map(|directory| directory.join(filename))
                .filter(|source| source.is_file())
            else {
                continue;
            };
            let Ok(bytes) = std::fs::read(&resolved_source) else {
                continue;
            };
            patches.push(PatchArtifact {
                filename: filename.clone(),
                sha256: Some(sha256_hex(&bytes)),
                url: None,
                source: Some(resolved_source.display().to_string()),
                condition: ConditionExpr::Always,
                resolved_source: Some(resolved_source),
            });
        }
    }
    let profile = ProductProfile {
        name: "default".into(),
        default: true,
        versionsuffix,
        platform: None,
        architecture: None,
        features: BTreeMap::new(),
        parameters: BTreeMap::new(),
        toolchain_options: BTreeMap::new(),
        config_options: Vec::new(),
        easyconfig_parameters: BTreeMap::new(),
        verification_commands: Vec::new(),
    };
    PackagePlan {
        schema_version: PACKAGE_SCHEMA_VERSION,
        origin: PackageOrigin::EasyBuild,
        package: PackageMetadata {
            name: recipe.name.clone(),
            version,
            upstream_version: None,
            homepage: recipe.homepage.clone(),
            description: None,
            license: None,
        },
        sources,
        dependencies,
        rules: Vec::new(),
        build: BuildSpec {
            toolchain: toolchain.clone(),
            easyblock: recipe.easyblock.clone(),
            build_systems: Vec::new(),
            source_root: None,
            config_options: recipe.configopts.iter().cloned().collect(),
            moduleclass: recipe.moduleclass.clone(),
            patches,
            easyblocks: Vec::new(),
            easyconfig_parameters: BTreeMap::new(),
        },
        profiles: vec![profile],
        outputs: vec![OutputRequest {
            profile: "default".into(),
            stack: toolchain.label(),
        }],
        residuals: Vec::new(),
        overlay_extensions: Vec::new(),
        package_index: Default::default(),
    }
}

/// Version the bump writes into the recipe.
///
/// `request.version` wins when the CLI set one. Otherwise a layer version
/// that already rewrote the plan reaches emit so plan and recipe agree.
fn bump_emit_version(
    request: &BumpPackageRequest,
    plan: &PackagePlan,
    source_version: &str,
) -> Option<String> {
    if let Some(version) = request.version.clone() {
        return Some(version);
    }
    (plan.package.version != source_version).then(|| plan.package.version.clone())
}

fn default_profile_name(plan: &PackagePlan) -> &str {
    plan.profiles
        .iter()
        .find(|profile| profile.default)
        .map(|profile| profile.name.as_str())
        .or_else(|| plan.outputs.first().map(|output| output.profile.as_str()))
        .unwrap_or("default")
}

/// Rebuild `plan.build.patches` from the adopted sibling set.
///
/// `complete_package_bump` used to splice only `result.text`. The writer
/// copies `plan.build.patches`, so without this the overlay still holds the
/// source-version files.
fn patches_from_final_names(
    final_names: &[&str],
    sibling: &crate::eb_parse::ResolvedEasyconfig,
    source_path: &Path,
    previous: &[PatchArtifact],
) -> Vec<PatchArtifact> {
    let sibling_dir = Path::new(&sibling.easyconfig_path).parent();
    let source_dir = source_path.parent();
    let source_count = if sibling.sources_count > 0 {
        sibling.sources_count
    } else {
        sibling
            .checksums
            .len()
            .saturating_sub(sibling.patch_names.len())
    };
    final_names
        .iter()
        .enumerate()
        .map(|(index, filename)| {
            let resolved_source = sibling_dir
                .map(|directory| directory.join(filename))
                .filter(|path| path.is_file())
                .or_else(|| {
                    source_dir
                        .map(|directory| directory.join(filename))
                        .filter(|path| path.is_file())
                });
            let sha256 = sibling
                .checksums_by_filename
                .get(*filename)
                .cloned()
                .or_else(|| sibling.checksums.get(source_count + index).cloned())
                .or_else(|| {
                    previous
                        .iter()
                        .find(|patch| patch.filename == *filename)
                        .and_then(|patch| patch.sha256.clone())
                })
                .or_else(|| {
                    resolved_source
                        .as_ref()
                        .and_then(|path| std::fs::read(path).ok().map(|bytes| sha256_hex(&bytes)))
                });
            PatchArtifact {
                filename: (*filename).to_string(),
                sha256,
                url: None,
                source: resolved_source
                    .as_deref()
                    .map(|path| path.display().to_string()),
                condition: ConditionExpr::Always,
                resolved_source,
            }
        })
        .collect()
}

fn easyconfig_scalar(value: &crate::package::EasyconfigValue) -> Option<String> {
    match value {
        crate::package::EasyconfigValue::String(text) => Some(text.clone()),
        crate::package::EasyconfigValue::Integer(number) => Some(number.to_string()),
        _ => None,
    }
}

fn apply_derived_cmake_locals(
    text: &str,
    plan: &PackagePlan,
) -> Result<String, crate::eb_emit::EmitError> {
    let host = plan
        .build
        .easyconfig_parameters
        .get("local_host_arch")
        .and_then(easyconfig_scalar);
    let order = plan
        .build
        .easyconfig_parameters
        .get("local_order")
        .and_then(easyconfig_scalar);
    let equations = plan
        .build
        .easyconfig_parameters
        .get("local_equations")
        .and_then(easyconfig_scalar);
    let (Some(host), Some(order), Some(equations)) = (host, order, equations) else {
        return Ok(text.to_string());
    };
    let build_type = plan
        .build
        .config_options
        .iter()
        .find_map(|flag| flag.strip_prefix("-DCMAKE_BUILD_TYPE="))
        .unwrap_or("Release");
    let precision_letter = plan
        .build
        .config_options
        .iter()
        .find_map(|flag| match flag.strip_prefix("-DPRECISION=") {
            Some("double") => Some('d'),
            Some("single") => Some('s'),
            _ => None,
        })
        .unwrap_or('d');
    let binary_rhs = format!(
        "'{}_{}_{}%s_%s_%s' % (local_host_arch, local_order, local_equations)",
        plan.package.name, build_type, precision_letter
    );
    let mut text = crate::eb_emit::upsert_raw_assignment(text, "local_binary", &binary_rhs)?;
    let mut placeholders = Vec::new();
    let joined = plan
        .build
        .config_options
        .iter()
        .map(|flag| {
            if let Some(rest) = flag.strip_prefix("-DORDER=") {
                if rest == order.as_str() {
                    placeholders.push("local_order");
                    return "-DORDER=%s".into();
                }
            }
            if let Some(rest) = flag.strip_prefix("-DHOST_ARCH=") {
                if rest == host.as_str() {
                    placeholders.push("local_host_arch");
                    return "-DHOST_ARCH=%s".into();
                }
            }
            if let Some(rest) = flag.strip_prefix("-DEQUATIONS=") {
                if rest == equations.as_str() {
                    placeholders.push("local_equations");
                    return "-DEQUATIONS=%s".into();
                }
            }
            flag.clone()
        })
        .collect::<Vec<_>>()
        .join(" ");
    if joined.contains("%s") && !placeholders.is_empty() {
        let rhs = format!("'{joined}' % ({})", placeholders.join(", "));
        text = crate::eb_emit::upsert_raw_assignment(&text, "configopts", &rhs)?;
    }
    let binary_prefix = format!("{}_{}_{}", plan.package.name, build_type, precision_letter);
    text = replace_quoted_binary_prefix(
        &text,
        &format!("bin/{binary_prefix}"),
        "'bin/%s' % local_binary",
    );
    text = replace_quoted_command_prefix(&text, &binary_prefix);
    Ok(text)
}

fn replace_quoted_binary_prefix(text: &str, prefix: &str, replacement: &str) -> String {
    let needle = format!("'{prefix}");
    let mut text = text.to_string();
    while let Some(start) = text.find(&needle) {
        let Some(rel_end) = text[start + 1..].find('\'') else {
            break;
        };
        let end = start + 1 + rel_end + 1;
        text.replace_range(start..end, replacement);
    }
    text
}

fn replace_quoted_command_prefix(text: &str, prefix: &str) -> String {
    let needle = format!("'{prefix}");
    let mut text = text.to_string();
    if let Some(start) = text.find(&needle) {
        if let Some(rel_end) = text[start + 1..].find('\'') {
            let end = start + 1 + rel_end + 1;
            let inner = &text[start + 1..end - 1];
            if let Some(after) = inner.strip_prefix(prefix) {
                let skip = after.find(char::is_whitespace).unwrap_or(after.len());
                let rest = &after[skip..];
                let replacement = format!("'%s{rest}' % local_binary");
                text.replace_range(start..end, &replacement);
            }
        }
    }
    text
}

fn named_lookup<T: Copy>(map: &HashMap<&str, T>, name: &str) -> Option<T> {
    map.get(name).copied().or_else(|| {
        map.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| *value)
    })
}

/// Whether the plan moves the recipe onto a different toolchain generation.
///
/// This decides what a dependency version in the source recipe means. Within
/// one generation it is the version the recipe was built and tested against,
/// so a version bump should not regress below it. Across generations it is
/// only what that generation happened to ship: EasyBuild pins dependencies
/// exactly and has no notion of a minimum, so carrying the pin over as a floor
/// invents a requirement the package never stated, and a move onto an older
/// generation then fails on a floor no released version there can satisfy.
///
/// Unconstrained is the fallback, not the ideal. A real lower bound belongs in
/// the foreign manifest, where a Spack `depends_on` range or a conda-forge
/// version constraint states what the package actually needs; when the plan
/// carries one, that constraint is the one to keep.
fn is_generation_retarget(source: &Toolchain, target: &Toolchain) -> bool {
    // SYSTEM has one generation however it is spelled: `dummy` or `system`,
    // with an empty or a `system` version, is one module.
    !crate::hierarchy::toolchains_match(source, target)
}

fn dependency_from_easyconfig(
    dependency: &ResolvedDep,
    role: DependencyRole,
    index: usize,
    target_toolchain: &Toolchain,
    retarget: bool,
    versionsuffix: Option<&str>,
) -> DependencyIntent {
    // A SYSTEM-pinned dependency is kept as written, unless the recipe's own
    // versionsuffix names it: `-CUDA-%(cudaver)s` expands to `-CUDA-12.9.1`,
    // and every `-CUDA-...` dependency then has to match whatever CUDA this
    // recipe takes. Kept out of the solve, CUDA stays at 12.9.1 while UCX-CUDA
    // moves to its -CUDA-13.3.0 build, and the recipe names modules that do
    // not exist.
    let named_by_suffix = versionsuffix.is_some_and(|suffix| {
        suffix.contains(&format!("{}-{}", dependency.name, dependency.version))
    });
    let external = !named_by_suffix
        && dependency
            .toolchain
            .as_ref()
            .is_some_and(|toolchain| toolchain.name.eq_ignore_ascii_case("system"));
    DependencyIntent {
        id: format!("easybuild:{index}:{}", dependency.name),
        name: dependency.name.clone(),
        eb_name: Some(dependency.name.clone()),
        // Unconstrained across a retarget: hierarchy filtering keeps the
        // candidate set to the target generation and prefer_newer picks within
        // it, which is the version that generation ships. Within one
        // generation there is nothing to pick: the recipe already names the
        // version it was built and tested against, and moving pybind11's
        // Catch2 from 2.13.10 to 3.8.1 because a newer one exists is a change
        // nobody asked for.
        constraint: (!retarget).then(|| format!("=={}", dependency.version)),
        toolchain: dependency.toolchain.as_ref().map(|source_toolchain| {
            map_source_toolchain_to_target(Some(source_toolchain), target_toolchain, None)
        }),
        roles: vec![role],
        condition: ConditionExpr::Always,
        virtual_capability: external.then(|| format!("external:system:{}", dependency.name)),
        solver_excluded: false,
        provenance: Vec::new(),
        versionsuffix: dependency.versionsuffix.clone(),
    }
}

/// Write a bundle to one directory, artifacts and recipe overlay together.
pub fn write_package_bundle(
    bundle: &PackageBundle,
    output_directory: &Path,
) -> Result<WrittenPackageBundle, PackageWorkflowError> {
    let mut claimed = BTreeMap::new();
    write_package_bundle_into(bundle, output_directory, output_directory, &mut claimed)
}

/// Write package artifacts under `artifact_directory` and recipes/patches under the
/// shared `recipe_bundle_root/easyconfigs/<letter>/<name>/` overlay.
///
/// `claimed_paths` tracks every overlay destination (posix-relative to
/// `recipe_bundle_root`) so multi-package writers can reject collisions.
pub fn write_package_bundle_into(
    bundle: &PackageBundle,
    artifact_directory: &Path,
    recipe_bundle_root: &Path,
    claimed_paths: &mut BTreeMap<String, String>,
) -> Result<WrittenPackageBundle, PackageWorkflowError> {
    let inspection_only = bundle.locks.is_empty() && bundle.easyconfigs.is_empty();
    if !inspection_only {
        require_source_checksums(&bundle.plan)?;
    }
    std::fs::create_dir_all(artifact_directory)
        .map_err(|error| PackageWorkflowError::Io(artifact_directory.to_path_buf(), error))?;
    let manifest = artifact_directory.join("package.plan.json");
    let sbom = artifact_directory.join("package.sbom.cdx.json");
    write_json(&manifest, &portable_package_plan(&bundle.plan))?;
    write_json(&sbom, &bundle.sbom)?;

    let mut locks = Vec::new();
    if !inspection_only {
        let lock_directory = artifact_directory.join("locks");
        std::fs::create_dir_all(&lock_directory)
            .map_err(|error| PackageWorkflowError::Io(lock_directory.clone(), error))?;
        for lock in &bundle.locks {
            let path = lock_directory.join(format!("{}.lock.json", lock.profile));
            write_json(&path, &portable_profile_lock(lock))?;
            locks.push(path);
        }
    }

    let mut easyconfigs = Vec::new();
    let mut patches = Vec::new();
    let mut easyblocks = Vec::new();
    if !inspection_only {
        let package_name = &bundle.plan.package.name;
        validate_path_segment(package_name, "package name")?;
        let recipe_directory = recipe_bundle_root
            .join("easyconfigs")
            .join(easyconfig_letter_dir(package_name))
            .join(package_name);
        std::fs::create_dir_all(&recipe_directory)
            .map_err(|error| PackageWorkflowError::Io(recipe_directory.clone(), error))?;
        for recipe in &bundle.easyconfigs {
            validate_path_segment(&recipe.filename, "easyconfig filename")?;
            let path = recipe_directory.join(&recipe.filename);
            claim_overlay_path(
                recipe_bundle_root,
                &path,
                recipe.text.as_bytes(),
                claimed_paths,
            )?;
            std::fs::write(&path, &recipe.text)
                .map_err(|error| PackageWorkflowError::Io(path.clone(), error))?;
            easyconfigs.push(path);
        }
        for patch in &bundle.plan.build.patches {
            if patch.url.is_some() {
                continue;
            }
            if bundle.plan.origin == PackageOrigin::EasyBuild
                && patch.resolved_source.is_none()
                && patch.source.is_none()
            {
                continue;
            }
            validate_path_segment(&patch.filename, "patch filename")?;
            let source = validate_patch_source(patch)?;
            let path = recipe_directory.join(&patch.filename);
            // A patch is bytes: a binary hunk is not UTF-8 and still copies.
            let content = std::fs::read(&source)
                .map_err(|error| PackageWorkflowError::PatchIo(source.clone(), error))?;
            claim_overlay_path(recipe_bundle_root, &path, &content, claimed_paths)?;
            std::fs::write(&path, &content)
                .map_err(|error| PackageWorkflowError::Io(path.clone(), error))?;
            patches.push(path);
        }
        for easyblock in &bundle.plan.build.easyblocks {
            let (source, _) = verify_easyblock(easyblock)?;
            let directory = recipe_bundle_root.join("easyblocks").join(
                crate::eb_easyblock::easyblock_letter_dir(&easyblock.filename),
            );
            std::fs::create_dir_all(&directory)
                .map_err(|error| PackageWorkflowError::Io(directory.clone(), error))?;
            let path = directory.join(&easyblock.filename);
            let content = std::fs::read_to_string(&source)
                .map_err(|error| PackageWorkflowError::EasyblockIo(source.clone(), error))?;
            // Two packages may ship the same module; only different bytes at
            // one path are a collision.
            let key = relative_posix(path.strip_prefix(recipe_bundle_root).unwrap_or(&path));
            let digest = sha256_hex(content.as_bytes());
            match claimed_paths.get(&key) {
                Some(previous) if *previous == digest => {}
                Some(_) => {
                    return Err(PackageWorkflowError::OverlayCollision {
                        path: key,
                        reason: "easyblock already claimed with different content".into(),
                    })
                }
                None => {
                    claimed_paths.insert(key, digest);
                    // A module rendered into the bundle already sits at its
                    // destination, and copying a file onto itself empties it.
                    let in_place = matches!(
                        (source.canonicalize(), path.canonicalize()),
                        (Ok(from), Ok(to)) if from == to
                    );
                    if !in_place {
                        std::fs::copy(&source, &path)
                            .map_err(|error| PackageWorkflowError::Io(path.clone(), error))?;
                    }
                }
            }
            easyblocks.push(path);
        }
    }

    Ok(WrittenPackageBundle {
        manifest,
        sbom,
        locks,
        easyconfigs,
        patches,
        easyblocks,
    })
}

fn portable_package_plan(plan: &PackagePlan) -> PackagePlan {
    let mut portable = plan.clone();
    for source in &mut portable.sources {
        normalize_provenance_paths(&portable.origin, &mut source.provenance);
    }
    for dependency in &mut portable.dependencies {
        normalize_provenance_paths(&portable.origin, &mut dependency.provenance);
    }
    for rule in &mut portable.rules {
        normalize_provenance_path(&portable.origin, &mut rule.provenance);
    }
    for residual in &mut portable.residuals {
        if let Some(provenance) = &mut residual.provenance {
            normalize_provenance_path(&portable.origin, provenance);
        }
    }
    for easyblock in &mut portable.build.easyblocks {
        easyblock.source = Some(format!(
            "easyblocks/{}/{}",
            crate::eb_easyblock::easyblock_letter_dir(&easyblock.filename),
            easyblock.filename
        ));
    }
    for patch in &mut portable.build.patches {
        if patch.resolved_source.is_some()
            || patch
                .source
                .as_deref()
                .is_some_and(|source| Path::new(source).is_absolute())
        {
            patch.source = Some(patch.filename.clone());
        }
    }
    portable
}

fn normalize_provenance_paths(origin: &PackageOrigin, provenance: &mut [Provenance]) {
    for item in provenance {
        normalize_provenance_path(origin, item);
    }
}

fn normalize_provenance_path(origin: &PackageOrigin, provenance: &mut Provenance) {
    let filename = Path::new(&provenance.span.path)
        .file_name()
        .and_then(|filename| filename.to_str())
        .unwrap_or(&provenance.span.path);
    let origin = match origin {
        PackageOrigin::CondaForge => "conda-forge",
        PackageOrigin::Spack => "spack",
        PackageOrigin::EasyBuild => "easybuild",
        PackageOrigin::Pypi => "pypi",
        PackageOrigin::Cran => "cran",
        PackageOrigin::Cargo => "cargo",
        PackageOrigin::Luarocks => "luarocks",
        PackageOrigin::Raku => "raku",
    };
    provenance.span.path = format!("{origin}/{filename}");
}

fn portable_profile_lock(lock: &ProfileLock) -> ProfileLock {
    let mut portable = lock.clone();
    for dependency in &mut portable.dependencies {
        dependency.easyconfig_path = portable_easyconfig_path(&dependency.easyconfig_path);
    }
    portable
}

fn portable_easyconfig_path(path: &str) -> String {
    // A relative robot root is still a checkout prefix. Keep the standard
    // `easybuild/easyconfigs/` suffix when the tree has one, and otherwise
    // only the recipe filename, so a lock does not record where the tree
    // was mounted.
    let path = Path::new(path);
    let components = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Some(index) = components
        .windows(2)
        .position(|parts| parts[0] == "easybuild" && parts[1] == "easyconfigs")
    {
        return components[index..].join("/");
    }
    path.file_name()
        .map(|filename| filename.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Reject path segments that would escape the bundle layout.
/// Reject a path segment that could escape the bundle root.
///
/// Package and profile names reach the filesystem, and a recipe is untrusted
/// input, so an empty segment, a separator, or a parent reference is an error
/// rather than something to sanitise and continue with.
pub fn validate_path_segment(segment: &str, kind: &str) -> Result<(), PackageWorkflowError> {
    if segment.is_empty() {
        return Err(PackageWorkflowError::UnsafePathSegment {
            kind: kind.into(),
            value: segment.into(),
            reason: "empty".into(),
        });
    }
    if segment == "." || segment == ".." {
        return Err(PackageWorkflowError::UnsafePathSegment {
            kind: kind.into(),
            value: segment.into(),
            reason: "reserved relative segment".into(),
        });
    }
    if segment.contains('/') || segment.contains('\\') || segment.contains('\0') {
        return Err(PackageWorkflowError::UnsafePathSegment {
            kind: kind.into(),
            value: segment.into(),
            reason: "contains path separator or NUL".into(),
        });
    }
    if Path::new(segment).components().count() != 1 {
        return Err(PackageWorkflowError::UnsafePathSegment {
            kind: kind.into(),
            value: segment.into(),
            reason: "must be a single path component".into(),
        });
    }
    Ok(())
}

/// Claim a bundle path for `content`; the claim table holds its SHA-256.
fn claim_overlay_path(
    recipe_bundle_root: &Path,
    absolute: &Path,
    content: &[u8],
    claimed_paths: &mut BTreeMap<String, String>,
) -> Result<(), PackageWorkflowError> {
    let relative = absolute.strip_prefix(recipe_bundle_root).map_err(|_| {
        PackageWorkflowError::OverlayPathOutsideBundle {
            path: absolute.to_path_buf(),
            root: recipe_bundle_root.to_path_buf(),
        }
    })?;
    let key = relative_posix(relative);
    let digest = sha256_hex(content);
    if let Some(previous) = claimed_paths.get(&key) {
        if previous != &digest {
            return Err(PackageWorkflowError::OverlayCollision {
                path: key,
                reason: "destination already claimed with different content".into(),
            });
        }
        return Err(PackageWorkflowError::OverlayCollision {
            path: key,
            reason: "destination already claimed".into(),
        });
    }
    claimed_paths.insert(key, digest);
    Ok(())
}

/// Join path components with `/` regardless of host separator.
/// A path as posix-separated text, keeping only normal components.
///
/// Used for overlay keys so collision detection compares the same string on
/// every platform.
pub fn relative_posix(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub(crate) fn write_json(
    path: &Path,
    value: &impl serde::Serialize,
) -> Result<(), PackageWorkflowError> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| PackageWorkflowError::Json(path.to_path_buf(), error))?;
    text.push('\n');
    std::fs::write(path, text).map_err(|error| PackageWorkflowError::Io(path.to_path_buf(), error))
}

#[derive(Debug, Error)]
/// Why a package could not be planned or written.
pub enum PackageWorkflowError {
    /// The foreign recipe could not be read or understood.
    #[error("foreign package parse: {0}")]
    Foreign(String),
    /// The source easyconfig could not be resolved into a plan.
    #[error("EasyBuild package adapter: {0}")]
    EasyBuild(String),
    /// A configuration layer was invalid or could not be applied.
    #[error("package config: {0}")]
    Config(String),
    /// The planned SBOM could not be produced.
    #[error("package SBOM: {0}")]
    Sbom(String),
    /// No robot tree was given. Solving against nothing would produce a
    /// bundle whose dependencies silently resolve to nothing.
    #[error("at least one EasyBuild robot root is required")]
    NoEasyconfigRoots,
    /// The recipe declares nothing to download, so there is nothing to build.
    #[error("foreign package plan has no source artifacts")]
    NoSourceArtifacts,
    /// Strict patch mode: a patch's applicability to the new version could
    /// not be decided from tree evidence.
    #[error("undecided patches after version bump: {0}")]
    UndecidedPatches(String),
    /// An operator patch drop names a patch the recipe does not list, so the
    /// decision it records would describe nothing.
    #[error("--drop-patch names patches the recipe does not list: {0}")]
    UnknownPatchDrop(String),
    /// The number of positional checksums does not match the artifact count.
    #[error(
        "source checksum override count mismatch: expected {expected} positional SHA-256 values, got {actual}"
    )]
    SourceChecksumCount {
        /// Source artifacts the plan carries.
        expected: usize,
        /// Checksums supplied.
        actual: usize,
    },
    /// A source checksum is not a SHA-256 hex digest.
    #[error("source checksum {index} must be exactly 64 hexadecimal characters, got {checksum:?}")]
    InvalidSourceChecksum {
        /// Position of the offending value.
        index: usize,
        /// The value as given.
        checksum: String,
    },
    /// Some source artifacts have no checksum, so the recipe would download
    /// unverified bytes.
    #[error(
        "source checksum required for artifact positions {0:?}; repeat --source-checksum once per source artifact"
    )]
    MissingSourceChecksums(
        /// Artifact positions still without a checksum.
        Vec<usize>,
    ),
    /// Some patches have no checksum.
    #[error("patch checksum required for artifacts {0:?}")]
    MissingPatchChecksums(
        /// Patch filenames still without a checksum.
        Vec<String>,
    ),
    /// A patch checksum is not a SHA-256 hex digest.
    #[error(
        "patch checksum for {filename} must be exactly 64 hexadecimal characters, got {checksum:?}"
    )]
    InvalidPatchChecksum {
        /// Patch the value belongs to.
        filename: String,
        /// The value as given.
        checksum: String,
    },
    /// A patch is declared but names no file to copy.
    #[error("patch {0} has no source asset")]
    MissingPatchSource(
        /// Patch that names no file to read.
        String,
    ),
    /// A patch file could not be read.
    #[error("read patch source {0}: {1}")]
    PatchIo(
        /// Patch file that could not be read.
        PathBuf,
        /// Underlying error.
        std::io::Error,
    ),
    /// A patch on disk does not hash to what the plan declared.
    #[error("patch checksum mismatch for {filename}: expected {expected}, got {actual}")]
    PatchChecksumMismatch {
        /// Patch whose bytes disagree with the declared checksum.
        filename: String,
        /// Checksum the plan declared.
        expected: String,
        /// Checksum of the bytes on disk.
        actual: String,
    },
    /// An easyblock checksum is missing or not a SHA-256 hex digest.
    #[error(
        "easyblock checksum for {filename} must be exactly 64 hexadecimal characters, got {checksum:?}"
    )]
    InvalidEasyblockChecksum {
        /// Module the value belongs to.
        filename: String,
        /// The value as given.
        checksum: String,
    },
    /// An easyblock module could not be read.
    #[error("read easyblock source {0}: {1}")]
    EasyblockIo(
        /// Module that could not be read.
        PathBuf,
        /// Underlying error.
        std::io::Error,
    ),
    /// An easyblock on disk does not hash to what the plan declared.
    #[error("easyblock checksum mismatch for {filename}: expected {expected}, got {actual}")]
    EasyblockChecksumMismatch {
        /// Module whose bytes disagree with the declared checksum.
        filename: String,
        /// Checksum the plan declared.
        expected: String,
        /// Checksum of the bytes on disk.
        actual: String,
    },
    /// An easyblock module is not valid Python, so EasyBuild could not import it.
    #[error("easyblock {filename} does not parse: {message}")]
    EasyblockParse {
        /// Module that failed to parse.
        filename: String,
        /// Parser message.
        message: String,
    },
    /// An easyblock module defines no class for EasyBuild to find.
    #[error("easyblock {0} defines no class")]
    EasyblockDefinesNoClass(
        /// Module without a top-level class.
        String,
    ),
    /// No shipped module defines the class the recipe resolves to.
    #[error(
        "the recipe resolves to easyblock class {wanted}, which none of the shipped easyblocks defines (they define {defined:?})"
    )]
    UnusedEasyblocks {
        /// Class the recipe names, or EasyBuild derives from the software name.
        wanted: String,
        /// Classes the shipped modules define.
        defined: Vec<String>,
    },
    /// A robot tree could not be parsed.
    #[error("EasyBuild robot parse: {0}")]
    Robot(String),
    /// No dependency selection satisfies a profile.
    #[error("package profile solve: {0}")]
    Solve(String),
    /// The foreign root is a compiled scientific package the robot does
    /// not ship. A `PythonBundle` pip overlay is the wrong install.
    #[error(
        "{name} {version} is a compiled scientific package that the stack builds against its own \
         compiler, BLAS and MPI, and the robot has no module or bundle providing it here. A pip \
         wheel would shadow that; do not overlay it with PythonBundle"
    )]
    RefusePipOverlay {
        /// Package that must come from the scientific stack.
        name: String,
        /// Version the foreign source asked for.
        version: String,
    },
    /// A leftover PyPI dependency is not in the robot and has no exact
    /// version, so it cannot become an `exts_list` entry.
    #[error(
        "{name} is not in the robot, and {requirement:?} names no version to install as an \
         extension. Give the ecosystem index with --package-index, or pin the dependency"
    )]
    OverlayExtraNeedsVersion {
        /// Missing leftover package.
        name: String,
        /// Constraint that could not be lowered to a version.
        requirement: String,
    },
    /// The easyconfig could not be rendered.
    #[error("EasyBuild recipe emission: {0}")]
    Emit(String),
    /// An easyblock skeleton could not be rendered or placed.
    #[error("easyblock skeleton: {0}")]
    EasyblockSkeleton(String),
    /// A bundle file could not be written.
    #[error("write {0}: {1}")]
    Io(
        /// Path being written.
        PathBuf,
        /// Underlying error.
        std::io::Error,
    ),
    /// A bundle file could not be serialized.
    #[error("serialize {0}: {1}")]
    Json(
        /// Path being serialized.
        PathBuf,
        /// Underlying error.
        serde_json::Error,
    ),
    /// A name that reaches the filesystem could escape the bundle root.
    #[error("unsafe {kind} path segment {value:?}: {reason}")]
    UnsafePathSegment {
        /// What the segment names, e.g. package or profile.
        kind: String,
        /// The segment as given.
        value: String,
        /// Why it was refused.
        reason: String,
    },
    /// Two packages claim the same overlay destination.
    #[error("easyconfig overlay collision at {path}: {reason}")]
    OverlayCollision {
        /// Overlay destination two packages both claim.
        path: String,
        /// What already claimed it.
        reason: String,
    },
    /// A resolved overlay path lies outside the bundle root.
    #[error("overlay path {path} is outside recipe bundle root {root}")]
    OverlayPathOutsideBundle {
        /// Destination that escaped the root.
        path: PathBuf,
        /// Root it had to stay within.
        root: PathBuf,
    },
}

fn merge_foreign_inspect_deps(
    plan: &mut PackagePlan,
    request: &BumpPackageRequest,
) -> Result<(), PackageWorkflowError> {
    let mut sources = request.foreign_sources.clone();
    if sources.is_empty() {
        if let Some(found) = find_foreign_package_py(&request.easyconfig_roots, &plan.package.name)
        {
            sources.push(found);
        }
    }
    for foreign in sources {
        let (foreign_plan, _) = inspect_new_package(&foreign, None, &request.toolchain, &[])?;
        for (index, dependency) in foreign_plan.dependencies.into_iter().enumerate() {
            let Some((name, eb_name)) = easybuild_name_from_foreign(&dependency.name) else {
                continue;
            };
            if plan.dependencies.iter().any(|existing| {
                let existing_name = existing
                    .eb_name
                    .as_deref()
                    .unwrap_or(existing.name.as_str());
                existing_name.eq_ignore_ascii_case(eb_name.as_deref().unwrap_or(&name))
                    || existing.name.eq_ignore_ascii_case(&dependency.name)
                    || existing.name.eq_ignore_ascii_case(&name)
            }) {
                continue;
            }
            let foreign_name = dependency.name.clone();
            let residual_name = eb_name.clone().unwrap_or_else(|| name.clone());
            plan.dependencies.push(DependencyIntent {
                id: format!("foreign-inspect:{index}:{residual_name}"),
                name,
                eb_name,
                constraint: dependency.constraint,
                toolchain: None,
                versionsuffix: None,
                roles: dependency.roles,
                condition: dependency.condition,
                virtual_capability: None,
                solver_excluded: false,
                provenance: dependency.provenance,
            });
            plan.residuals.push(Residual {
                id: format!("foreign-inspect-added-dep:{residual_name}"),
                stage: ResidualStage::Resolve,
                category: "foreign-inspect-added-dep".into(),
                severity: ResidualSeverity::Mechanical,
                summary: format!(
                    "{residual_name} came from package inspect of {}",
                    foreign.display()
                ),
                evidence: Some(foreign_name),
                provenance: None,
            });
        }
    }
    crate::package_config::apply_package_dependency_policy(plan, &request.package_layers);
    Ok(())
}

fn easybuild_name_from_foreign(name: &str) -> Option<(String, Option<String>)> {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "mpi"
            | "openmpi"
            | "mpich"
            | "gcc"
            | "llvm"
            | "cuda"
            | "hip"
            | "fftw"
            | "fftw3"
            | "blas"
            | "lapack"
            | "openblas"
            | "mkl"
            | "zlib"
            | "hwloc"
    ) {
        return None;
    }
    let stripped = lower.strip_prefix("py-").unwrap_or(lower.as_str());
    let mapped = match stripped {
        "python" => Some("Python"),
        "cmake" => Some("CMake"),
        "pybind11" => Some("pybind11"),
        "mpi4py" => Some("mpi4py"),
        "networkx" => Some("networkx"),
        _ => None,
    };
    match mapped {
        Some(mapped) => Some((mapped.to_string(), Some(mapped.to_string()))),
        None => Some((name.to_string(), None)),
    }
}

/// `package.py` beside a robot copy. Named slug first, then Spack
/// `py-{slug}` / `packages/` layout, then the underscore fallback.
fn find_foreign_package_py(roots: &[PathBuf], name: &str) -> Option<PathBuf> {
    let slug = name.to_ascii_lowercase();
    let rels = [
        format!("{slug}/package.py"),
        format!("packages/{slug}/package.py"),
        format!("packages/py-{slug}/package.py"),
        format!("py-{slug}/package.py"),
        format!("spack/packages/{slug}/package.py"),
        format!("spack/packages/py-{slug}/package.py"),
        format!("py_{slug}/package.py"),
        format!("spack/py_{slug}/package.py"),
        format!("spack/{slug}/package.py"),
    ];
    for root in roots {
        for rel in &rels {
            let direct = root.join(rel);
            if direct.is_file() {
                return Some(direct);
            }
            if let Some(parent) = root.parent() {
                let beside = parent.join(rel);
                if beside.is_file() {
                    return Some(beside);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod retarget_tests {
    use super::is_generation_retarget;
    use crate::domain::Toolchain;

    fn tc(name: &str, version: &str) -> Toolchain {
        Toolchain {
            name: name.into(),
            version: version.into(),
        }
    }

    #[test]
    fn system_to_system_is_one_generation_however_it_is_spelled() {
        assert!(!is_generation_retarget(
            &tc("system", "system"),
            &tc("system", "")
        ));
        assert!(!is_generation_retarget(
            &tc("SYSTEM", ""),
            &tc("system", "system")
        ));
        assert!(is_generation_retarget(
            &tc("system", "system"),
            &tc("GCCcore", "15.2.0")
        ));
        assert!(is_generation_retarget(
            &tc("GCCcore", "14.3.0"),
            &tc("GCCcore", "15.2.0")
        ));
    }
}

#[cfg(test)]
mod portable_path_tests {
    use super::portable_easyconfig_path;

    #[test]
    fn lock_paths_drop_the_checkout_prefix_and_keep_a_standard_robot_suffix() {
        assert_eq!(
            portable_easyconfig_path(
                "tests/repro_fixtures/universe_foss_2024a/CMake-3.29.3-GCCcore-13.3.0.eb"
            ),
            "CMake-3.29.3-GCCcore-13.3.0.eb"
        );
        assert_eq!(
            portable_easyconfig_path(
                "/work/easybuild/easyconfigs/h/HDF5/HDF5-1.14.3-foss-2024a.eb"
            ),
            "easybuild/easyconfigs/h/HDF5/HDF5-1.14.3-foss-2024a.eb"
        );
        assert_eq!(
            portable_easyconfig_path(
                "vendor/easybuild/easyconfigs/h/HDF5/HDF5-1.14.3-foss-2024a.eb"
            ),
            "easybuild/easyconfigs/h/HDF5/HDF5-1.14.3-foss-2024a.eb"
        );
        assert_eq!(
            portable_easyconfig_path("/tmp/overlay/Lib-1.0.eb"),
            "Lib-1.0.eb"
        );
        assert_eq!(
            portable_easyconfig_path("/opt/robot/SciPy-bundle.eb#ext:numpy"),
            "SciPy-bundle.eb#ext:numpy"
        );
        assert_eq!(portable_easyconfig_path(""), "");
    }
}

#[cfg(test)]
mod residual_text_tests {
    use super::{
        add_gcccore_binutils, drop_unavailable_build_requirements, inspect_new_package,
        note_inferred_moduleclass, ForeignFormat,
    };
    use crate::domain::Toolchain;
    use std::path::Path;

    #[test]
    fn residual_summaries_read_as_one_sentence() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/foreign_ingest/pypi_bs4/pypi.json");
        let toolchain = Toolchain {
            name: "GCCcore".into(),
            version: "15.2.0".into(),
        };
        let (mut plan, _) =
            inspect_new_package(&source, Some(ForeignFormat::Pypi), &toolchain, &[])
                .expect("inspect the PyPI fixture");
        plan.residuals.clear();
        note_inferred_moduleclass(&mut plan);
        add_gcccore_binutils(&mut plan);
        drop_unavailable_build_requirements(&mut plan, &[]);
        let summaries: Vec<&str> = plan
            .residuals
            .iter()
            .map(|residual| residual.summary.as_str())
            .collect();
        assert_eq!(
            summaries,
            [
                "moduleclass tools is inferred from the package's own classifiers; \
                 this tree carries no other recipe for beautifulsoup4 to take it from",
                "binutils is a stated build requirement and this tree carries no module \
                 for it, so the recipe does not name it",
            ]
        );
    }
}
