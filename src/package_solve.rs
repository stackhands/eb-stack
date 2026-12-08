//! Resolvo-backed lock generation for a materialized package profile.

use crate::domain::{Candidate, DepReq, Policy, Toolchain};
use crate::hierarchy::{
    filter_candidates_in_hierarchy, hierarchy_for_with_tree, is_system_toolchain,
    name_outside_hierarchy, toolchains_match, ToolchainHierarchy,
};
use crate::package::{
    materialize_profile, DependencyRole, LockedDependency, PackagePlan, ProfileEnvironment,
    ProfileLock, StackPolicy, PROFILE_LOCK_SCHEMA_VERSION,
};
use crate::provides::{expand_extension_provides, resolve_extension_provider};
use crate::resolvo_provider::{
    solve_curated_with_stack_policy_timeout, StackPolicySolveError, SOLVER_TIMEOUT_REASON,
};
use crate::version::matches_req;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
/// Why a profile's dependencies could not be selected.
pub enum ProfileSolveError {
    #[error("profile materialization: {0}")]
    /// The profile's conditions could not be resolved.
    Materialize(String),
    #[error("profile dependency solve: {0}")]
    /// No selection satisfies the profile.
    Resolve(String),
    #[error("Resolvo did not select direct dependency {0}")]
    /// A required dependency has no selection in the result.
    MissingSelection(String),
    #[error("{SOLVER_TIMEOUT_REASON} after {timeout_ms}ms")]
    /// The solver exceeded its configured wall-clock timeout before producing a lock.
    Timeout {
        /// Configured timeout budget in milliseconds.
        timeout_ms: u64,
    },
}

/// A direct profile dependency with no compatible candidate in the universe.
///
/// Detected by inspecting the admitted candidate set — never by parsing
/// Resolvo or solver error text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsatisfiedDirectDependency {
    /// Dependency name.
    pub name: String,
    /// Version requirement it must satisfy.
    pub version_req: String,
    /// Versionsuffix the dependency names, when it names one.
    pub versionsuffix: Option<String>,
    /// True for a build-time-only dependency.
    pub build: bool,
}

impl UnsatisfiedDirectDependency {
    /// True when this hole is the same package, version requirement, and suffix
    /// as `dependency`. Overlay identity is what the solver remaps (`poetry-core`
    /// to `poetry`); a raw spelling compare would miss that hole. A name-only
    /// match would drop every Python intent because one of them is missing.
    pub fn matches_intent(&self, dependency: &crate::package::DependencyIntent) -> bool {
        let identity = dependency
            .eb_name
            .as_deref()
            .unwrap_or(dependency.name.as_str());
        crate::provides::overlay_package_identity(identity)
            == crate::provides::overlay_package_identity(&self.name)
            && normalize_requirement(dependency.constraint.as_deref()) == self.version_req
            && dependency.versionsuffix.as_deref().unwrap_or("")
                == self.versionsuffix.as_deref().unwrap_or("")
    }

    /// True when `versionsuffix` is compatible with this hole: `None` on the
    /// hole means any suffix, `Some("")` only the unsuffixed module.
    pub fn matches_versionsuffix(&self, versionsuffix: Option<&str>) -> bool {
        self.versionsuffix
            .as_deref()
            .is_none_or(|wanted| wanted == versionsuffix.unwrap_or(""))
    }
}

/// List direct dependencies that have no compatible candidate after hierarchy
/// admission and stack-pin closure expansion.
pub fn unsatisfied_direct_dependencies(
    plan: &PackagePlan,
    profile_name: &str,
    environment: &ProfileEnvironment,
    candidates: &[Candidate],
    stack_policy: &StackPolicy,
) -> Result<Vec<UnsatisfiedDirectDependency>, ProfileSolveError> {
    unsatisfied_direct_dependencies_with_hierarchy(
        plan,
        profile_name,
        environment,
        candidates,
        stack_policy,
        None,
    )
}

/// Like [`unsatisfied_direct_dependencies`], with an optional hierarchy fixture.
pub fn unsatisfied_direct_dependencies_with_hierarchy(
    plan: &PackagePlan,
    profile_name: &str,
    environment: &ProfileEnvironment,
    candidates: &[Candidate],
    stack_policy: &StackPolicy,
    hierarchy_fixture: Option<&Path>,
) -> Result<Vec<UnsatisfiedDirectDependency>, ProfileSolveError> {
    let materialized = materialize_profile(plan, profile_name, environment)
        .map_err(|error| ProfileSolveError::Materialize(error.to_string()))?;
    let hierarchy = hierarchy_for_with_tree(&plan.build.toolchain, hierarchy_fixture, candidates)
        .map_err(|error| ProfileSolveError::Resolve(error.to_string()))?;
    let mut admitted = filter_candidates_in_hierarchy(candidates, &hierarchy);
    admit_stack_pin_closures(candidates, &mut admitted, stack_policy);
    admit_named_dependency_toolchains(candidates, &mut admitted, &materialized.dependencies);
    admitted = expand_extension_provides(&admitted);

    let mut holes = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let target_is_system = is_system_toolchain(&plan.build.toolchain);
    // A SYSTEM recipe stands in for a generation dependency only when the
    // same name also exists at a compiler level. Java and CUDA do not.
    let leveled_names = admitted
        .iter()
        .filter(|candidate| !is_system_toolchain(&candidate.toolchain))
        .map(|candidate| candidate.name.as_str())
        .collect::<HashSet<_>>();
    for dependency in &materialized.dependencies {
        if dependency.solver_excluded || dependency.virtual_capability.is_some() {
            continue;
        }
        let name = dependency
            .eb_name
            .clone()
            .unwrap_or_else(|| match_robot_name(&dependency.name, candidates));
        let build_only = !dependency.roles.is_empty()
            && dependency
                .roles
                .iter()
                .all(|role| matches!(role, DependencyRole::Build | DependencyRole::Test));
        let version_req = normalize_requirement(dependency.constraint.as_deref());
        if !seen.insert(format!(
            "{name}|{version_req}|{}",
            dependency.versionsuffix.as_deref().unwrap_or("")
        )) {
            continue;
        }
        let has_compatible = admitted.iter().any(|candidate| {
            package_identities_match(&candidate.name, &name)
                && candidate_matches_any_spelling(candidate, &version_req)
                && dependency
                    .versionsuffix
                    .as_deref()
                    .is_none_or(|wanted| wanted == candidate.versionsuffix.as_deref().unwrap_or(""))
                && dependency
                    .toolchain
                    .as_ref()
                    .is_none_or(|toolchain| toolchains_match(&candidate.toolchain, toolchain))
                && !system_bootstrap_stands_in(
                    target_is_system,
                    dependency.toolchain.as_ref(),
                    &candidate.toolchain,
                    leveled_names.contains(candidate.name.as_str()),
                )
        });
        if !has_compatible {
            holes.push(UnsatisfiedDirectDependency {
                name,
                version_req,
                versionsuffix: dependency.versionsuffix.clone(),
                build: build_only,
            });
        }
    }
    Ok(holes)
}

/// Whether `candidate` is a SYSTEM bootstrap recipe standing in for a
/// dependency that asked for a version in the target generation.
///
/// EasyBuild's `robot_find_subtoolchain_for_dep` (framework 5.4.1) walks the
/// hierarchy and keeps the first easyconfig. `get_toolchain_hierarchy`
/// includes SYSTEM only when `add_system_to_minimal_toolchains` is enabled
/// (`easyconfig.py`); that option defaults to false (`config.py`). A GCCcore
/// CMake therefore stands in for the SYSTEM bootstrap of the same name. A
/// name with no candidate above SYSTEM is not a bootstrap stand-in: Java and
/// CUDA are published only there. A dependency that names the SYSTEM constant
/// (`{'name': 'system', 'version': 'system'}`, or `True`) is asking for that
/// recipe. One that omits a toolchain inherits the parent toolchain instead
/// (`_parse_dependency`), so the emitted tuple has to name SYSTEM.
fn system_bootstrap_stands_in(
    target_is_system: bool,
    dependency_toolchain: Option<&Toolchain>,
    candidate_toolchain: &Toolchain,
    name_also_at_compiler_level: bool,
) -> bool {
    !target_is_system
        && is_system_toolchain(candidate_toolchain)
        && dependency_toolchain.is_none_or(|toolchain| !is_system_toolchain(toolchain))
        && name_also_at_compiler_level
}

fn package_identities_match(left: &str, right: &str) -> bool {
    normalize_package_identity(left) == normalize_package_identity(right)
}

/// Select dependencies for one profile against a candidate set.
pub fn solve_package_profile(
    plan: &PackagePlan,
    profile_name: &str,
    environment: &ProfileEnvironment,
    candidates: &[Candidate],
    stack_policy: &StackPolicy,
) -> Result<ProfileLock, ProfileSolveError> {
    solve_package_profile_with_hierarchy(
        plan,
        profile_name,
        environment,
        candidates,
        stack_policy,
        None,
    )
}

/// As [`solve_package_profile`], resolving against a toolchain hierarchy so
/// a dependency may be taken from a subtoolchain.
pub fn solve_package_profile_with_hierarchy(
    plan: &PackagePlan,
    profile_name: &str,
    environment: &ProfileEnvironment,
    candidates: &[Candidate],
    stack_policy: &StackPolicy,
    hierarchy_fixture: Option<&Path>,
) -> Result<ProfileLock, ProfileSolveError> {
    solve_package_profile_with_hierarchy_timeout(
        plan,
        profile_name,
        environment,
        candidates,
        stack_policy,
        hierarchy_fixture,
        None,
    )
}

/// As [`solve_package_profile_with_hierarchy`], cancelling Resolvo with
/// [`ProfileSolveError::Timeout`] if `timeout` elapses before a lock is found.
pub fn solve_package_profile_with_hierarchy_timeout(
    plan: &PackagePlan,
    profile_name: &str,
    environment: &ProfileEnvironment,
    candidates: &[Candidate],
    stack_policy: &StackPolicy,
    hierarchy_fixture: Option<&Path>,
    timeout: Option<Duration>,
) -> Result<ProfileLock, ProfileSolveError> {
    let materialized = materialize_profile(plan, profile_name, environment)
        .map_err(|error| ProfileSolveError::Materialize(error.to_string()))?;
    let synthetic_name = format!("__package_profile__{}__{}", plan.package.name, profile_name);
    let mut direct_roles: BTreeMap<String, bool> = BTreeMap::new();
    let mut system_requested_names = HashSet::new();
    let mut runtime_dependencies = Vec::new();
    let mut build_dependencies = Vec::new();
    for dependency in &materialized.dependencies {
        if dependency.solver_excluded || dependency.virtual_capability.is_some() {
            continue;
        }
        let name = dependency
            .eb_name
            .clone()
            .unwrap_or_else(|| match_robot_name(&dependency.name, candidates));
        let build_only = !dependency.roles.is_empty()
            && dependency
                .roles
                .iter()
                .all(|role| matches!(role, DependencyRole::Build | DependencyRole::Test));
        direct_roles
            .entry(name.clone())
            .and_modify(|existing| *existing &= build_only)
            .or_insert(build_only);
        if dependency
            .toolchain
            .as_ref()
            .is_some_and(is_system_toolchain)
        {
            system_requested_names.insert(name.clone());
        }
        let requirement = DepReq {
            name: name.clone(),
            version_req: normalize_requirement(dependency.constraint.as_deref()),
            versionsuffix: dependency.versionsuffix.clone(),
            toolchain: dependency.toolchain.clone(),
        };
        if build_only {
            build_dependencies.push(requirement);
        } else {
            runtime_dependencies.push(requirement);
        }
    }

    let hierarchy = hierarchy_for_with_tree(&plan.build.toolchain, hierarchy_fixture, candidates)
        .map_err(|error| ProfileSolveError::Resolve(error.to_string()))?;
    let mut original_candidates = filter_candidates_in_hierarchy(candidates, &hierarchy);
    admit_stack_pin_closures(candidates, &mut original_candidates, stack_policy);
    admit_named_dependency_toolchains(
        candidates,
        &mut original_candidates,
        &materialized.dependencies,
    );
    original_candidates = expand_extension_provides(&original_candidates);
    // A recipe does not compete with itself. A bundle's own `exts_list` holds
    // packages it installs, and expanding those into provides puts them beside
    // the modules the same recipe depends on: a CUDA wheel bundle carries
    // `nvidia-nccl-cu12` as an extension and depends on the `NCCL` module, and
    // reading its own extension as a second NCCL makes the recipe conflict
    // with itself.
    let own = plan.package.name.clone();
    original_candidates.retain(|candidate| {
        !candidate.is_extension_provide()
            || candidate
                .extension_parent_name()
                .is_none_or(|parent| parent != own)
    });
    // A dependency written without a toolchain inherits the parent toolchain
    // (`_parse_dependency` in framework 5.4.1). The subtoolchain search
    // includes SYSTEM only when `add_system_to_minimal_toolchains` is
    // enabled, and that option defaults to false, so the SYSTEM build is the
    // bootstrap recipe (CMake 3.18.4, pkgconf 1.8.0) only when the same name
    // also exists at a compiler level. Java and CUDA are published only at
    // SYSTEM. The plan can lock that candidate; the emitted tuple has to
    // name SYSTEM, or EasyBuild looks for a build with this recipe's
    // toolchain. A dependency that names SYSTEM still sees the bootstrap
    // build: GCCcore 14.2.0 is built at SYSTEM and needs the SYSTEM M4. A
    // package that is itself built at SYSTEM has no other level to take its
    // tools from.
    let target_is_system = is_system_toolchain(&plan.build.toolchain);
    let leveled_names = original_candidates
        .iter()
        .filter(|candidate| !is_system_toolchain(&candidate.toolchain))
        .map(|candidate| candidate.name.clone())
        .collect::<HashSet<_>>();
    original_candidates.retain(|candidate| {
        target_is_system
            || !is_system_toolchain(&candidate.toolchain)
            || system_requested_names.contains(&candidate.name)
            || !leveled_names.contains(&candidate.name)
    });
    let mut universe = original_candidates.clone();
    for candidate in &mut universe {
        // Existing robot recipes are already-built modules. Overlay planning
        // only needs their identity (a language runtime, a bundle, …). Their own
        // dependency trees — including filter-deps such as binutils — are not
        // rebuilt and must not make the candidate uninstallable.
        // The synthetic profile candidate below retains its direct
        // requirements because those are what the new recipe will declare.
        candidate.builddependencies.clear();
        if !candidate.is_extension_provide() {
            // Everything the root does not itself ask for goes: those are the
            // module's own already-satisfied internals. What the root asks for
            // stays, because two requirements on one package are a real
            // conflict and dropping the module's side would let an
            // unsatisfiable solve pass as a plan.
            candidate
                .dependencies
                .retain(|dependency| direct_roles.contains_key(&dependency.name));
        }
    }
    scope_cross_generation_pin_closures(&mut universe, stack_policy, &hierarchy);
    // A stated versionsuffix holds wherever a build the solve can take
    // carries it: `-mpi` is not traded for `-serial`. Across a generation it
    // may name a version that moved instead, and `-CUDA-12.9.1` then takes
    // the `-CUDA-13.3.0` build when the target carries only that one.
    for requirement in runtime_dependencies
        .iter_mut()
        .chain(build_dependencies.iter_mut())
    {
        let carried = requirement.versionsuffix.as_deref().is_some_and(|wanted| {
            universe.iter().any(|candidate| {
                package_identities_match(&candidate.name, &requirement.name)
                    && candidate.versionsuffix.as_deref().unwrap_or("") == wanted
                    && candidate_matches_any_spelling(candidate, &requirement.version_req)
                    && requirement
                        .toolchain
                        .as_ref()
                        .is_none_or(|toolchain| toolchains_match(&candidate.toolchain, toolchain))
            })
        });
        if !carried {
            requirement.versionsuffix = None;
        }
    }
    universe.push(Candidate {
        easyblock: None,
        name: synthetic_name.clone(),
        version: plan.package.version.clone(),
        toolchain: plan.build.toolchain.clone(),
        versionsuffix: (!materialized.versionsuffix.is_empty())
            .then_some(materialized.versionsuffix.clone()),
        versionprefix: None,
        easyconfig_path: format!("__package_profile__/{profile_name}.eb"),
        dependencies: runtime_dependencies,
        builddependencies: build_dependencies,
        exts_list: Vec::new(),
        moduleclass: None,
    });
    let policy = Policy {
        prefer_installed: false,
        toolchain: plan.build.toolchain.clone(),
        roots: vec![synthetic_name.clone()],
        root_priority: None,
        pins: Vec::new(),
        forbid: Vec::new(),
        objective: "prefer_newer".into(),
        require_upgrade: Vec::new(),
        criteria: Vec::new(),
    };
    if let Some(message) =
        stack_policy_name_outside_hierarchy(stack_policy, &universe, candidates, &hierarchy)
    {
        return Err(ProfileSolveError::Resolve(message));
    }
    let result =
        solve_curated_with_stack_policy_timeout(&universe, &policy, None, stack_policy, timeout)
            .map_err(|error| match error {
                StackPolicySolveError::Unsatisfiable(message) => {
                    ProfileSolveError::Resolve(message)
                }
                StackPolicySolveError::Timeout { timeout_ms } => {
                    ProfileSolveError::Timeout { timeout_ms }
                }
            })?;

    let mut dependencies: Vec<LockedDependency> = Vec::new();
    let mut seen_providers = HashSet::new();
    for (name, build) in direct_roles {
        let selected = result
            .selected
            .iter()
            .find(|candidate| candidate.name == name)
            .ok_or_else(|| ProfileSolveError::MissingSelection(name.clone()))?;
        let selected = original_candidates
            .iter()
            .find(|candidate| candidate.easyconfig_path == selected.easyconfig_path)
            .unwrap_or(selected);
        let provider = resolve_extension_provider(selected, &result.selected);
        let provider = original_candidates
            .iter()
            .find(|candidate| candidate.easyconfig_path == provider.easyconfig_path)
            .unwrap_or(provider);
        if !seen_providers.insert(provider.name.clone()) {
            // BTreeMap order is not role order. A build-only extra that
            // sorts first would otherwise lock the parent as build-only and
            // drop a later runtime extra that collapsed to the same bundle.
            if !build {
                if let Some(existing) = dependencies
                    .iter_mut()
                    .find(|dependency| dependency.name == provider.name)
                {
                    existing.build = false;
                }
            }
            continue;
        }
        dependencies.push(LockedDependency {
            name: provider.name.clone(),
            version: provider.version.clone(),
            versionsuffix: provider.versionsuffix.clone(),
            toolchain: provider.toolchain.clone(),
            easyconfig_path: provider.easyconfig_path.clone(),
            build,
        });
    }

    Ok(ProfileLock {
        schema_version: PROFILE_LOCK_SCHEMA_VERSION,
        package: plan.package.name.clone(),
        version: plan.package.version.clone(),
        profile: profile_name.to_string(),
        toolchain: plan.build.toolchain.clone(),
        versionsuffix: materialized.versionsuffix,
        dependencies,
        pin_outcomes: result.pin_outcomes,
        exclusions: result.exclusions,
        solver: "resolvo".into(),
    })
}

/// Outcome of solving a package plan against one product toolchain variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VariantSolvabilityStatus {
    /// Every dependency resolved cleanly and produced a lock.
    Solvable,
    /// At least one dependency could not be satisfied for this variant.
    Unsat,
    /// The solver exceeded its configured timeout budget; no lock was written.
    SolverTimeout,
}

/// Solvability verdict for one toolchain variant in a multi-variant check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantSolvability {
    /// Human-readable variant label (e.g. `foss-2025a`, `foss-2026.1`).
    pub variant: String,
    /// Toolchain targeted by this variant.
    pub toolchain: Toolchain,
    /// Resolution verdict for this variant.
    pub status: VariantSolvabilityStatus,
    /// True only when this variant solved cleanly with a lock.
    pub pr_ready: bool,
    /// Produced dependency lock when [`Self::status`] is
    /// [`VariantSolvabilityStatus::Solvable`]; always `None` on unsat or timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<ProfileLock>,
    /// Direct missing dependencies identified for an unsatisfiable variant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holes: Vec<UnsatisfiedDirectDependency>,
    /// Failure or cancellation diagnostic when not solvable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Combined solvability gate across every product toolchain variant of a plan.
///
/// A bump is PR-ready only when every declared product variant solves cleanly
/// (logical AND across variants). One unsatisfiable or timed-out variant keeps
/// [`Self::pr_ready`] false and records the offending variant and its holes in
/// [`Self::solvable_by_variant`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiVariantSolvability {
    /// Package name checked.
    pub package: String,
    /// Package version checked.
    pub version: String,
    /// Profile name checked.
    pub profile: String,
    /// True only when at least one variant was checked and every variant solved.
    pub pr_ready: bool,
    /// Per-variant solvability outcome, keyed by variant label.
    pub solvable_by_variant: BTreeMap<String, VariantSolvability>,
}

/// Inputs for solving one product toolchain variant of a [`PackagePlan`].
pub struct VariantSolveTarget<'a> {
    /// Variant label recorded in [`MultiVariantSolvability::solvable_by_variant`].
    pub variant: String,
    /// Target toolchain applied to the plan for this variant.
    pub toolchain: Toolchain,
    /// Profile environment evaluated when materializing the profile.
    pub environment: &'a ProfileEnvironment,
    /// Candidate easyconfig universe for this variant.
    pub candidates: &'a [Candidate],
    /// Site stack policy governing this variant.
    pub stack_policy: &'a StackPolicy,
    /// Optional explicit toolchain hierarchy fixture for this variant.
    pub hierarchy_fixture: Option<&'a Path>,
}

/// Verify that `plan` is solvable across every variant in `targets`.
///
/// Every target is evaluated independently so a failure on one variant does not
/// hide holes on another. A solver timeout records
/// [`VariantSolvabilityStatus::SolverTimeout`] with `lock: None` and keeps
/// [`MultiVariantSolvability::pr_ready`] false.
pub fn check_plan_solvable_across_variants(
    plan: &PackagePlan,
    profile_name: &str,
    targets: &[VariantSolveTarget<'_>],
    timeout: Option<Duration>,
) -> MultiVariantSolvability {
    let mut solvable_by_variant = BTreeMap::new();
    for target in targets {
        let mut variant_plan = plan.clone();
        variant_plan.build.toolchain = target.toolchain.clone();
        let entry = match solve_package_profile_with_hierarchy_timeout(
            &variant_plan,
            profile_name,
            target.environment,
            target.candidates,
            target.stack_policy,
            target.hierarchy_fixture,
            timeout,
        ) {
            Ok(lock) => VariantSolvability {
                variant: target.variant.clone(),
                toolchain: target.toolchain.clone(),
                status: VariantSolvabilityStatus::Solvable,
                pr_ready: true,
                lock: Some(lock),
                holes: Vec::new(),
                reason: None,
            },
            Err(ProfileSolveError::Timeout { timeout_ms }) => VariantSolvability {
                variant: target.variant.clone(),
                toolchain: target.toolchain.clone(),
                status: VariantSolvabilityStatus::SolverTimeout,
                pr_ready: false,
                lock: None,
                holes: Vec::new(),
                reason: Some(format!("{SOLVER_TIMEOUT_REASON} after {timeout_ms}ms")),
            },
            Err(error) => {
                let holes = unsatisfied_direct_dependencies_with_hierarchy(
                    &variant_plan,
                    profile_name,
                    target.environment,
                    target.candidates,
                    target.stack_policy,
                    target.hierarchy_fixture,
                )
                .unwrap_or_default();
                VariantSolvability {
                    variant: target.variant.clone(),
                    toolchain: target.toolchain.clone(),
                    status: VariantSolvabilityStatus::Unsat,
                    pr_ready: false,
                    lock: None,
                    holes,
                    reason: Some(error.to_string()),
                }
            }
        };
        solvable_by_variant.insert(target.variant.clone(), entry);
    }
    let pr_ready = !solvable_by_variant.is_empty()
        && solvable_by_variant.values().all(|entry| {
            entry.status == VariantSolvabilityStatus::Solvable && entry.lock.is_some()
        });
    MultiVariantSolvability {
        package: plan.package.name.clone(),
        version: plan.package.version.clone(),
        profile: profile_name.to_string(),
        pr_ready,
        solvable_by_variant,
    }
}

fn match_robot_name(foreign_name: &str, candidates: &[Candidate]) -> String {
    let identity = normalize_package_identity(foreign_name);
    let mut names = candidates
        .iter()
        .filter(|candidate| normalize_package_identity(&candidate.name) == identity)
        .map(|candidate| candidate.name.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    if names.len() == 1 {
        names[0].to_string()
    } else {
        foreign_name.to_string()
    }
}

fn normalize_package_identity(name: &str) -> String {
    crate::provides::overlay_package_identity(name)
}

/// Admit candidates at a toolchain a dependency names outright.
///
/// A dependency tuple may state its own toolchain, and that is the one case
/// where EasyBuild looks outside the recipe's hierarchy:
/// `intel-compilers` is built at SYSTEM and asks for
/// `('binutils', '2.42', '', ('GCCcore', '14.2.0'))`. A universe filtered to
/// the recipe's own hierarchy cannot contain it, and the compilers of a whole
/// generation then read as unbuildable.
fn admit_named_dependency_toolchains(
    all: &[crate::domain::Candidate],
    admitted: &mut Vec<crate::domain::Candidate>,
    dependencies: &[crate::package::DependencyIntent],
) {
    let wanted: Vec<&crate::domain::Toolchain> = dependencies
        .iter()
        .filter_map(|dependency| dependency.toolchain.as_ref())
        .collect();
    let known: HashSet<String> = admitted
        .iter()
        .map(|candidate| candidate.easyconfig_path.clone())
        .collect();
    for candidate in all {
        if known.contains(&candidate.easyconfig_path) {
            continue;
        }
        if wanted
            .iter()
            .any(|want| toolchains_match(&candidate.toolchain, want))
        {
            admitted.push(candidate.clone());
            continue;
        }
        // A dependency may name the module instead of the version, with the
        // toolchain inside the string: a system-level application asks for
        // `('OpenMPI', '5.0.3-GCC-13.3.0')`. That names one build as exactly
        // as a toolchain element does, so it admits the same way.
        if dependencies.iter().any(|dependency| {
            let name = dependency
                .eb_name
                .as_deref()
                .unwrap_or(dependency.name.as_str());
            if name != candidate.name {
                return false;
            }
            let Some(constraint) = dependency.constraint.as_deref() else {
                return false;
            };
            let suffix = candidate.versionsuffix.as_deref().unwrap_or("");
            let stem = candidate.install_version_stem();
            let module_version =
                if crate::robot_lookup::is_module_system_toolchain(&candidate.toolchain) {
                    format!("{stem}{suffix}")
                } else {
                    format!(
                        "{stem}-{}-{}{suffix}",
                        candidate.toolchain.name, candidate.toolchain.version
                    )
                };
            // Only an exact pin, and only when it spells the module out:
            // `==5.0.3-GCC-13.3.0` names one build. A range must not reach
            // outside the hierarchy, which is what the hierarchy is for.
            module_version != stem && constraint.strip_prefix("==") == Some(module_version.as_str())
        }) {
            admitted.push(candidate.clone());
        }
    }
}

/// A stack-policy pin or exclusion on a name the solve's hierarchy does not
/// carry, and where the trees have it. The solver can only call such a name
/// unknown.
fn stack_policy_name_outside_hierarchy(
    stack_policy: &StackPolicy,
    universe: &[Candidate],
    candidates: &[Candidate],
    hierarchy: &ToolchainHierarchy,
) -> Option<String> {
    let pins = stack_policy
        .pins
        .iter()
        .map(|pin| ("pin", &pin.name, &pin.version_requirement));
    let exclusions = stack_policy
        .exclusions
        .iter()
        .map(|exclusion| ("exclusion", &exclusion.name, &exclusion.version_requirement));
    let mut everywhere = None;
    for (kind, name, requirement) in pins.chain(exclusions) {
        if universe.iter().any(|candidate| &candidate.name == name) {
            continue;
        }
        let everywhere = everywhere.get_or_insert_with(|| expand_extension_provides(candidates));
        if let Some(found) = name_outside_hierarchy(name, hierarchy, universe, everywhere) {
            let advice = if kind == "pin" {
                ". A pin without a toolchain applies inside that hierarchy"
            } else {
                ""
            };
            return Some(format!(
                "stack policy {kind} {name} {requirement}: {found}{advice}"
            ));
        }
    }
    None
}

fn admit_stack_pin_closures(
    candidates: &[Candidate],
    admitted: &mut Vec<Candidate>,
    stack_policy: &StackPolicy,
) {
    let mut paths = admitted
        .iter()
        .map(|candidate| candidate.easyconfig_path.clone())
        .collect::<HashSet<_>>();
    let mut queue = VecDeque::new();

    for pin in &stack_policy.pins {
        for candidate in candidates
            .iter()
            .filter(|candidate| stack_pin_candidate_matches(candidate, pin))
        {
            // A version-only pin constrains candidates in the target
            // hierarchy. Crossing toolchain generations requires the pin to
            // identify the foreign toolchain explicitly.
            if pin.toolchain.is_some() && paths.insert(candidate.easyconfig_path.clone()) {
                admitted.push(candidate.clone());
                queue.push_back(candidate.clone());
            }
        }
    }

    while let Some(parent) = queue.pop_front() {
        let parent_hierarchy = hierarchy_for_with_tree(&parent.toolchain, None, candidates).ok();
        for dependency in &parent.dependencies {
            for candidate in candidates.iter().filter(|candidate| {
                dependency_candidate_matches(candidate, dependency, parent_hierarchy.as_ref())
            }) {
                if paths.insert(candidate.easyconfig_path.clone()) {
                    admitted.push(candidate.clone());
                    queue.push_back(candidate.clone());
                }
            }
        }
    }
}

fn scope_cross_generation_pin_closures(
    universe: &mut Vec<Candidate>,
    stack_policy: &StackPolicy,
    target_hierarchy: &ToolchainHierarchy,
) {
    let base = universe.clone();
    let mut scoped_candidates = Vec::new();
    for (pin_index, pin) in stack_policy.pins.iter().enumerate() {
        let root_indexes = universe
            .iter()
            .enumerate()
            .filter(|(_, candidate)| {
                stack_pin_candidate_matches(candidate, pin)
                    && !target_hierarchy.contains(&candidate.toolchain)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        for root_index in root_indexes {
            let scope = format!("pin{pin_index}");
            let root = universe[root_index].clone();
            let mut queue = VecDeque::new();
            let mut visited = HashSet::new();
            universe[root_index].dependencies =
                scoped_dependencies(&root, &base, &scope, &mut queue, &mut visited);
            while let Some(candidate) = queue.pop_front() {
                let mut scoped = candidate.clone();
                scoped.name = scoped_dependency_name(&scope, &candidate.name);
                scoped.dependencies =
                    scoped_dependencies(&candidate, &base, &scope, &mut queue, &mut visited);
                scoped.builddependencies.clear();
                scoped_candidates.push(scoped);
            }
        }
    }
    universe.extend(scoped_candidates);
}

fn scoped_dependencies(
    parent: &Candidate,
    candidates: &[Candidate],
    scope: &str,
    queue: &mut VecDeque<Candidate>,
    visited: &mut HashSet<String>,
) -> Vec<DepReq> {
    let parent_hierarchy = hierarchy_for_with_tree(&parent.toolchain, None, candidates).ok();
    parent
        .dependencies
        .iter()
        .map(|dependency| {
            for candidate in candidates.iter().filter(|candidate| {
                dependency_candidate_matches(candidate, dependency, parent_hierarchy.as_ref())
            }) {
                let identity = format!(
                    "{}|{}|{}|{}|{}",
                    candidate.name,
                    candidate.version,
                    candidate.toolchain.label(),
                    candidate.versionsuffix.as_deref().unwrap_or_default(),
                    candidate.easyconfig_path
                );
                if visited.insert(identity) {
                    queue.push_back(candidate.clone());
                }
            }
            let mut scoped = dependency.clone();
            scoped.name = scoped_dependency_name(scope, &dependency.name);
            scoped
        })
        .collect()
}

fn scoped_dependency_name(scope: &str, name: &str) -> String {
    format!("__stack_context_{scope}__{name}")
}

/// Version, version+suffix, module without suffix, and module with suffix.
///
/// A dependency may spell the module instead of the version
/// (`==5.0.3-GCC-13.3.0`), and a CUDA pin keeps `-CUDA-12.6.0` apart from
/// the version it pins. A match that only reads `candidate.version` reports
/// a hole for a pin the solve then locks.
fn candidate_matches_any_spelling(candidate: &Candidate, version_req: &str) -> bool {
    if matches_req(&candidate.version, version_req) {
        return true;
    }
    // Suffix and module spellings answer only an exact pin: against a range
    // they read as a pre-release of their version.
    if !crate::version::requirement_is_exact(version_req) {
        return false;
    }
    let suffix = candidate.versionsuffix.as_deref().unwrap_or("");
    if !suffix.is_empty() && matches_req(&format!("{}{suffix}", candidate.version), version_req) {
        return true;
    }
    if is_system_toolchain(&candidate.toolchain) {
        return false;
    }
    let module = format!(
        "{}-{}-{}",
        candidate.version, candidate.toolchain.name, candidate.toolchain.version
    );
    matches_req(&module, version_req) || matches_req(&format!("{module}{suffix}"), version_req)
}

fn stack_pin_candidate_matches(candidate: &Candidate, pin: &crate::package::StackPin) -> bool {
    candidate.name == pin.name
        && candidate_matches_any_spelling(candidate, &pin.version_requirement)
        && pin
            .toolchain
            .as_ref()
            .map(|toolchain| toolchains_match(&candidate.toolchain, toolchain))
            .unwrap_or(true)
        && pin
            .versionsuffix
            .as_deref()
            .map(|versionsuffix| {
                candidate.versionsuffix.as_deref().unwrap_or_default() == versionsuffix
            })
            .unwrap_or(true)
}

fn dependency_candidate_matches(
    candidate: &Candidate,
    dependency: &DepReq,
    parent_hierarchy: Option<&ToolchainHierarchy>,
) -> bool {
    if candidate.name != dependency.name
        || !candidate_matches_any_spelling(candidate, &dependency.version_req)
    {
        return false;
    }
    if dependency
        .versionsuffix
        .as_deref()
        .is_some_and(|suffix| candidate.versionsuffix.as_deref().unwrap_or_default() != suffix)
    {
        return false;
    }
    if let Some(toolchain) = &dependency.toolchain {
        return toolchains_match(&candidate.toolchain, toolchain);
    }
    parent_hierarchy
        .map(|hierarchy| hierarchy.contains(&candidate.toolchain))
        .unwrap_or(true)
}

fn normalize_requirement(constraint: Option<&str>) -> String {
    let Some(constraint) = constraint.map(str::trim).filter(|value| !value.is_empty()) else {
        return ">=0".into();
    };
    if matches!(constraint.chars().next(), Some('<' | '>' | '=' | '!' | '~')) {
        return constraint.to_string();
    }
    if let Some((minimum, maximum)) = constraint.split_once(':') {
        return match (minimum.trim(), maximum.trim()) {
            ("", "") => ">=0".into(),
            ("", maximum) => format!("<={maximum}"),
            (minimum, "") => format!(">={minimum}"),
            (minimum, maximum) => format!(">={minimum},<={maximum}"),
        };
    }
    format!("=={constraint}")
}

#[cfg(test)]
mod tests {
    use super::{
        check_plan_solvable_across_variants, normalize_requirement, VariantSolvabilityStatus,
        VariantSolveTarget,
    };
    use crate::domain::{Candidate, DepReq, Toolchain};
    use crate::package::{
        BuildSpec, ConditionExpr, DependencyIntent, DependencyRole, OutputRequest, PackageMetadata,
        PackageOrigin, PackagePlan, ProductProfile, ProfileEnvironment, StackPolicy,
        PACKAGE_SCHEMA_VERSION, STACK_POLICY_SCHEMA_VERSION,
    };
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn tc(name: &str, version: &str) -> Toolchain {
        Toolchain {
            name: name.into(),
            version: version.into(),
        }
    }

    fn cand(name: &str, version: &str, toolchain: Toolchain, deps: Vec<DepReq>) -> Candidate {
        Candidate {
            easyblock: None,
            name: name.into(),
            version: version.into(),
            easyconfig_path: format!(
                "{name}-{version}-{}-{}.eb",
                toolchain.name, toolchain.version
            ),
            toolchain,
            versionsuffix: None,
            versionprefix: None,
            dependencies: deps,
            builddependencies: Vec::new(),
            exts_list: Vec::new(),
            moduleclass: None,
        }
    }

    fn sample_plan(dep_names: &[&str]) -> PackagePlan {
        PackagePlan {
            schema_version: PACKAGE_SCHEMA_VERSION,
            origin: PackageOrigin::Spack,
            package: PackageMetadata {
                name: "DemoApp".into(),
                version: "2.0.0".into(),
                upstream_version: None,
                homepage: None,
                description: None,
                license: None,
            },
            sources: Vec::new(),
            dependencies: dep_names
                .iter()
                .enumerate()
                .map(|(idx, name)| DependencyIntent {
                    id: format!("dep-{idx}"),
                    name: (*name).into(),
                    eb_name: Some((*name).into()),
                    constraint: Some(">=1.0".into()),
                    toolchain: None,
                    versionsuffix: None,
                    roles: vec![DependencyRole::Run],
                    condition: ConditionExpr::Always,
                    virtual_capability: None,
                    solver_excluded: false,
                    provenance: Vec::new(),
                })
                .collect(),
            rules: Vec::new(),
            build: BuildSpec {
                toolchain: tc("foss", "2025a"),
                easyblock: None,
                build_systems: Vec::new(),
                source_root: None,
                config_options: Vec::new(),
                moduleclass: None,
                patches: Vec::new(),
                easyblocks: Vec::new(),
                easyconfig_parameters: BTreeMap::new(),
            },
            outputs: vec![OutputRequest {
                profile: "default".into(),
                stack: "foss-2025a".into(),
            }],
            profiles: vec![ProductProfile {
                name: "default".into(),
                default: true,
                versionsuffix: Vec::new(),
                platform: None,
                architecture: None,
                features: BTreeMap::new(),
                parameters: BTreeMap::new(),
                toolchain_options: BTreeMap::new(),
                config_options: Vec::new(),
                easyconfig_parameters: BTreeMap::new(),
                verification_commands: Vec::new(),
            }],
            residuals: Vec::new(),
            overlay_extensions: Vec::new(),
            package_index: Default::default(),
        }
    }

    fn stack_policy_for(name: &str, toolchain: Toolchain) -> StackPolicy {
        StackPolicy {
            schema_version: STACK_POLICY_SCHEMA_VERSION,
            name: name.into(),
            toolchain,
            pins: Vec::new(),
            exclusions: Vec::new(),
        }
    }

    #[test]
    fn normalizes_foreign_version_syntax_for_resolvo() {
        assert_eq!(normalize_requirement(None), ">=0");
        assert_eq!(normalize_requirement(Some("1.8:")), ">=1.8");
        assert_eq!(normalize_requirement(Some(":2.0")), "<=2.0");
        assert_eq!(normalize_requirement(Some("1.8:2.0")), ">=1.8,<=2.0");
        assert_eq!(normalize_requirement(Some("1.14.2")), "==1.14.2");
        assert_eq!(normalize_requirement(Some(">=1.14")), ">=1.14");
    }

    #[test]
    fn multi_variant_solvability_blocks_pr_ready_and_names_unsat_hole() {
        let plan = sample_plan(&["Boost", "HDF5"]);
        let env = ProfileEnvironment::default();
        let foss_2025a = tc("foss", "2025a");
        let foss_2026_1 = tc("foss", "2026.1");
        let policy_2025a = stack_policy_for("foss-2025a", foss_2025a.clone());
        let policy_2026_1 = stack_policy_for("foss-2026.1", foss_2026_1.clone());

        let cands_2025a = vec![
            cand("Boost", "1.88.0", tc("GCC", "14.2.0"), Vec::new()),
            cand("HDF5", "1.14.6", tc("gompi", "2025a"), Vec::new()),
        ];
        // Second toolchain variant is missing Boost — must keep overall pr_ready false.
        let cands_2026_1 = vec![cand("HDF5", "1.14.6", tc("gompi", "2026.1"), Vec::new())];

        let report = check_plan_solvable_across_variants(
            &plan,
            "default",
            &[
                VariantSolveTarget {
                    variant: "foss-2025a".into(),
                    toolchain: foss_2025a,
                    environment: &env,
                    candidates: &cands_2025a,
                    stack_policy: &policy_2025a,
                    hierarchy_fixture: None,
                },
                VariantSolveTarget {
                    variant: "foss-2026.1".into(),
                    toolchain: foss_2026_1,
                    environment: &env,
                    candidates: &cands_2026_1,
                    stack_policy: &policy_2026_1,
                    hierarchy_fixture: None,
                },
            ],
            None,
        );

        assert!(
            !report.pr_ready,
            "one unsat variant must keep the plan not PR-ready"
        );
        let ok_variant = &report.solvable_by_variant["foss-2025a"];
        assert_eq!(ok_variant.status, VariantSolvabilityStatus::Solvable);
        assert!(ok_variant.pr_ready);
        assert!(ok_variant.lock.is_some());
        assert!(ok_variant.holes.is_empty());

        let bad_variant = &report.solvable_by_variant["foss-2026.1"];
        assert_eq!(bad_variant.status, VariantSolvabilityStatus::Unsat);
        assert!(!bad_variant.pr_ready);
        assert!(bad_variant.lock.is_none());
        assert!(
            bad_variant.holes.iter().any(|hole| hole.name == "Boost"),
            "solvable_by_variant must name the missing Boost hole: {:?}",
            bad_variant.holes
        );
    }

    #[test]
    fn multi_variant_solvability_is_pr_ready_when_every_variant_solves() {
        let plan = sample_plan(&["Boost", "HDF5"]);
        let env = ProfileEnvironment::default();
        let foss_2025a = tc("foss", "2025a");
        let foss_2026_1 = tc("foss", "2026.1");
        let policy_2025a = stack_policy_for("foss-2025a", foss_2025a.clone());
        let policy_2026_1 = stack_policy_for("foss-2026.1", foss_2026_1.clone());

        let cands_2025a = vec![
            cand("Boost", "1.88.0", tc("GCC", "14.2.0"), Vec::new()),
            cand("HDF5", "1.14.6", tc("gompi", "2025a"), Vec::new()),
        ];
        let cands_2026_1 = vec![
            cand("Boost", "1.90.0", tc("GCC", "15.2.0"), Vec::new()),
            cand("HDF5", "1.14.6", tc("gompi", "2026.1"), Vec::new()),
        ];

        let report = check_plan_solvable_across_variants(
            &plan,
            "default",
            &[
                VariantSolveTarget {
                    variant: "foss-2025a".into(),
                    toolchain: foss_2025a,
                    environment: &env,
                    candidates: &cands_2025a,
                    stack_policy: &policy_2025a,
                    hierarchy_fixture: None,
                },
                VariantSolveTarget {
                    variant: "foss-2026.1".into(),
                    toolchain: foss_2026_1,
                    environment: &env,
                    candidates: &cands_2026_1,
                    stack_policy: &policy_2026_1,
                    hierarchy_fixture: None,
                },
            ],
            None,
        );

        assert!(report.pr_ready);
        assert!(report
            .solvable_by_variant
            .values()
            .all(|v| v.status == VariantSolvabilityStatus::Solvable && v.lock.is_some()));
    }

    #[test]
    fn solver_timeout_records_timeout_and_writes_no_lock() {
        let env = ProfileEnvironment::default();
        let foss_2025a = tc("foss", "2025a");
        let policy = stack_policy_for("foss-2025a", foss_2025a.clone());

        // 1. Deterministic zero-budget check: immediately returns solver-timeout, no lock.
        let simple_plan = sample_plan(&["Boost"]);
        let simple_cands = vec![cand("Boost", "1.88.0", tc("GCC", "14.2.0"), Vec::new())];
        let zero_report = check_plan_solvable_across_variants(
            &simple_plan,
            "default",
            &[VariantSolveTarget {
                variant: "foss-2025a".into(),
                toolchain: foss_2025a.clone(),
                environment: &env,
                candidates: &simple_cands,
                stack_policy: &policy,
                hierarchy_fixture: None,
            }],
            Some(Duration::ZERO),
        );
        assert!(!zero_report.pr_ready);
        let entry = &zero_report.solvable_by_variant["foss-2025a"];
        assert_eq!(entry.status, VariantSolvabilityStatus::SolverTimeout);
        assert!(!entry.pr_ready);
        assert!(entry.lock.is_none());
        assert!(entry
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("solver-timeout")));

        // 2. Real 1ms wall-clock budget over a large multi-candidate universe:
        // must cancel with solver-timeout rather than writing a lock.
        let mut wide_names = Vec::new();
        let mut wide_cands = Vec::new();
        for pkg_idx in 0..40 {
            let name = format!("Pkg{pkg_idx:02}");
            let next_name = format!("Pkg{:02}", (pkg_idx + 1) % 40);
            wide_names.push(name.clone());
            for ver in 1..=25 {
                wide_cands.push(cand(
                    &name,
                    &format!("{ver}.0.0"),
                    foss_2025a.clone(),
                    vec![DepReq {
                        name: next_name.clone(),
                        version_req: format!(">={}.0.0,<={}.0.0", (ver % 25) + 1, 25),
                        versionsuffix: None,
                        toolchain: None,
                    }],
                ));
            }
        }
        let wide_refs: Vec<&str> = wide_names.iter().map(String::as_str).collect();
        let wide_plan = sample_plan(&wide_refs);
        let one_ms_report = check_plan_solvable_across_variants(
            &wide_plan,
            "default",
            &[VariantSolveTarget {
                variant: "foss-2025a".into(),
                toolchain: foss_2025a,
                environment: &env,
                candidates: &wide_cands,
                stack_policy: &policy,
                hierarchy_fixture: None,
            }],
            Some(Duration::from_millis(1)),
        );
        assert!(!one_ms_report.pr_ready);
        let wide_entry = &one_ms_report.solvable_by_variant["foss-2025a"];
        assert_eq!(wide_entry.status, VariantSolvabilityStatus::SolverTimeout);
        assert!(wide_entry.lock.is_none());
        assert!(wide_entry
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("solver-timeout")));
    }
}
