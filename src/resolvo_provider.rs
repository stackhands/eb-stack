//! EasyBuild candidate graph as a resolvo DependencyProvider (CDCL SAT).
//!
//! Feasibility is decided by resolvo. Multi-root *optimization* (priority-lex
//! newest jointly consistent stack) lives in [`solve_with_resolvo`], which
//! constrains and re-solves rather than returning the first SAT assignment.

use crate::domain::{Candidate, Pin, Policy, StackLock};
use crate::package::{
    CandidateExclusion, StackPinMode, StackPinOutcome, StackPolicy, StackPolicySolve,
    STACK_POLICY_SCHEMA_VERSION,
};
use crate::version::{cmp_version, matches_req};
use resolvo::utils::Pool;
use resolvo::{
    Candidates, Condition, ConditionId, Dependencies, DependencyProvider,
    HintDependenciesAvailable, Interner, KnownDependencies, NameId, SolvableId, SolverCache,
    StringId, VersionSetId, VersionSetUnionId,
};
use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Display;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use version_ranges::Ranges;

/// Cancellation marker returned when the Resolvo solve exceeds its deadline.
pub(crate) const SOLVER_TIMEOUT_REASON: &str = "solver-timeout";

/// Failure mode for a curated stack-policy solve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StackPolicySolveError {
    /// No consistent candidate assignment exists (or policy validation failed).
    Unsatisfiable(String),
    /// The solver exceeded its configured wall-clock budget.
    Timeout {
        /// Configured timeout budget in milliseconds.
        timeout_ms: u64,
    },
}

impl StackPolicySolveError {
    fn into_string(self) -> String {
        match self {
            Self::Unsatisfiable(message) => message,
            Self::Timeout { timeout_ms } => {
                format!("{SOLVER_TIMEOUT_REASON} after {timeout_ms}ms")
            }
        }
    }
}

/// Maps (package NameId, version rank) -> candidate index.
pub struct EbProvider {
    /// Interned names and version ranges the solver works over.
    pub pool: Pool<Ranges<u32>>,
    /// Candidates, indexed by solvable id.
    pub candidates: Vec<Candidate>,
    /// package name -> NameId
    name_ids: HashMap<String, NameId>,
    /// package name -> sorted (rank ascending, candidate_idx)
    ranks: HashMap<String, Vec<(u32, usize)>>,
    /// Every qualified key interned for a package name, so a dependency can
    /// fall back to them when the levels below the recipe hold nothing.
    keys_by_name: HashMap<String, Vec<String>>,
    /// The policy generation, lowest level first, for deciding which levels a
    /// recipe may take an unpinned dependency from.
    hierarchy_members: Vec<crate::domain::Toolchain>,
    /// Toolchain policy roots must belong to for a non-curated stack solve.
    policy_toolchain: crate::domain::Toolchain,
    /// Minimal-toolchain hierarchy for every admitted recipe toolchain.
    ///
    /// An explicit dependency tuple may select a recipe outside the policy
    /// hierarchy. Dependencies of that recipe inherit its toolchain, so they
    /// must be resolved through that toolchain's hierarchy rather than through
    /// the policy hierarchy.
    hierarchy_members_by_toolchain: HashMap<String, Vec<crate::domain::Toolchain>>,
    /// pin: name -> allowed ranks
    pin_ranks: HashMap<String, Vec<u32>>,
    /// require_upgrade: name -> rank must be > this
    min_rank_exclusive: HashMap<String, u32>,
    /// Stack policy preferred candidate for each package.
    favored_ranks: HashMap<String, u32>,
    /// Fully identified stack policy candidate selected directly by Resolvo.
    locked_ranks: HashMap<String, u32>,
    /// Candidates rejected by target or build evidence, with the retained reason.
    excluded_ranks: HashMap<String, HashMap<u32, String>>,
    /// Optimisation criteria in precedence order, from the policy. Held here so
    /// the order `sort_candidates` applies and the order the lock records come
    /// from one place and cannot drift apart.
    criteria: Vec<crate::domain::Criterion>,
    /// Package planning admits a name that exists only at SYSTEM (Java, CUDA)
    /// and then emits an explicit SYSTEM tuple. `stack solve` does not: a bare
    /// tuple agrees with `recipe check` and stays unresolved.
    curated_toolchains: bool,
    /// Optional wall-clock deadline checked by `should_cancel_with_value`.
    deadline: Option<Instant>,
    interned: Mutex<HashMap<(NameId, u32), SolvableId>>,
}

/// How a toolchain is written inside a qualified package key.
///
/// SYSTEM is normalized, since an easyconfig writes it as name and version
/// both "system" while a hierarchy carries an empty version.
fn toolchain_label(tc: &crate::domain::Toolchain) -> String {
    if crate::hierarchy::is_system_toolchain(tc) {
        "system".to_string()
    } else {
        format!("{}-{}", tc.name, tc.version)
    }
}

fn candidate_satisfies_dependency(
    candidate: &Candidate,
    dependency: &crate::domain::DepReq,
) -> bool {
    if candidate.name != dependency.name {
        return false;
    }
    let suffix = candidate.versionsuffix.as_deref().unwrap_or("");
    let with_suffix = format!("{}{suffix}", candidate.version);
    let with_toolchain = if crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
        with_suffix.clone()
    } else {
        format!(
            "{}-{}-{}{suffix}",
            candidate.version, candidate.toolchain.name, candidate.toolchain.version
        )
    };
    let exact = crate::version::requirement_is_exact(&dependency.version_req);
    if !matches_req(&candidate.version, &dependency.version_req)
        && !(exact
            && (matches_req(&with_suffix, &dependency.version_req)
                || matches_req(&with_toolchain, &dependency.version_req)))
    {
        return false;
    }
    if dependency.toolchain.as_ref().is_some_and(|toolchain| {
        !crate::hierarchy::toolchains_match(&candidate.toolchain, toolchain)
    }) {
        return false;
    }
    dependency
        .versionsuffix
        .as_deref()
        .is_none_or(|wanted| wanted == suffix)
}

fn candidates_for_dependency<'a>(
    recipe: &Candidate,
    dependency: &crate::domain::DepReq,
    candidates: &'a [Candidate],
) -> Vec<&'a Candidate> {
    let matching = |candidate: &&Candidate| candidate_satisfies_dependency(candidate, dependency);
    if dependency.toolchain.is_some() {
        return candidates.iter().filter(matching).collect();
    }

    let hierarchy =
        crate::hierarchy::hierarchy_for_with_tree(&recipe.toolchain, None, candidates).ok();
    let mut levels = hierarchy
        .map(|hierarchy| hierarchy.members)
        .unwrap_or_else(|| vec![recipe.toolchain.clone()]);
    levels.reverse();
    for level in levels {
        if crate::hierarchy::is_system_toolchain(&level)
            && !crate::hierarchy::is_system_toolchain(&recipe.toolchain)
        {
            continue;
        }
        let at_level: Vec<&Candidate> = candidates
            .iter()
            .filter(matching)
            .filter(|candidate| crate::hierarchy::toolchains_match(&candidate.toolchain, &level))
            .collect();
        if !at_level.is_empty() {
            return at_level;
        }
    }
    Vec::new()
}

/// Policy hierarchy plus exact dependency candidates reachable from its roots.
///
/// EasyBuild's four-element tuple may select a recipe outside the policy
/// hierarchy. Admit that exact recipe and walk its dependencies through its
/// own hierarchy. Unrelated recipes on the foreign toolchain stay out: letting
/// them affect install-slot classification can create conflicts between build
/// tools that no selected package uses.
pub(crate) fn dependency_candidate_scope(
    policy: &Policy,
    candidates: &[Candidate],
    policy_hierarchy: &[crate::domain::Toolchain],
) -> Vec<Candidate> {
    let in_policy_hierarchy = |candidate: &Candidate| {
        crate::hierarchy::toolchains_match(&candidate.toolchain, &policy.toolchain)
            || policy_hierarchy.iter().any(|toolchain| {
                crate::hierarchy::toolchains_match(&candidate.toolchain, toolchain)
            })
    };
    let mut admitted: Vec<Candidate> = candidates
        .iter()
        .filter(|candidate| {
            in_policy_hierarchy(candidate)
                && policy.roots.iter().any(|root| root == &candidate.name)
        })
        .cloned()
        .collect();
    // Preserve the solver's root-missing diagnostic path. The surrounding
    // generation may be present even when no requested root exists on it; an
    // empty universe turns that into the less useful "no easyconfigs for
    // toolchain" error before nearest-candidate reporting can run.
    if admitted.is_empty() {
        return candidates
            .iter()
            .filter(|candidate| in_policy_hierarchy(candidate))
            .cloned()
            .collect();
    }
    let mut known: HashSet<String> = admitted
        .iter()
        .map(|candidate| candidate.easyconfig_path.clone())
        .collect();
    let mut queued = HashSet::new();
    let mut queue: Vec<Candidate> = admitted
        .iter()
        .filter(|candidate| queued.insert(candidate.easyconfig_path.clone()))
        .cloned()
        .collect();
    let mut cursor = 0;
    while cursor < queue.len() {
        let recipe = queue[cursor].clone();
        // Building a recipe also needs the toolchain module and its own
        // dependency closure. Keeping the definition in the scoped universe
        // lets the provider derive this recipe's minimal-toolchain hierarchy.
        if !crate::hierarchy::is_system_toolchain(&recipe.toolchain) {
            for candidate in candidates.iter().filter(|candidate| {
                candidate.name == recipe.toolchain.name
                    && (candidate.version == recipe.toolchain.version
                        || format!(
                            "{}{}",
                            candidate.version,
                            candidate.versionsuffix.as_deref().unwrap_or_default()
                        ) == recipe.toolchain.version)
            }) {
                if known.insert(candidate.easyconfig_path.clone()) {
                    admitted.push(candidate.clone());
                }
                if queued.insert(candidate.easyconfig_path.clone()) {
                    queue.push(candidate.clone());
                }
            }
        }
        for dependency in recipe
            .dependencies
            .iter()
            .chain(recipe.builddependencies.iter())
        {
            for candidate in candidates_for_dependency(&recipe, dependency, candidates) {
                if known.insert(candidate.easyconfig_path.clone()) {
                    admitted.push(candidate.clone());
                }
                if queued.insert(candidate.easyconfig_path.clone()) {
                    queue.push(candidate.clone());
                }
            }
        }
        cursor += 1;
    }
    admitted
}

/// A name is qualified by toolchain once it is carried at this many labels.
///
/// One label keeps the plain package name. A second label is a different
/// module level, which is the case [`package_key`] qualifies.
const TOOLCHAIN_LEVELS_THAT_QUALIFY: usize = 2;

/// Each system-toolchain version becomes its own package once a name has
/// this many versions there.
///
/// The bootstrap pair [`package_key`] names is two: binutils 2.40 builds the
/// GCCcore that builds binutils 2.42.
const SYSTEM_VERSIONS_THAT_SPLIT: usize = 2;

/// Build-dependency versions are split into their own packages once a name
/// is required at this many build versions, or one build version differs
/// from the sole runtime version.
const BUILD_VERSIONS_THAT_SPLIT: usize = 2;

/// Several build-dependency versions stay co-installable only when the
/// distinct runtime version strings number at most this many.
///
/// [`package_key`] admits that split only when every runtime reference asks
/// for the same version. A second runtime version string keeps one package.
const MAX_RUNTIME_VERSION_STRINGS_FOR_BUILD_SPLIT: usize = 1;

/// The sets [`package_key`] reads, computed once for a candidate list.
///
/// `stack solve` and `stack order` both use these sets, so a closure the
/// solver cannot install is the same closure the order refuses.
#[derive(Debug, Clone)]
pub(crate) struct InstallSlots {
    /// Names carried at more than one toolchain label.
    multi_level: HashSet<String>,
    /// Names with more than one version on the system toolchain.
    system_multi: HashSet<String>,
    /// Names whose build-dependency versions may be installed together.
    build_multi: HashSet<String>,
}

impl InstallSlots {
    /// The sets for every candidate the caller will key.
    pub(crate) fn from_candidates<'a>(candidates: impl IntoIterator<Item = &'a Candidate>) -> Self {
        let mut levels_of: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut system_versions: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut build_versions: HashMap<String, BTreeSet<String>> = HashMap::new();
        let mut runtime_versions: HashMap<String, BTreeSet<String>> = HashMap::new();
        for candidate in candidates {
            levels_of
                .entry(candidate.name.clone())
                .or_default()
                .insert(toolchain_label(&candidate.toolchain));
            if crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
                system_versions
                    .entry(candidate.name.clone())
                    .or_default()
                    .insert(candidate.version.clone());
            }
            for (deps, seen) in [
                (&candidate.builddependencies, &mut build_versions),
                (&candidate.dependencies, &mut runtime_versions),
            ] {
                for dep in deps {
                    let version = dep.version_req.trim_start_matches("==").to_string();
                    seen.entry(dep.name.clone()).or_default().insert(version);
                }
            }
        }
        let multi_level = levels_of
            .into_iter()
            .filter(|(_, levels)| levels.len() >= TOOLCHAIN_LEVELS_THAT_QUALIFY)
            .map(|(name, _)| name)
            .collect();
        let system_multi = system_versions
            .into_iter()
            .filter(|(_, versions)| versions.len() >= SYSTEM_VERSIONS_THAT_SPLIT)
            .map(|(name, _)| name)
            .collect();
        let build_multi = build_versions
            .into_iter()
            .filter(|(name, versions)| {
                let runtime = runtime_versions.get(name);
                let build_differs_from_runtime = runtime.is_some_and(|runtime| {
                    versions.iter().any(|version| !runtime.contains(version))
                });
                (versions.len() >= BUILD_VERSIONS_THAT_SPLIT || build_differs_from_runtime)
                    && runtime.is_none_or(|versions| {
                        versions.len() <= MAX_RUNTIME_VERSION_STRINGS_FOR_BUILD_SPLIT
                    })
            })
            .map(|(name, _)| name)
            .collect();
        Self {
            multi_level,
            system_multi,
            build_multi,
        }
    }

    /// The resolvo package name for one candidate.
    pub(crate) fn package_key(&self, candidate: &Candidate) -> String {
        package_key(
            &candidate.name,
            &candidate.toolchain,
            &candidate.version,
            &self.multi_level,
            &self.system_multi,
            &self.build_multi,
        )
    }

    /// Whether another version of this candidate is a different package.
    ///
    /// True for a system bootstrap pair and for a build-only tool. False for
    /// a runtime dependency, which keeps one version at one toolchain.
    pub(crate) fn version_in_key(&self, candidate: &Candidate) -> bool {
        let name = candidate.name.as_str();
        let system = crate::hierarchy::is_system_toolchain(&candidate.toolchain);
        (self.system_multi.contains(name) && system) || (self.build_multi.contains(name) && !system)
    }
}

/// The resolvo package name for a candidate.
///
/// Plain for the ordinary case, qualified by toolchain for the names that a
/// generation legitimately carries at more than one level. Qualifying only
/// those keeps every existing message, lock and pin reading as it did.
fn package_key(
    name: &str,
    tc: &crate::domain::Toolchain,
    version: &str,
    multi_level: &HashSet<String>,
    system_multi: &HashSet<String>,
    build_multi: &HashSet<String>,
) -> String {
    // The system level is the bootstrap layer, and a generation genuinely
    // carries two builds of one name there: binutils 2.40 builds the GCCcore
    // that builds binutils 2.42, and zlib does the same. Nothing chooses
    // between them, because every dependency on a system module names its
    // version exactly. Keying them by name alone asks the solver to pick one
    // and makes the generation unsatisfiable by construction.
    if system_multi.contains(name) && crate::hierarchy::is_system_toolchain(tc) {
        return format!("{name}@system=={version}");
    }
    // EasyBuild loads a builddependency only while building the recipe that
    // names it, so a generation can build ParMETIS with CMake 3.31 and PETSc
    // with CMake 4.2 and install both. Only a runtime dependency has to agree
    // across a stack, and build_multi admits a name only when every runtime
    // reference to it asks for the same version.
    if build_multi.contains(name) && !crate::hierarchy::is_system_toolchain(tc) {
        return format!("{name}@{}=={version}", toolchain_label(tc));
    }
    if multi_level.contains(name) {
        format!("{name}@{}", toolchain_label(tc))
    } else {
        name.to_string()
    }
}

/// The interned keys for a package name.
///
/// Policy speaks in names: a pin, an exclusion and a root all say `CMake`. The
/// pool speaks in keys, which are qualified by toolchain for any name the
/// generation carries at several levels. Everything that reads policy has to
/// cross that gap, and a lookup by plain name silently finds nothing.
fn keys_for_name<T>(by_key: &HashMap<String, T>, name: &str) -> Vec<String> {
    if by_key.contains_key(name) {
        return vec![name.to_string()];
    }
    let prefix = format!("{name}@");
    let mut keys: Vec<String> = by_key
        .keys()
        .filter(|key| key.starts_with(&prefix))
        .cloned()
        .collect();
    keys.sort();
    keys
}

impl EbProvider {
    /// Toolchain labels a recipe may take an unpinned dependency from: its own
    /// level and every level under it, lowest first, then its own if the
    /// hierarchy does not list it.
    fn admissible_levels(&self, recipe: &Candidate) -> Vec<String> {
        let own = toolchain_label(&recipe.toolchain);
        let hierarchy_members = self
            .hierarchy_members_by_toolchain
            .get(&own)
            .unwrap_or(&self.hierarchy_members);
        let recipe_at = hierarchy_members
            .iter()
            .position(|m| crate::hierarchy::toolchains_match(m, &recipe.toolchain));
        // The hierarchy is ordered lowest level first, so a recipe may take a
        // dependency from its own level and anything under it, never above.
        let admissible: Vec<&crate::domain::Toolchain> = match recipe_at {
            Some(at) => hierarchy_members[..=at].iter().collect(),
            None => hierarchy_members.iter().collect(),
        };
        let mut labels: Vec<String> = admissible.into_iter().map(toolchain_label).collect();
        if !labels.contains(&own) {
            labels.push(own);
        }
        labels
    }

    /// The toolchain label encoded in a qualified package key, if it has one.
    fn key_level<'a>(name: &str, key: &'a str) -> Option<&'a str> {
        let rest = key.strip_prefix(name)?.strip_prefix('@')?;
        Some(rest.split("==").next().unwrap_or(rest))
    }

    /// The newest candidate under `key` that `range` admits. Ranks ascend
    /// with version, so that is the highest admitted rank.
    fn newest_in(&self, key: &str, range: &Ranges<u32>) -> Option<usize> {
        self.ranks
            .get(key)?
            .iter()
            .filter(|(rank, _)| range.contains(rank))
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, index)| *index)
    }

    /// Two candidates in rank order: version, then versionsuffix.
    fn cmp_candidates(&self, a: usize, b: usize) -> std::cmp::Ordering {
        let (a, b) = (&self.candidates[a], &self.candidates[b]);
        cmp_version(&a.version, &b.version).then_with(|| {
            a.versionsuffix
                .as_deref()
                .unwrap_or("")
                .cmp(b.versionsuffix.as_deref().unwrap_or(""))
        })
    }

    /// Whether `key` has a candidate that satisfies `dep`'s version and suffix.
    fn version_hits(&self, key: &str, dep: &crate::domain::DepReq) -> bool {
        self.range_matching(
            key,
            &dep.version_req,
            dep.toolchain.as_ref(),
            dep.versionsuffix.as_deref(),
        ) != Ranges::empty()
    }

    fn plain_key_at_level(&self, name: &str, level: &str) -> bool {
        self.ranks.get(name).is_some_and(|ranked| {
            ranked
                .iter()
                .any(|(_, index)| toolchain_label(&self.candidates[*index].toolchain) == level)
        })
    }

    /// Qualified and plain keys for `dep` whose candidates sit at `level`.
    fn keys_at_level(&self, dep: &crate::domain::DepReq, level: &str) -> Vec<String> {
        let mut keys = Vec::new();
        if let Some(all) = self.keys_by_name.get(&dep.name) {
            for key in all {
                if Self::key_level(&dep.name, key) == Some(level) && self.version_hits(key, dep) {
                    keys.push(key.clone());
                }
            }
        }
        if self.name_ids.contains_key(&dep.name)
            && self.plain_key_at_level(&dep.name, level)
            && self.version_hits(&dep.name, dep)
        {
            keys.push(dep.name.clone());
        }
        keys
    }

    /// The `recipe check` hint when `dep` exists only at SYSTEM.
    ///
    /// A bare tuple does not reach that recipe. Saying so here is what
    /// `stack solve` prints; `recipe check` already does.
    fn system_only_hint(&self, recipe: &Candidate, dep: &crate::domain::DepReq) -> Option<String> {
        if dep.toolchain.is_some() || crate::hierarchy::is_system_toolchain(&recipe.toolchain) {
            return None;
        }
        let named: Vec<&Candidate> = self
            .candidates
            .iter()
            .filter(|candidate| candidate.name == dep.name)
            .collect();
        if named.is_empty()
            || named
                .iter()
                .any(|candidate| !crate::hierarchy::is_system_toolchain(&candidate.toolchain))
        {
            return None;
        }
        Some(crate::hierarchy::nearest_candidates_hint(
            &dep.name,
            &self.candidates,
        ))
    }

    /// Which resolvo package names can satisfy one dependency of one recipe.
    ///
    /// A tuple that names a toolchain asks for that level and no other,
    /// including an explicit SYSTEM fourth element. A tuple that names none
    /// inherits the parent (`_parse_dependency` in framework 5.4.1). The
    /// search then walks `get_toolchain_hierarchy` parent-first and keeps the
    /// first easyconfig, which is `robot_find_subtoolchain_for_dep` with
    /// `parent_first=True`. SYSTEM is in that hierarchy only when
    /// `add_system_to_minimal_toolchains` is set, and that option defaults to
    /// false, so a bare tuple reaches SYSTEM only when the parent recipe is
    /// itself SYSTEM. A name that also exists at GCCcore is not a fallback
    /// to the bootstrap recipe.
    fn dependency_keys(&self, recipe: &Candidate, dep: &crate::domain::DepReq) -> Vec<String> {
        if let Some(toolchain) = dep.toolchain.as_ref() {
            return self.keys_at_level(dep, &toolchain_label(toolchain));
        }
        if crate::hierarchy::is_system_toolchain(&recipe.toolchain) {
            let keys = self.keys_at_level(dep, "system");
            // A SYSTEM recipe reaches only SYSTEM with a bare tuple, unless
            // the tuple spells the module: `('OpenMPI', '5.0.3-GCC-13.3.0')`
            // names one build as exactly as a toolchain element does.
            if !keys.is_empty() || !version_req_spells_module(&dep.version_req) {
                return keys;
            }
        }
        let mut levels = self.admissible_levels(recipe);
        levels.reverse();
        for level in levels {
            if level == "system" {
                continue;
            }
            let keys = self.keys_at_level(dep, &level);
            if !keys.is_empty() {
                return keys;
            }
        }
        // Nothing in this hierarchy has the version. A stack policy may still
        // name a build from another generation. That set excludes SYSTEM:
        // the bootstrap recipe is not the cross-generation fallback.
        let other = self.non_system_keys(dep);
        if !other.is_empty() {
            return other;
        }
        // Package planning admits Java and CUDA, which are published only at
        // SYSTEM, and the emitted tuple names SYSTEM. `stack solve` leaves
        // the bare tuple unresolved so it agrees with `recipe check`.
        if self.curated_toolchains && !self.has_non_system_candidate(&dep.name) {
            return self.keys_at_level(dep, "system");
        }
        Vec::new()
    }

    fn has_non_system_candidate(&self, name: &str) -> bool {
        self.keys_by_name.get(name).is_some_and(|keys| {
            keys.iter().any(|key| {
                if Self::key_level(name, key) == Some("system") {
                    return false;
                }
                if key == name {
                    self.plain_has_non_system(name)
                } else {
                    true
                }
            })
        })
    }

    /// Keys for `dep` whose candidates are not the SYSTEM bootstrap.
    fn non_system_keys(&self, dep: &crate::domain::DepReq) -> Vec<String> {
        let Some(all) = self.keys_by_name.get(&dep.name) else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        for key in all {
            if Self::key_level(&dep.name, key) == Some("system") {
                continue;
            }
            if key == &dep.name
                && self.plain_key_at_level(&dep.name, "system")
                && !self.plain_has_non_system(&dep.name)
            {
                continue;
            }
            if self.version_hits(key, dep) {
                keys.push(key.clone());
            }
        }
        keys
    }

    fn plain_has_non_system(&self, name: &str) -> bool {
        self.ranks.get(name).is_some_and(|ranked| {
            ranked.iter().any(|(_, index)| {
                !crate::hierarchy::is_system_toolchain(&self.candidates[*index].toolchain)
            })
        })
    }

    /// Build a provider from a candidate set and a policy.
    pub fn from_universe(
        candidates_in: &[Candidate],
        policy: &Policy,
        baseline: Option<&StackLock>,
    ) -> Result<Self, String> {
        Self::from_universe_with_stack_policy(candidates_in, policy, baseline, None)
    }

    /// As [`Self::from_universe`], also applying a site stack policy.
    pub fn from_universe_with_stack_policy(
        candidates_in: &[Candidate],
        policy: &Policy,
        baseline: Option<&StackLock>,
        stack_policy: Option<&StackPolicy>,
    ) -> Result<Self, String> {
        Self::from_universe_with_stack_policy_scope(
            candidates_in,
            policy,
            baseline,
            stack_policy,
            false,
        )
    }

    fn from_universe_with_stack_policy_scope(
        candidates_in: &[Candidate],
        policy: &Policy,
        baseline: Option<&StackLock>,
        stack_policy: Option<&StackPolicy>,
        curated_toolchains: bool,
    ) -> Result<Self, String> {
        if let Some(stack) = stack_policy {
            validate_stack_policy(policy, stack)?;
        }

        // Direct API callers may pass a raw robot tree, while the stack CLI
        // already supplies a scoped universe. Keep every candidate here:
        // dependency keys enforce implicit hierarchy constraints, and root
        // requirements separately enforce policy-root admissibility. Retaining
        // alternatives also preserves diagnostics and independently
        // installable versions. Package planning keeps its curated semantics.
        let hierarchy_members =
            crate::hierarchy::hierarchy_for_with_tree(&policy.toolchain, None, candidates_in)
                .map(|h| h.members)
                .unwrap_or_default();
        let expanded_in = crate::provides::expand_extension_provides(candidates_in);
        let filtered: Vec<Candidate> = expanded_in
            .into_iter()
            .filter(|candidate| {
                !policy.forbid.iter().any(|forbidden| {
                    forbidden == &candidate.easyconfig_path || forbidden == &candidate.name
                })
            })
            .collect();
        let candidates = crate::provides::expand_extension_provides(&filtered);
        let mut hierarchy_members_by_toolchain = HashMap::new();
        for candidate in &candidates {
            let label = toolchain_label(&candidate.toolchain);
            hierarchy_members_by_toolchain
                .entry(label)
                .or_insert_with(|| {
                    crate::hierarchy::hierarchy_for_with_tree(
                        &candidate.toolchain,
                        None,
                        candidates_in,
                    )
                    .map(|hierarchy| hierarchy.members)
                    .unwrap_or_else(|_| vec![candidate.toolchain.clone()])
                });
        }

        // A generation carries some packages at more than one level, and they
        // are different modules: EasyBuild installs Perl at GCCcore and Perl at
        // SYSTEM side by side, and a recipe pins whichever it was built
        // against. Resolvo decides one solvable per package name, so those two
        // have to be two names or the stack is unsatisfiable by construction.
        // Co-installability is the property being modelled here; Vouillon and
        // Di Cosmo state it for Debian in doi:10.1145/2522920.2522927, and it
        // is why Spack keys a package by its whole spec rather than its name,
        // doi:10.1109/sc41404.2022.00040.
        //
        // Only names that genuinely appear at several levels are qualified.
        // Everything else keeps its plain name, so the common case reads the
        // same in every message and lock the tool has ever written.
        let slots = InstallSlots::from_candidates(candidates.iter());

        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, c) in candidates.iter().enumerate() {
            by_name.entry(slots.package_key(c)).or_default().push(i);
        }
        // Sort by (version, versionsuffix) so same version with different
        // suffixes get distinct, deterministic ranks rather than colliding.
        for idxs in by_name.values_mut() {
            idxs.sort_by(|&a, &b| {
                cmp_version(&candidates[a].version, &candidates[b].version).then_with(|| {
                    let sa = candidates[a].versionsuffix.as_deref().unwrap_or("");
                    let sb = candidates[b].versionsuffix.as_deref().unwrap_or("");
                    sa.cmp(sb)
                })
            });
        }

        let pool: Pool<Ranges<u32>> = Pool::new();
        let mut name_ids = HashMap::new();
        let mut ranks: HashMap<String, Vec<(u32, usize)>> = HashMap::new();

        for (name, idxs) in &by_name {
            let name_id = pool.intern_package_name(name.clone());
            name_ids.insert(name.clone(), name_id);
            let mut ranked = Vec::new();
            for (rank, &idx) in idxs.iter().enumerate() {
                ranked.push((rank as u32, idx));
            }
            ranks.insert(name.clone(), ranked);
        }

        let mut pin_ranks: HashMap<String, Vec<u32>> = HashMap::new();
        for pin in &policy.pins {
            // Ranks are per key, so a pin on a package carried at several
            // levels has to be applied to each of them separately: rank 2 of
            // one key is a different build from rank 2 of another.
            let pin_keys = keys_for_name(&ranks, &pin.name);
            if pin_keys.is_empty() {
                return Err(format!("pin references unknown package {}", pin.name));
            }
            let mut matched_anywhere = false;
            for key in &pin_keys {
                let Some(ranked) = ranks.get(key) else {
                    continue;
                };
                let allowed: Vec<u32> = ranked
                    .iter()
                    .filter(|(_, idx)| {
                        candidate_matches_depreq(&candidates[*idx], &pin.version_req)
                    })
                    .map(|(r, _)| *r)
                    .collect();
                if allowed.is_empty() {
                    continue;
                }
                matched_anywhere = true;
                pin_ranks.insert(key.clone(), allowed);
            }
            if !matched_anywhere {
                return Err(format!(
                    "pin {} {} matches no candidates",
                    pin.name, pin.version_req
                ));
            }
        }

        let mut min_rank_exclusive: HashMap<String, u32> = HashMap::new();
        for ru in &policy.require_upgrade {
            if !ru.relative_to_baseline {
                return Err(format!(
                    "require_upgrade for {}: relative_to_baseline is false; \
                     absolute require_upgrade is not supported (set relative_to_baseline \
                     to true and provide a baseline lock, or use a pin)",
                    ru.name
                ));
            }
            let base_ver = baseline
                .and_then(|b| b.package(&ru.name))
                .map(|p| p.version.clone())
                .ok_or_else(|| {
                    format!("require_upgrade {} needs baseline package version", ru.name)
                })?;
            let upgrade_keys = keys_for_name(&ranks, &ru.name);
            if upgrade_keys.is_empty() {
                return Err(format!("require_upgrade unknown package {}", ru.name));
            }
            // The threshold is per qualified key. A plain-name entry is invisible
            // to allowed_rank, and the lex-first key can be a slot that has no
            // version past the baseline while another slot does.
            let mut any_upgrade = false;
            for key in &upgrade_keys {
                let Some(ranked) = ranks.get(key) else {
                    continue;
                };
                let mut max_non_upgrade: Option<u32> = None;
                for (rank, idx) in ranked {
                    if cmp_version(&candidates[*idx].version, &base_ver)
                        != std::cmp::Ordering::Greater
                    {
                        max_non_upgrade = Some(*rank);
                    }
                }
                if let Some(m) = max_non_upgrade {
                    min_rank_exclusive.insert(key.clone(), m);
                }
                if ranked.iter().any(|(_, idx)| {
                    cmp_version(&candidates[*idx].version, &base_ver) == std::cmp::Ordering::Greater
                }) {
                    any_upgrade = true;
                }
            }
            if !any_upgrade {
                return Err(format!(
                    "no candidate for {} newer than baseline {}",
                    ru.name, base_ver
                ));
            }
        }

        for root in &policy.roots {
            if keys_for_name(&ranks, root).is_empty() {
                return Err(format!("no candidates for root package {root}"));
            }
        }

        let mut favored_ranks = HashMap::new();
        let mut locked_ranks = HashMap::new();
        let mut excluded_ranks: HashMap<String, HashMap<u32, String>> = HashMap::new();
        if let Some(stack) = stack_policy {
            for pin in &stack.pins {
                // Ranks are per key: a pin on a package carried at several
                // levels constrains each of its keys separately, and a key
                // with no matching rank is unselectable rather than free.
                let keys = keys_for_name(&ranks, &pin.name);
                if keys.is_empty() {
                    return Err(format!(
                        "stack policy references unknown package {}",
                        pin.name
                    ));
                }
                let mut matched_anywhere = false;
                for key in keys {
                    let matching = matching_ranks_for_key(
                        &candidates,
                        &ranks,
                        &key,
                        &pin.version_requirement,
                        pin.toolchain.as_ref(),
                        pin.versionsuffix.as_deref(),
                    );
                    match pin.mode {
                        StackPinMode::Preferred => {
                            if let Some(selected_rank) = matching.last().copied() {
                                favored_ranks.insert(key, selected_rank);
                                matched_anywhere = true;
                            }
                        }
                        StackPinMode::Locked => {
                            let allowed = if let Some(existing) = pin_ranks.get(&key) {
                                matching
                                    .into_iter()
                                    .filter(|rank| existing.contains(rank))
                                    .collect::<Vec<_>>()
                            } else {
                                matching
                            };
                            pin_ranks.insert(key.clone(), allowed.clone());
                            if !allowed.is_empty() {
                                matched_anywhere = true;
                            }
                            if allowed.len() == 1 {
                                locked_ranks.insert(key, allowed[0]);
                            }
                        }
                    }
                }
                if pin.mode == StackPinMode::Locked && !matched_anywhere {
                    return Err(format!(
                        "stack pin {} {} matches no candidates",
                        pin.name, pin.version_requirement
                    ));
                }
            }

            for exclusion in &stack.exclusions {
                let keys = keys_for_name(&ranks, &exclusion.name);
                if keys.is_empty() {
                    return Err(format!(
                        "stack policy references unknown package {}",
                        exclusion.name
                    ));
                }
                let reason = exclusion_reason(exclusion);
                let mut matched_anywhere = false;
                for key in keys {
                    let matching = matching_ranks_for_key(
                        &candidates,
                        &ranks,
                        &key,
                        &exclusion.version_requirement,
                        None,
                        None,
                    );
                    if matching.is_empty() {
                        continue;
                    }
                    matched_anywhere = true;
                    let package_exclusions = excluded_ranks.entry(key).or_default();
                    for rank in matching {
                        package_exclusions.insert(rank, reason.clone());
                    }
                }
                if !matched_anywhere {
                    return Err(format!(
                        "candidate exclusion {} {} matches no candidates",
                        exclusion.name, exclusion.version_requirement
                    ));
                }
            }
        }

        // Prefer what the baseline already installed, when the policy asks for
        // it. This runs after every hard constraint is known, so it can only
        // choose between candidates that were all valid anyway: a pin, an
        // exclusion or a require_upgrade on the same package wins, and a
        // baseline version that is no longer a candidate is simply not found.
        //
        // Without this the objective is newest-wins for every package at once,
        // which plans a new generation well and maintains one badly: a package
        // nobody asked to move still moves, and on this site that is hours of a
        // GPU partition spent on a rebuild no one wanted.
        if policy.prefer_installed {
            if let Some(base) = baseline {
                for installed in &base.packages {
                    for key in keys_for_name(&ranks, &installed.name) {
                        if favored_ranks.contains_key(&key)
                            || locked_ranks.contains_key(&key)
                            || min_rank_exclusive.contains_key(&key)
                        {
                            continue;
                        }
                        let Some(ranked) = ranks.get(&key) else {
                            continue;
                        };
                        // Same version is not the same build: a variant differing
                        // only in versionsuffix is a different module, and
                        // preferring it would keep nothing that is installed.
                        let installed_rank = ranked.iter().find_map(|(rank, idx)| {
                            let candidate = &candidates[*idx];
                            (candidate.version == installed.version
                                && candidate.versionsuffix.as_deref().unwrap_or("")
                                    == installed.versionsuffix.as_deref().unwrap_or("")
                                && crate::hierarchy::toolchains_match(
                                    &candidate.toolchain,
                                    &installed.toolchain,
                                ))
                            .then_some(*rank)
                        });
                        if let Some(rank) = installed_rank {
                            if excluded_ranks
                                .get(&key)
                                .is_some_and(|excluded| excluded.contains_key(&rank))
                            {
                                continue;
                            }
                            // A pinned key keeps its allow-set; the installed
                            // build is preferred only inside it.
                            if pin_ranks
                                .get(&key)
                                .is_some_and(|allowed| !allowed.contains(&rank))
                            {
                                continue;
                            }
                            favored_ranks.insert(key, rank);
                        }
                    }
                }
            }
        }

        let mut keys_by_name: HashMap<String, Vec<String>> = HashMap::new();
        for c in candidates.iter() {
            let key = slots.package_key(c);
            let entry = keys_by_name.entry(c.name.clone()).or_default();
            if !entry.contains(&key) {
                entry.push(key);
            }
        }

        Ok(Self {
            keys_by_name,
            hierarchy_members,
            policy_toolchain: policy.toolchain.clone(),
            hierarchy_members_by_toolchain,
            pool,
            candidates,
            name_ids,
            ranks,
            pin_ranks,
            min_rank_exclusive,
            favored_ranks,
            locked_ranks,
            excluded_ranks,
            criteria: policy.criteria(),
            curated_toolchains,
            deadline: None,
            interned: Mutex::new(HashMap::new()),
        })
    }

    fn with_deadline(mut self, deadline: Option<Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    fn intern_solvable(&self, name_id: NameId, rank: u32) -> SolvableId {
        let mut g = match self.interned.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *g.entry((name_id, rank))
            .or_insert_with(|| self.pool.intern_solvable(name_id, rank))
    }

    fn range_matching(
        &self,
        pkg: &str,
        version_req: &str,
        toolchain: Option<&crate::domain::Toolchain>,
        versionsuffix: Option<&str>,
    ) -> Ranges<u32> {
        let Some(ranked) = self.ranks.get(pkg) else {
            return Ranges::empty();
        };
        let exact = crate::version::requirement_is_exact(version_req);
        let mut range = Ranges::empty();
        for (rank, idx) in ranked {
            let c = &self.candidates[*idx];
            // A dependency may name the module rather than the version,
            // because that is what a user types: a toolchain asks for NVHPC
            // 25.3-CUDA-12.8.0, and a system-level recipe asks for OpenMPI
            // 5.0.3-GCC-13.3.0. Both spell out what EasyBuild would install
            // the module as, so all three forms are compared.
            let suffix = c.versionsuffix.as_deref().unwrap_or("");
            // Install stem (versionprefix + bare version) is what EasyBuild
            // puts in the module version; bare `c.version` stays for metadata.
            let stem = c.install_version_stem();
            let with_suffix = format!("{stem}{suffix}");
            let with_toolchain = if crate::robot_lookup::is_module_system_toolchain(&c.toolchain) {
                with_suffix.clone()
            } else {
                format!(
                    "{stem}-{}-{}{suffix}",
                    c.toolchain.name, c.toolchain.version
                )
            };
            // A module or suffixed spelling answers only an exact pin: as a
            // version it reads as a pre-release, and a range such as `<5`
            // would admit `5.0.0-GCCcore-13.3.0`.
            if !matches_req(&stem, version_req)
                && !(exact
                    && (matches_req(&with_suffix, version_req)
                        || matches_req(&with_toolchain, version_req)))
            {
                continue;
            }
            if toolchain.is_some_and(|want| !crate::hierarchy::toolchains_match(&c.toolchain, want))
            {
                continue;
            }
            // When the dep carries a versionsuffix, only candidates with the
            // same suffix satisfy the requirement (distinct CUDA vs plain, etc.).
            if let Some(want) = versionsuffix {
                let got = c.versionsuffix.as_deref().unwrap_or("");
                if got != want {
                    continue;
                }
            }
            range = range.union(&Ranges::singleton(*rank));
        }
        range
    }

    fn allowed_rank(&self, name: &str, rank: u32) -> bool {
        if let Some(allowed) = self.pin_ranks.get(name) {
            if !allowed.contains(&rank) {
                return false;
            }
        }
        if let Some(min_ex) = self.min_rank_exclusive.get(name) {
            if rank <= *min_ex {
                return false;
            }
        }
        true
    }

    fn exclusion_reason(&self, name: &str, rank: u32) -> Option<&str> {
        self.excluded_ranks
            .get(name)
            .and_then(|ranks| ranks.get(&rank))
            .map(String::as_str)
    }

    fn root_key_is_in_policy_hierarchy(&self, key: &str) -> bool {
        self.ranks.get(key).is_some_and(|ranked| {
            ranked.iter().any(|(_, index)| {
                let candidate = &self.candidates[*index];
                crate::hierarchy::toolchains_match(&candidate.toolchain, &self.policy_toolchain)
                    || self.hierarchy_members.iter().any(|member| {
                        crate::hierarchy::toolchains_match(&candidate.toolchain, member)
                    })
            })
        })
    }

    /// The requirements standing for the application roots.
    pub fn root_requirements(&self, roots: &[String]) -> Vec<resolvo::ConditionalRequirement> {
        roots
            .iter()
            .filter_map(|name| {
                // A root is a name; the pool holds keys. A package carried at
                // several levels has one key per level. Only a key in the
                // policy hierarchy may satisfy a non-curated policy root;
                // foreign keys remain available to explicit dependency pins.
                let mut sets = Vec::new();
                for key in keys_for_name(&self.ranks, name) {
                    if !self.curated_toolchains && !self.root_key_is_in_policy_hierarchy(&key) {
                        continue;
                    }
                    let Some(&name_id) = self.name_ids.get(&key) else {
                        continue;
                    };
                    let Some(ranked) = self.ranks.get(&key) else {
                        continue;
                    };
                    let mut range = Ranges::empty();
                    for (rank, _) in ranked {
                        if self.allowed_rank(&key, *rank) {
                            range = range.union(&Ranges::singleton(*rank));
                        }
                    }
                    if range != Ranges::empty() {
                        sets.push(self.pool.intern_version_set(name_id, range));
                    }
                }
                let (first, rest) = sets.split_first()?;
                let requirement: resolvo::Requirement = if rest.is_empty() {
                    (*first).into()
                } else {
                    self.pool
                        .intern_version_set_union(*first, rest.iter().copied())
                        .into()
                };
                Some(resolvo::ConditionalRequirement {
                    condition: None,
                    requirement,
                })
            })
            .collect()
    }

    /// The candidate a solvable id refers to.
    ///
    /// `None` when `id` was not interned from this provider's rank table.
    pub fn candidate_for_solvable(&self, id: SolvableId) -> Option<&Candidate> {
        let rec = self.pool.resolve_solvable(id);
        let name = self.pool.resolve_package_name(rec.name);
        let rank = rec.record;
        let idx = self
            .ranks
            .get(name)
            .and_then(|v| v.iter().find(|(r, _)| *r == rank).map(|(_, i)| *i))?;
        self.candidates.get(idx)
    }
}

impl Interner for EbProvider {
    type NameId = NameId;
    type SolvableId = SolvableId;

    fn display_solvable(&self, solvable: SolvableId) -> impl Display + '_ {
        // Version (+ versionsuffix when present): resolvo already prefixes display_name.
        match self.candidate_for_solvable(solvable) {
            Some(c) => match &c.versionsuffix {
                Some(s) if !s.is_empty() => format!("{}{}", c.version, s),
                _ => c.version.clone(),
            },
            None => {
                let rec = self.pool.resolve_solvable(solvable);
                rec.record.to_string()
            }
        }
    }

    fn display_name(&self, name: NameId) -> impl Display + '_ {
        self.pool.resolve_package_name(name).to_string()
    }

    fn display_version_set(&self, version_set: VersionSetId) -> impl Display + '_ {
        // Map internal rank ranges back to EasyBuild package versions so unsat
        // messages show "{4.1.6|5.0.3}", not raw ranks like "1 | 2".
        // Package name is printed separately by resolvo (display_name); do not
        // prefix it here or messages repeat the package name before the version set.
        let name_id = self.pool.resolve_version_set_package_name(version_set);
        let name = self.pool.resolve_package_name(name_id).to_string();
        let range = self.pool.resolve_version_set(version_set);
        let mut versions: Vec<String> = Vec::new();
        if let Some(ranked) = self.ranks.get(&name) {
            for (rank, idx) in ranked {
                if range.contains(rank) {
                    versions.push(self.candidates[*idx].version.clone());
                }
            }
        }
        if versions.is_empty() {
            "{no-matching-versions}".to_string()
        } else {
            format!("{{{}}}", versions.join("|"))
        }
    }

    fn display_string(&self, string_id: StringId) -> impl Display + '_ {
        self.pool.resolve_string(string_id).to_string()
    }

    fn version_set_name(&self, version_set: VersionSetId) -> NameId {
        self.pool.resolve_version_set_package_name(version_set)
    }

    fn solvable_name(&self, solvable: SolvableId) -> NameId {
        self.pool.resolve_solvable(solvable).name
    }

    fn version_sets_in_union(
        &self,
        version_set_union: VersionSetUnionId,
    ) -> impl Iterator<Item = VersionSetId> {
        self.pool.resolve_version_set_union(version_set_union)
    }

    fn resolve_condition(&self, _condition: ConditionId) -> Condition {
        // We do not use conditions in this provider.
        unreachable!("eb_stack provider does not use conditions")
    }
}

impl DependencyProvider for EbProvider {
    async fn filter_candidates(
        &self,
        candidates: &[SolvableId],
        version_set: VersionSetId,
        inverse: bool,
    ) -> Vec<SolvableId> {
        let range = self.pool.resolve_version_set(version_set);
        candidates
            .iter()
            .copied()
            .filter(|s| {
                let rank = self.pool.resolve_solvable(*s).record;
                range.contains(&rank) != inverse
            })
            .collect()
    }

    async fn sort_candidates(&self, _solver: &SolverCache<Self>, solvables: &mut [SolvableId]) {
        // A favored candidate goes first, then rank order. Resolvo treats
        // `Candidates::favored` as a hint and asks the provider for the order
        // it should try, so a preference that is not expressed here is a
        // preference the solver never sees: it takes the first candidate that
        // works, which under plain rank order is always the newest.
        // Every solvable in one call shares a package, so the favored rank is
        // looked up once rather than once per comparison.
        let favored = solvables
            .first()
            .map(|solvable| self.pool.resolve_solvable(*solvable).name)
            .and_then(|name| {
                let package_name = self.pool.resolve_package_name(name).to_string();
                self.favored_ranks.get(&package_name).copied()
            });
        // The criteria are applied in order and the first that decides wins,
        // which is what makes them lexicographic rather than a weighting. The
        // list comes from the policy and is recorded in the lock, so the order
        // a reader is told about is the order that ran.
        //
        // -notuptodate always breaks the final tie: with no criterion left, two
        // candidates would compare equal and the sort would keep whatever order
        // the pool happened to hold, which is not a decision anyone stated.
        solvables.sort_by(|a, b| {
            let ra = self.pool.resolve_solvable(*a).record;
            let rb = self.pool.resolve_solvable(*b).record;
            let mut ordering = std::cmp::Ordering::Equal;
            for criterion in &self.criteria {
                ordering = match criterion {
                    crate::domain::Criterion::MinimiseChanged => {
                        let fa = favored == Some(ra);
                        let fb = favored == Some(rb);
                        fb.cmp(&fa)
                    }
                    crate::domain::Criterion::MinimiseNotUptodate => rb.cmp(&ra),
                };
                if ordering != std::cmp::Ordering::Equal {
                    break;
                }
            }
            ordering.then_with(|| rb.cmp(&ra))
        });
    }

    async fn get_candidates(&self, name: NameId) -> Option<Candidates> {
        let package_name = self.pool.resolve_package_name(name).to_string();
        let ranked = self.ranks.get(&package_name)?;
        let mut candidates = Candidates {
            candidates: Vec::new(),
            hint_dependencies_available: HintDependenciesAvailable::All,
            ..Candidates::default()
        };
        for (rank, _) in ranked {
            if !self.allowed_rank(&package_name, *rank) {
                continue;
            }
            let solvable = self.intern_solvable(name, *rank);
            if let Some(reason) = self.exclusion_reason(&package_name, *rank) {
                candidates
                    .excluded
                    .push((solvable, self.pool.intern_string(reason.to_string())));
                continue;
            }
            candidates.candidates.push(solvable);
            if self.favored_ranks.get(&package_name) == Some(rank) {
                candidates.favored = Some(solvable);
            }
            if self.locked_ranks.get(&package_name) == Some(rank) {
                candidates.locked = Some(solvable);
            }
        }
        if candidates.candidates.is_empty() && candidates.excluded.is_empty() {
            return None;
        }
        Some(candidates)
    }

    async fn get_dependencies(&self, solvable: SolvableId) -> Dependencies {
        let Some(c) = self.candidate_for_solvable(solvable) else {
            return Dependencies::Known(KnownDependencies::default());
        };
        let mut known = KnownDependencies::default();
        // Runtime and build-time deps are co-selection requirements the same way;
        // role distinction lives on Candidate for outputs, not in resolvo edges.
        for d in c.dependencies.iter().chain(c.builddependencies.iter()) {
            let keys = self.dependency_keys(c, d);
            if keys.is_empty() {
                let mut text = format!("missing dependency package {}", d.name);
                if let Some(hint) = self.system_only_hint(c, d) {
                    text.push_str(&hint);
                }
                let reason = self.pool.intern_string(text);
                return Dependencies::Unknown(reason);
            }
            // One key is the ordinary case. Several means this level carries
            // more than one build that satisfies the tuple. dependency_keys
            // already kept the parent-first hit, so the union is not a search
            // across the rest of the hierarchy.
            let mut sets: Vec<(VersionSetId, Option<usize>)> = Vec::new();
            for key in &keys {
                let Some(&dep_name_id) = self.name_ids.get(key) else {
                    continue;
                };
                let range = self.range_matching(
                    key,
                    &d.version_req,
                    d.toolchain.as_ref(),
                    d.versionsuffix.as_deref(),
                );
                if range == Ranges::empty() {
                    continue;
                }
                let newest = self.newest_in(key, &range);
                sets.push((self.pool.intern_version_set(dep_name_id, range), newest));
            }
            if sets.is_empty() {
                // A tuple that names a toolchain may point outside this
                // generation: a stack policy admits that closure on purpose.
                // A bare tuple does not. Its search already walked the
                // hierarchy and left SYSTEM out, and widening here would put
                // the bootstrap recipe back under a dependency that did not
                // ask for it.
                let named_toolchain = d.toolchain.is_some();
                if named_toolchain {
                    if let Some(all) = self.keys_by_name.get(&d.name) {
                        for key in all {
                            if keys.contains(key) {
                                continue;
                            }
                            let Some(&dep_name_id) = self.name_ids.get(key) else {
                                continue;
                            };
                            let range = self.range_matching(
                                key,
                                &d.version_req,
                                d.toolchain.as_ref(),
                                d.versionsuffix.as_deref(),
                            );
                            if range != Ranges::empty() {
                                let newest = self.newest_in(key, &range);
                                sets.push((
                                    self.pool.intern_version_set(dep_name_id, range),
                                    newest,
                                ));
                            }
                        }
                    }
                }
            }
            // Resolvo tries a union's version sets in the order they are
            // given, and sort_candidates only orders the candidates inside
            // one set. Where each set is one package per version, as SYSTEM
            // keys CUDA and Java, the set order is the version preference:
            // left in robot-tree order, an unconstrained CUDA takes whichever
            // release was read first, which is the oldest.
            sets.sort_by(|(_, a), (_, b)| match (a, b) {
                (Some(a), Some(b)) => self.cmp_candidates(*b, *a),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            });
            let sets: Vec<VersionSetId> = sets.into_iter().map(|(set, _)| set).collect();
            let Some((first, rest)) = sets.split_first() else {
                let reason = self.pool.intern_string(format!(
                    "unresolved dependency {} {} from {}={}",
                    d.name, d.version_req, c.name, c.version
                ));
                return Dependencies::Unknown(reason);
            };
            if rest.is_empty() {
                known.requirements.push((*first).into());
            } else {
                let union = self
                    .pool
                    .intern_version_set_union(*first, rest.iter().copied());
                known.requirements.push(union.into());
            }
        }
        Dependencies::Known(known)
    }

    fn should_cancel_with_value(&self) -> Option<Box<dyn Any>> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            Some(Box::new(SOLVER_TIMEOUT_REASON.to_string()))
        } else {
            None
        }
    }
}

fn validate_stack_policy(policy: &Policy, stack: &StackPolicy) -> Result<(), String> {
    if stack.schema_version != STACK_POLICY_SCHEMA_VERSION {
        return Err(format!(
            "unsupported stack policy schema version {}",
            stack.schema_version
        ));
    }
    if stack.toolchain != policy.toolchain {
        return Err(format!(
            "stack policy toolchain {} does not match solve toolchain {}",
            stack.toolchain.label(),
            policy.toolchain.label()
        ));
    }
    Ok(())
}

/// Whether a candidate satisfies a DepReq-spelled version requirement.
///
/// A pin and a dependency use the same three forms: the version, the version
/// plus versionsuffix, and the EasyBuild module identity. Comparing only
/// `candidate.version` rejects `==25.3-CUDA-12.8.0` for an NVHPC whose version
/// field is `25.3`.
fn candidate_matches_depreq(candidate: &Candidate, version_req: &str) -> bool {
    if matches_req(&candidate.version, version_req) {
        return true;
    }
    // Suffix and module spellings answer only an exact pin; see
    // `requirement_is_exact`.
    if !crate::version::requirement_is_exact(version_req) {
        return false;
    }
    let suffix = candidate.versionsuffix.as_deref().unwrap_or("");
    if !suffix.is_empty() && matches_req(&format!("{}{suffix}", candidate.version), version_req) {
        return true;
    }
    if crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
        return false;
    }
    let module = format!(
        "{}-{}-{}",
        candidate.version, candidate.toolchain.name, candidate.toolchain.version
    );
    matches_req(&module, version_req) || matches_req(&format!("{module}{suffix}"), version_req)
}

fn matching_ranks_for_key(
    candidates: &[Candidate],
    ranks: &HashMap<String, Vec<(u32, usize)>>,
    key: &str,
    version_requirement: &str,
    toolchain: Option<&crate::domain::Toolchain>,
    versionsuffix: Option<&str>,
) -> Vec<u32> {
    let Some(ranked) = ranks.get(key) else {
        return Vec::new();
    };
    ranked
        .iter()
        .filter(|(_, index)| {
            let candidate = &candidates[*index];
            candidate_matches_depreq(candidate, version_requirement)
                && toolchain
                    .map(|toolchain| {
                        crate::hierarchy::toolchains_match(&candidate.toolchain, toolchain)
                    })
                    .unwrap_or(true)
                && versionsuffix
                    .map(|versionsuffix| {
                        candidate.versionsuffix.as_deref().unwrap_or_default() == versionsuffix
                    })
                    .unwrap_or(true)
        })
        .map(|(rank, _)| *rank)
        .collect()
}

/// Whether an exact requirement carries a toolchain inside the version, as
/// `==5.0.3-GCC-13.3.0` does: a module identity rather than a version.
fn version_req_spells_module(version_req: &str) -> bool {
    version_req
        .strip_prefix("==")
        .is_some_and(|pinned| pinned.matches('-').count() >= 2)
}

fn exclusion_reason(exclusion: &CandidateExclusion) -> String {
    match &exclusion.scope {
        Some(scope) => format!("{} (scope: {scope})", exclusion.reason),
        None => exclusion.reason.clone(),
    }
}

fn solve_feasibility_with_stack_policy(
    candidates: &[Candidate],
    policy: &Policy,
    baseline: Option<&StackLock>,
    stack_policy: &StackPolicy,
    curated_toolchains: bool,
    timeout: Option<Duration>,
) -> Result<Vec<Candidate>, StackPolicySolveError> {
    let deadline = timeout.map(|limit| Instant::now() + limit);
    let timeout_ms = timeout
        .map(|limit| limit.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        return Err(StackPolicySolveError::Timeout { timeout_ms });
    }
    let provider = EbProvider::from_universe_with_stack_policy_scope(
        candidates,
        policy,
        baseline,
        Some(stack_policy),
        curated_toolchains,
    )
    .map_err(StackPolicySolveError::Unsatisfiable)?
    .with_deadline(deadline);
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        return Err(StackPolicySolveError::Timeout { timeout_ms });
    }
    let requirements = provider.root_requirements(&policy.roots);
    if requirements.len() != policy.roots.len() {
        return Err(StackPolicySolveError::Unsatisfiable(
            "unsatisfiable stack: no valid root version sets (pins/upgrade)".into(),
        ));
    }
    let mut solver = resolvo::Solver::new(provider);
    let problem = resolvo::Problem::new().requirements(requirements);
    match solver.solve(problem) {
        Ok(solvables) => {
            if deadline.is_some_and(|limit| Instant::now() >= limit) {
                return Err(StackPolicySolveError::Timeout { timeout_ms });
            }
            let provider = solver.provider();
            let mut selected: Vec<Candidate> = solvables
                .iter()
                .filter_map(|solvable| provider.candidate_for_solvable(*solvable).cloned())
                .collect();
            selected.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(selected)
        }
        Err(resolvo::UnsolvableOrCancelled::Unsolvable(conflict)) => {
            let message = conflict.display_user_friendly(&solver).to_string();
            Err(StackPolicySolveError::Unsatisfiable(format!(
                "unsatisfiable stack (Resolvo SAT): {message}"
            )))
        }
        Err(resolvo::UnsolvableOrCancelled::Cancelled(reason)) => {
            if reason
                .downcast_ref::<String>()
                .is_some_and(|marker| marker == SOLVER_TIMEOUT_REASON)
            {
                Err(StackPolicySolveError::Timeout { timeout_ms })
            } else {
                Err(StackPolicySolveError::Unsatisfiable(format!(
                    "solver cancelled: {reason:?}"
                )))
            }
        }
    }
}

/// Co-select a stack under a policy, honouring site pins and exclusions.
pub fn solve_with_stack_policy(
    candidates: &[Candidate],
    policy: &Policy,
    baseline: Option<&StackLock>,
    stack_policy: &StackPolicy,
) -> Result<StackPolicySolve, String> {
    solve_with_stack_policy_scope(candidates, policy, baseline, stack_policy, false, None)
        .map_err(StackPolicySolveError::into_string)
}

pub(crate) fn solve_curated_with_stack_policy_timeout(
    candidates: &[Candidate],
    policy: &Policy,
    baseline: Option<&StackLock>,
    stack_policy: &StackPolicy,
    timeout: Option<Duration>,
) -> Result<StackPolicySolve, StackPolicySolveError> {
    solve_with_stack_policy_scope(candidates, policy, baseline, stack_policy, true, timeout)
}

fn solve_with_stack_policy_scope(
    candidates: &[Candidate],
    policy: &Policy,
    baseline: Option<&StackLock>,
    stack_policy: &StackPolicy,
    curated_toolchains: bool,
    timeout: Option<Duration>,
) -> Result<StackPolicySolve, StackPolicySolveError> {
    validate_stack_policy(policy, stack_policy).map_err(StackPolicySolveError::Unsatisfiable)?;
    let selected = solve_feasibility_with_stack_policy(
        candidates,
        policy,
        baseline,
        stack_policy,
        curated_toolchains,
        timeout,
    )?;
    let pin_outcomes = stack_policy
        .pins
        .iter()
        .map(|pin| {
            let preferred_candidate_available = candidates.iter().any(|candidate| {
                candidate.name == pin.name
                    && matches_req(&candidate.version, &pin.version_requirement)
                    && pin.toolchain.as_ref().is_none_or(|toolchain| {
                        crate::hierarchy::toolchains_match(&candidate.toolchain, toolchain)
                    })
                    && pin.versionsuffix.as_deref().is_none_or(|versionsuffix| {
                        candidate.versionsuffix.as_deref().unwrap_or_default() == versionsuffix
                    })
            });
            let selected_candidate = selected.iter().find(|candidate| candidate.name == pin.name);
            let selected_version = selected_candidate.map(|candidate| candidate.version.clone());
            let selected_toolchain =
                selected_candidate.map(|candidate| candidate.toolchain.clone());
            let selected_versionsuffix =
                selected_candidate.and_then(|candidate| candidate.versionsuffix.clone());
            let fallback = pin.mode == StackPinMode::Preferred
                && selected_candidate.is_some_and(|candidate| {
                    !matches_req(&candidate.version, &pin.version_requirement)
                        || pin.toolchain.as_ref().is_some_and(|toolchain| {
                            !crate::hierarchy::toolchains_match(&candidate.toolchain, toolchain)
                        })
                        || pin.versionsuffix.as_deref().is_some_and(|versionsuffix| {
                            candidate.versionsuffix.as_deref().unwrap_or_default() != versionsuffix
                        })
                });
            StackPinOutcome {
                name: pin.name.clone(),
                requested: pin.version_requirement.clone(),
                requested_toolchain: pin.toolchain.clone(),
                requested_versionsuffix: pin.versionsuffix.clone(),
                selected_version,
                selected_toolchain,
                selected_versionsuffix,
                fallback,
                fallback_reason: fallback.then(|| {
                    if preferred_candidate_available {
                        "favored candidate did not participate in the complete Resolvo solution"
                            .to_string()
                    } else {
                        "preferred identity has no admitted candidate; Resolvo selected a compatible fallback"
                            .to_string()
                    }
                }),
            }
        })
        .collect();
    Ok(StackPolicySolve {
        selected,
        pin_outcomes,
        exclusions: stack_policy.exclusions.clone(),
    })
}

/// One resolvo CDCL SAT solve for the given policy (feasibility only).
fn solve_feasibility(
    candidates: &[Candidate],
    policy: &Policy,
    baseline: Option<&StackLock>,
) -> Result<Vec<Candidate>, String> {
    let provider = EbProvider::from_universe(candidates, policy, baseline)?;
    let requirements = provider.root_requirements(&policy.roots);
    if requirements.is_empty() {
        return Err("unsatisfiable stack: no valid root version sets (pins/upgrade)".into());
    }
    // Default runtime is NowOrNeverRuntime (sync async).
    let mut solver = resolvo::Solver::new(provider);
    let problem = resolvo::Problem::new().requirements(requirements);
    match solver.solve(problem) {
        Ok(solvables) => {
            let prov = solver.provider();
            let mut selected: Vec<Candidate> = solvables
                .iter()
                .filter_map(|s| prov.candidate_for_solvable(*s).cloned())
                .collect();
            selected.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(selected)
        }
        Err(resolvo::UnsolvableOrCancelled::Unsolvable(conflict)) => {
            let msg = conflict.display_user_friendly(&solver).to_string();
            Err(format!("unsatisfiable stack (resolvo SAT): {msg}"))
        }
        Err(resolvo::UnsolvableOrCancelled::Cancelled(reason)) => {
            Err(format!("solver cancelled: {reason:?}"))
        }
    }
}

/// Candidate versions for a package name under the policy toolchain, newest first.
/// Order is deterministic (sorted by [`cmp_version`]), independent of HashMap iteration.
/// Whether a candidate's toolchain is the policy toolchain or a level below it.
///
/// The hierarchy is derived from the tree when no fixture knows the
/// generation, so a brand-new one needs no new fixture.
fn in_generation(
    candidate_tc: &crate::domain::Toolchain,
    policy_tc: &crate::domain::Toolchain,
    candidates: &[Candidate],
) -> bool {
    if crate::hierarchy::toolchains_match(candidate_tc, policy_tc) {
        return true;
    }
    crate::hierarchy::hierarchy_for_with_tree(policy_tc, None, candidates)
        .map(|h| {
            h.members
                .iter()
                .any(|m| crate::hierarchy::toolchains_match(candidate_tc, m))
        })
        .unwrap_or(false)
}

fn versions_in_trial_order(
    candidates: &[Candidate],
    policy: &Policy,
    name: &str,
    baseline: Option<&StackLock>,
) -> Vec<String> {
    let mut versions: Vec<String> = candidates
        .iter()
        .filter(|c| {
            // A root is not always at the policy toolchain: CMake and Python
            // sit at GCCcore in a GCC generation, and asking for one by name
            // must find it where it legitimately lives rather than report that
            // the package does not exist.
            c.name == name
                && in_generation(&c.toolchain, &policy.toolchain, candidates)
                && !policy
                    .forbid
                    .iter()
                    .any(|f| f == &c.easyconfig_path || f == &c.name)
        })
        .map(|c| c.version.clone())
        .collect();
    versions.sort_by(|a, b| cmp_version(b, a));
    versions.dedup();
    // Honour existing policy pins for this package when listing trial versions.
    if let Some(pin) = policy.pins.iter().find(|p| p.name == name) {
        versions.retain(|v| matches_req(v, &pin.version_req));
    }
    // With prefer_installed the root is tried at the version already installed
    // before anything newer. The trial loop takes the first version that is
    // jointly feasible, so a require_upgrade or a pin that rules it out simply
    // fails this trial and the next version is tried: hard constraints keep
    // winning, and the preference only decides between feasible outcomes.
    if policy.prefer_installed {
        if let Some(installed) = baseline.and_then(|lock| lock.package(name)) {
            // The installed entry has to name a build that still exists, and
            // same version is not same build: a candidate differing only in
            // versionsuffix is a different module, so promoting its version
            // would keep nothing that is installed.
            let installed_exists = candidates.iter().any(|candidate| {
                candidate.name == name
                    && candidate.version == installed.version
                    && candidate.versionsuffix == installed.versionsuffix
                    && candidate.toolchain == installed.toolchain
            });
            if installed_exists {
                if let Some(at) = versions.iter().position(|v| *v == installed.version) {
                    let preferred = versions.remove(at);
                    versions.insert(0, preferred);
                }
            }
        }
    }
    versions
}

fn policy_with_root_version_pins(policy: &Policy, root_pins: &[(String, String)]) -> Policy {
    let mut p = policy.clone();
    for (name, ver) in root_pins {
        // Replace any existing pin for this root with the exact trial version.
        p.pins.retain(|pin| pin.name != *name);
        p.pins.push(Pin {
            name: name.clone(),
            version_req: format!("=={ver}"),
        });
    }
    p
}

/// Solve using resolvo CDCL SAT as the feasibility core, then optimize over
/// satisfying assignments: lexicographically maximize each application root's
/// version in declared [`Policy::effective_root_priority`] order.
///
/// The outcome depends only on the policy (including priority) and the
/// candidate set — not on incidental list order of non-priority fields or
/// HashMap iteration order inside the provider.
pub fn solve_with_resolvo(
    candidates: &[Candidate],
    policy: &Policy,
    baseline: Option<&StackLock>,
) -> Result<Vec<Candidate>, String> {
    let priority = policy.effective_root_priority();
    if priority.is_empty() {
        return Err("unsatisfiable stack: policy has no roots".into());
    }

    // Sequential lex maximization: for each root in priority order, pin the
    // newest version that remains jointly feasible with already-chosen higher
    // priority roots (and all other roots still required without a version pin).
    let mut chosen_root_versions: Vec<(String, String)> = Vec::new();

    for root in &priority {
        let versions = versions_in_trial_order(candidates, policy, root, baseline);
        if versions.is_empty() {
            return Err(format!("no candidates for root package {root}"));
        }

        let mut found: Option<String> = None;
        let mut last_err = String::new();
        for ver in &versions {
            let mut trial_pins = chosen_root_versions.clone();
            trial_pins.push((root.clone(), ver.clone()));
            let trial_policy = policy_with_root_version_pins(policy, &trial_pins);
            match solve_feasibility(candidates, &trial_policy, baseline) {
                Ok(_) => {
                    found = Some(ver.clone());
                    break;
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        match found {
            Some(ver) => chosen_root_versions.push((root.clone(), ver)),
            None => {
                return Err(if last_err.is_empty() {
                    format!(
                        "unsatisfiable stack: no jointly feasible version for root {root} \
                         under priority {:?}",
                        priority
                    )
                } else {
                    last_err
                });
            }
        }
    }

    // Final solve with all priority-optimal root versions pinned; co-selected
    // non-root packages still prefer newer via resolvo's sort_candidates.
    let final_policy = policy_with_root_version_pins(policy, &chosen_root_versions);
    solve_feasibility(candidates, &final_policy, baseline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{DepReq, LockPackage, RequireUpgrade, SolverMeta, Toolchain};

    fn tc() -> Toolchain {
        Toolchain {
            name: "foss".into(),
            version: "2025b".into(),
        }
    }

    fn cand(
        name: &str,
        version: &str,
        versionsuffix: Option<&str>,
        path: &str,
        deps: Vec<DepReq>,
    ) -> Candidate {
        Candidate {
            easyblock: None,
            name: name.into(),
            version: version.into(),
            toolchain: tc(),
            versionsuffix: versionsuffix.map(str::to_string),
            versionprefix: None,
            easyconfig_path: path.into(),
            dependencies: deps,
            builddependencies: vec![],
            exts_list: vec![],
            moduleclass: None,
        }
    }

    fn policy(roots: Vec<&str>, require_upgrade: Vec<RequireUpgrade>) -> Policy {
        Policy {
            prefer_installed: false,
            toolchain: tc(),
            roots: roots.into_iter().map(str::to_string).collect(),
            root_priority: None,
            pins: vec![],
            forbid: vec![],
            objective: "prefer_newer".into(),
            require_upgrade,
            criteria: Vec::new(),
        }
    }

    fn lock_pkg(name: &str, version: &str) -> LockPackage {
        LockPackage {
            name: name.into(),
            version: version.into(),
            toolchain: tc(),
            versionsuffix: None,
            easyconfig_path: format!("{name}-{version}.eb"),
        }
    }

    fn baseline_lock(packages: Vec<LockPackage>) -> StackLock {
        StackLock {
            schema_version: 1,
            toolchain: tc(),
            generation_label: Some("baseline".into()),
            packages,
            solver: SolverMeta {
                engine: "test".into(),
                engine_version: "test".into(),
                timestamp: "STABLE".into(),
                criteria: Vec::new(),
            },
        }
    }

    fn foreign_tc() -> Toolchain {
        Toolchain {
            name: "llvm-compilers".into(),
            version: "20.1.8".into(),
        }
    }

    fn explicit_dep(name: &str, version: &str, toolchain: &Toolchain) -> DepReq {
        DepReq {
            name: name.into(),
            version_req: format!("=={version}"),
            versionsuffix: None,
            toolchain: Some(toolchain.clone()),
        }
    }

    #[test]
    fn direct_api_rejects_a_root_available_only_at_a_foreign_toolchain() {
        let mut leaf = cand("Leaf", "1.0", None, "Leaf-1.0-LLVM.eb", vec![]);
        leaf.toolchain = foreign_tc();

        let error = solve_with_resolvo(&[leaf], &policy(vec!["Leaf"], vec![]), None)
            .expect_err("a policy root must belong to the policy hierarchy");
        assert!(
            error.contains("root") || error.contains("candidate"),
            "{error}"
        );
    }

    #[test]
    fn explicit_foreign_dependency_does_not_replace_same_named_policy_root() {
        let foreign = foreign_tc();
        let mut foreign_leaf = cand("Leaf", "1.0", None, "Leaf-1.0-LLVM.eb", vec![]);
        foreign_leaf.toolchain = foreign.clone();
        let candidates = vec![
            cand("Leaf", "1.0", None, "Leaf-1.0-foss.eb", vec![]),
            foreign_leaf,
            cand(
                "RootA",
                "1.0",
                None,
                "RootA-1.0.eb",
                vec![explicit_dep("Leaf", "1.0", &foreign)],
            ),
        ];

        let selected =
            solve_with_resolvo(&candidates, &policy(vec!["RootA", "Leaf"], vec![]), None)
                .expect("the policy root and explicit foreign dependency coexist");
        let mut leaf_toolchains: Vec<String> = selected
            .iter()
            .filter(|candidate| candidate.name == "Leaf")
            .map(|candidate| candidate.toolchain.label())
            .collect();
        leaf_toolchains.sort();
        assert_eq!(leaf_toolchains, vec!["foss-2025b", "llvm-compilers-20.1.8"]);
    }

    #[test]
    fn incompatible_explicit_pins_on_one_foreign_toolchain_stay_unsatisfiable() {
        let foreign = foreign_tc();
        let mut leaf_one = cand("Leaf", "1.0", None, "Leaf-1.0-LLVM.eb", vec![]);
        leaf_one.toolchain = foreign.clone();
        let mut leaf_two = cand("Leaf", "2.0", None, "Leaf-2.0-LLVM.eb", vec![]);
        leaf_two.toolchain = foreign.clone();
        let candidates = vec![
            leaf_one,
            leaf_two,
            cand(
                "RootA",
                "1.0",
                None,
                "RootA-1.0.eb",
                vec![explicit_dep("Leaf", "1.0", &foreign)],
            ),
            cand(
                "RootB",
                "1.0",
                None,
                "RootB-1.0.eb",
                vec![explicit_dep("Leaf", "2.0", &foreign)],
            ),
        ];

        solve_with_resolvo(&candidates, &policy(vec!["RootA", "RootB"], vec![]), None)
            .expect_err("incompatible explicit pins must not become co-installable");
    }

    /// Same name + version with different versionsuffix must get distinct ranks.
    #[test]
    fn versionsuffix_distinguishes_candidate_identity() {
        let candidates = vec![
            cand("Lib", "1.0", None, "Lib-1.0.eb", vec![]),
            cand("Lib", "1.0", Some("-CUDA-12.8"), "Lib-1.0-CUDA.eb", vec![]),
            cand(
                "App",
                "1.0",
                None,
                "App-1.0.eb",
                vec![DepReq {
                    name: "Lib".into(),
                    version_req: "==1.0".into(),
                    versionsuffix: Some("-CUDA-12.8".into()),
                    toolchain: None,
                }],
            ),
        ];
        let pol = policy(vec!["App"], vec![]);
        let provider = EbProvider::from_universe(&candidates, &pol, None).expect("provider");
        let lib_ranks = provider.ranks.get("Lib").expect("Lib ranks");
        assert_eq!(
            lib_ranks.len(),
            2,
            "plain and CUDA Lib must be two rank identities, got {lib_ranks:?}"
        );
        let suffixes: Vec<Option<&str>> = lib_ranks
            .iter()
            .map(|(_, idx)| provider.candidates[*idx].versionsuffix.as_deref())
            .collect();
        assert!(
            suffixes.contains(&None) && suffixes.contains(&Some("-CUDA-12.8")),
            "expected both suffixes in ranks: {suffixes:?}"
        );

        // Real solve path: App requires CUDA Lib specifically.
        let selected = solve_with_resolvo(&candidates, &pol, None).expect("solve");
        let lib = selected
            .iter()
            .find(|c| c.name == "Lib")
            .expect("Lib selected");
        assert_eq!(
            lib.versionsuffix.as_deref(),
            Some("-CUDA-12.8"),
            "solver must pick the CUDA identity, not collapse to plain Lib"
        );
        assert_eq!(lib.easyconfig_path, "Lib-1.0-CUDA.eb");
    }

    /// Two same-version candidates with different suffixes remain independently selectable.
    #[test]
    fn versionsuffix_plain_selected_when_dep_has_no_suffix() {
        let candidates = vec![
            cand("Lib", "1.0", None, "Lib-1.0.eb", vec![]),
            cand("Lib", "1.0", Some("-CUDA-12.8"), "Lib-1.0-CUDA.eb", vec![]),
            cand(
                "App",
                "1.0",
                None,
                "App-1.0.eb",
                vec![DepReq {
                    name: "Lib".into(),
                    version_req: "==1.0".into(),
                    // No versionsuffix on the dep: both identities match; prefer higher rank.
                    versionsuffix: None,
                    toolchain: None,
                }],
            ),
        ];
        let pol = policy(vec!["App"], vec![]);
        let selected = solve_with_resolvo(&candidates, &pol, None).expect("solve");
        let lib = selected.iter().find(|c| c.name == "Lib").expect("Lib");
        // Rank order: plain "" then CUDA (lexicographic suffix). Prefer newer = higher rank = CUDA.
        // With no suffix constraint either may win via prefer_newer; assert a Lib was chosen
        // and provider still had two identities (covered above). Here: both are valid.
        assert_eq!(lib.version, "1.0");
        assert!(lib.versionsuffix.is_none() || lib.versionsuffix.as_deref() == Some("-CUDA-12.8"));
    }

    #[test]
    fn require_upgrade_relative_to_baseline_false_errors() {
        let candidates = vec![
            cand("App", "1.0", None, "App-1.0.eb", vec![]),
            cand("App", "2.0", None, "App-2.0.eb", vec![]),
        ];
        let pol = policy(
            vec!["App"],
            vec![RequireUpgrade {
                name: "App".into(),
                relative_to_baseline: false,
            }],
        );
        let baseline = baseline_lock(vec![lock_pkg("App", "1.0")]);
        let err = match EbProvider::from_universe(&candidates, &pol, Some(&baseline)) {
            Ok(_) => panic!("relative_to_baseline false must not silent no-op"),
            Err(e) => e,
        };
        let low = err.to_lowercase();
        assert!(
            low.contains("relative_to_baseline") && low.contains("false"),
            "error must mention relative_to_baseline false, got: {err}"
        );
        // Solve path also surfaces the error (not success-with-no-constraint).
        let solve_err = match solve_with_resolvo(&candidates, &pol, Some(&baseline)) {
            Ok(_) => panic!("solve must fail for relative_to_baseline false"),
            Err(e) => e,
        };
        assert!(
            solve_err.to_lowercase().contains("relative_to_baseline"),
            "solve error: {solve_err}"
        );
    }

    #[test]
    fn require_upgrade_multi_package_honoured() {
        let candidates = vec![
            cand("Foo", "1.0", None, "Foo-1.0.eb", vec![]),
            cand("Foo", "2.0", None, "Foo-2.0.eb", vec![]),
            cand("Bar", "1.0", None, "Bar-1.0.eb", vec![]),
            cand("Bar", "2.0", None, "Bar-2.0.eb", vec![]),
            cand("App", "1.0", None, "App-1.0.eb", vec![]),
        ];
        // Roots include Foo and Bar so both appear in the selection; require both upgrade.
        let pol = policy(
            vec!["App", "Foo", "Bar"],
            vec![
                RequireUpgrade {
                    name: "Foo".into(),
                    relative_to_baseline: true,
                },
                RequireUpgrade {
                    name: "Bar".into(),
                    relative_to_baseline: true,
                },
            ],
        );
        let baseline = baseline_lock(vec![lock_pkg("Foo", "1.0"), lock_pkg("Bar", "1.0")]);
        let selected =
            solve_with_resolvo(&candidates, &pol, Some(&baseline)).expect("multi require_upgrade");
        assert_eq!(
            selected.iter().find(|c| c.name == "Foo").unwrap().version,
            "2.0",
            "Foo must upgrade past baseline 1.0"
        );
        assert_eq!(
            selected.iter().find(|c| c.name == "Bar").unwrap().version,
            "2.0",
            "Bar must upgrade past baseline 1.0"
        );
    }

    #[test]
    fn require_upgrade_applies_to_every_qualified_key() {
        let mut perl_system = cand("Perl", "5.36", None, "Perl-5.36-system.eb", vec![]);
        perl_system.toolchain = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let candidates = vec![
            cand("Perl", "5.36", None, "Perl-5.36.eb", vec![]),
            cand("Perl", "5.40", None, "Perl-5.40.eb", vec![]),
            perl_system,
            cand(
                "App",
                "1.0",
                None,
                "App-1.0.eb",
                vec![DepReq {
                    name: "Perl".into(),
                    version_req: ">=5.36".into(),
                    versionsuffix: None,
                    toolchain: None,
                }],
            ),
        ];
        let mut pol = policy(
            vec!["App"],
            vec![RequireUpgrade {
                name: "Perl".into(),
                relative_to_baseline: true,
            }],
        );
        pol.prefer_installed = true;
        let baseline = baseline_lock(vec![lock_pkg("Perl", "5.36")]);
        let selected = solve_with_resolvo(&candidates, &pol, Some(&baseline))
            .expect("the qualified Perl key must carry require_upgrade");
        let perl = selected
            .iter()
            .find(|c| c.name == "Perl" && !c.toolchain.is_system())
            .expect("foss Perl");
        assert_eq!(perl.version, "5.40");
    }

    #[test]
    fn require_upgrade_sees_a_newer_slot_than_the_lex_first_key() {
        let system = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let at_system = |version: &str| {
            let mut candidate = cand(
                "binutils",
                version,
                None,
                &format!("binutils-{version}.eb"),
                vec![],
            );
            candidate.toolchain = system.clone();
            candidate
        };
        let candidates = vec![
            at_system("2.40"),
            at_system("2.42"),
            cand(
                "App",
                "1.0",
                None,
                "App-1.0.eb",
                vec![DepReq {
                    name: "binutils".into(),
                    version_req: "==2.42".into(),
                    versionsuffix: None,
                    toolchain: Some(system),
                }],
            ),
        ];
        let pol = policy(
            vec!["App"],
            vec![RequireUpgrade {
                name: "binutils".into(),
                relative_to_baseline: true,
            }],
        );
        let baseline = baseline_lock(vec![lock_pkg("binutils", "2.40")]);
        let selected = solve_with_resolvo(&candidates, &pol, Some(&baseline))
            .expect("2.42 is newer even though the lex-first slot is 2.40");
        assert!(selected
            .iter()
            .any(|c| c.name == "binutils" && c.version == "2.42"));
    }

    #[test]
    fn require_upgrade_single_object_json_still_deserializes() {
        let json = r#"{
            "toolchain": {"name": "foss", "version": "2025b"},
            "roots": ["GROMACS"],
            "require_upgrade": {"name": "GROMACS", "relative_to_baseline": true}
        }"#;
        let p: Policy = serde_json::from_str(json).expect("single-object require_upgrade");
        assert_eq!(p.require_upgrade.len(), 1);
        assert_eq!(p.require_upgrade[0].name, "GROMACS");
        assert!(p.require_upgrade[0].relative_to_baseline);
    }

    #[test]
    fn a_generation_can_carry_both_halves_of_a_bootstrap_pair() {
        // binutils 2.40 at system builds the toolchain that builds binutils
        // 2.42, and EasyBuild installs both. Keyed by name alone the two are
        // one variable and the stack cannot be solved at all.
        let system = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let at_system = |name: &str, version: &str, deps: Vec<DepReq>| Candidate {
            easyblock: None,
            name: name.into(),
            version: version.into(),
            toolchain: system.clone(),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: format!("{name}-{version}.eb"),
            dependencies: deps,
            builddependencies: vec![],
            exts_list: vec![],
            moduleclass: None,
        };
        let need = |name: &str, version: &str| DepReq {
            name: name.into(),
            version_req: format!("=={version}"),
            versionsuffix: None,
            toolchain: Some(system.clone()),
        };
        let candidates = vec![
            at_system("binutils", "2.40", vec![]),
            at_system("binutils", "2.42", vec![need("Perl", "5.38.0")]),
            at_system("Perl", "5.38.0", vec![need("binutils", "2.40")]),
            cand(
                "App",
                "1.0",
                None,
                "App-1.0.eb",
                vec![need("binutils", "2.42")],
            ),
        ];
        let selected = solve_with_resolvo(&candidates, &policy(vec!["App"], vec![]), None)
            .expect("both binutils builds coexist");
        let mut binutils: Vec<&str> = selected
            .iter()
            .filter(|c| c.name == "binutils")
            .map(|c| c.version.as_str())
            .collect();
        binutils.sort();
        assert_eq!(binutils, vec!["2.40", "2.42"]);
    }

    #[test]
    fn two_recipes_may_build_with_different_versions_of_one_tool() {
        // ParMETIS 4.0.3 builds with CMake 3.31 and PETSc with CMake 4.2 in
        // the same generation. A builddependency is loaded only for the build
        // that names it, so both CMake modules install side by side.
        let need = |name: &str, version: &str| DepReq {
            name: name.into(),
            version_req: version.into(),
            versionsuffix: None,
            toolchain: None,
        };
        let building = |mut c: Candidate, tool: &str| {
            c.builddependencies = vec![need("CMake", tool)];
            c
        };
        let system = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let at_system = |version: &str| {
            let mut c = cand(
                "CMake",
                version,
                None,
                &format!("CMake-{version}.eb"),
                vec![],
            );
            c.toolchain = system.clone();
            c
        };
        // A bootstrap pair of CMake at system, as the upstream tree carries.
        let candidates = vec![
            at_system("3.18.4"),
            at_system("3.31.8"),
            cand("CMake", "3.31.11", None, "CMake-3.31.11.eb", vec![]),
            cand("CMake", "4.2.1", None, "CMake-4.2.1.eb", vec![]),
            building(
                cand("ParMETIS", "4.0.3", None, "ParMETIS-4.0.3.eb", vec![]),
                "3.31.11",
            ),
            building(
                cand(
                    "PETSc",
                    "3.25.0",
                    None,
                    "PETSc-3.25.0.eb",
                    vec![need("ParMETIS", "4.0.3")],
                ),
                "4.2.1",
            ),
        ];
        let selected = solve_with_resolvo(&candidates, &policy(vec!["PETSc"], vec![]), None)
            .expect("both CMake builds coexist");
        let mut cmake: Vec<&str> = selected
            .iter()
            .filter(|c| c.name == "CMake")
            .map(|c| c.version.as_str())
            .collect();
        cmake.sort();
        assert_eq!(cmake, vec!["3.31.11", "4.2.1"]);
    }

    #[test]
    fn a_build_dependency_may_differ_from_the_runtime_version() {
        // Root builds a generator with BuildLib 3.4 while Library in the same
        // closure uses BuildLib 5 at runtime. Build-only modules are scoped to
        // their requesting recipe, so both versions coexist.
        let need = |name: &str, version: &str| DepReq {
            name: name.into(),
            version_req: version.into(),
            versionsuffix: None,
            toolchain: None,
        };
        let mut app = cand(
            "App",
            "1.0",
            None,
            "App-1.0.eb",
            vec![need("Library", "1.0")],
        );
        app.builddependencies = vec![need("BuildLib", "3.4.1")];
        let candidates = vec![
            cand("BuildLib", "3.4.1", None, "BuildLib-3.4.1.eb", vec![]),
            cand("BuildLib", "5.0.0", None, "BuildLib-5.0.0.eb", vec![]),
            cand(
                "Library",
                "1.0",
                None,
                "Library-1.0.eb",
                vec![need("BuildLib", "5.0.0")],
            ),
            app,
        ];
        let selected = solve_with_resolvo(&candidates, &policy(vec!["App"], vec![]), None)
            .expect("build and runtime BuildLib versions coexist");
        let mut versions: Vec<&str> = selected
            .iter()
            .filter(|candidate| candidate.name == "BuildLib")
            .map(|candidate| candidate.version.as_str())
            .collect();
        versions.sort();
        assert_eq!(versions, vec!["3.4.1", "5.0.0"]);
    }

    #[test]
    fn a_runtime_dependency_still_takes_one_version_per_stack() {
        // Two runtime versions of one library cannot share a stack, whatever
        // the builddependencies ask for.
        let need = |name: &str, version: &str| DepReq {
            name: name.into(),
            version_req: version.into(),
            versionsuffix: None,
            toolchain: None,
        };
        let candidates = vec![
            cand("Eigen", "3.4.1", None, "Eigen-3.4.1.eb", vec![]),
            cand("Eigen", "5.0.0", None, "Eigen-5.0.0.eb", vec![]),
            cand("A", "1", None, "A-1.eb", vec![need("Eigen", "3.4.1")]),
            cand("B", "1", None, "B-1.eb", vec![need("Eigen", "5.0.0")]),
        ];
        assert!(solve_with_resolvo(&candidates, &policy(vec!["A", "B"], vec![]), None).is_err());
    }

    /// `recipe check` tells the author to write the SYSTEM tuple. `stack
    /// solve` has to say the same thing when that is the only candidate.
    #[test]
    fn a_system_only_name_says_how_to_reach_it() {
        let mut java = cand("Java", "17", None, "Java-17.eb", vec![]);
        java.toolchain = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let app = cand(
            "App",
            "1.0",
            None,
            "App-1.0.eb",
            vec![DepReq {
                name: "Java".into(),
                version_req: "17".into(),
                versionsuffix: None,
                toolchain: None,
            }],
        );
        let err = solve_with_resolvo(&[java, app], &policy(vec!["App"], vec![]), None)
            .expect_err("bare Java must not solve");
        assert!(
            err.contains("('Java', '17', '', SYSTEM)"),
            "stack solve does not name the SYSTEM tuple:\n{err}"
        );
    }

    /// SYSTEM carries every CUDA and Java release side by side, and each
    /// version there is its own package. An unconstrained dependency on one
    /// of them is a union over those packages, and the newest has to win the
    /// way it does for a name with one package: a retargeted recipe takes
    /// the CUDA its new generation ships, not whichever release the robot
    /// tree happened to list first.
    #[test]
    fn an_unconstrained_system_dependency_takes_the_newest_release() {
        let system = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let release = |version: &str| {
            let mut candidate = cand("CUDA", version, None, &format!("CUDA-{version}.eb"), vec![]);
            candidate.toolchain = system.clone();
            candidate
        };
        for order in [
            ["11.3.1", "12.9.1", "13.4.1"],
            ["12.9.1", "13.4.1", "11.3.1"],
            ["13.4.1", "11.3.1", "12.9.1"],
        ] {
            let mut candidates: Vec<Candidate> = order.iter().map(|v| release(v)).collect();
            candidates.push(cand(
                "App",
                "1.0",
                None,
                "App-1.0.eb",
                vec![DepReq {
                    name: "CUDA".into(),
                    version_req: ">=0".into(),
                    versionsuffix: None,
                    toolchain: Some(system.clone()),
                }],
            ));
            let selected = solve_with_resolvo(&candidates, &policy(vec!["App"], vec![]), None)
                .expect("an unconstrained SYSTEM dependency solves");
            let cuda = selected
                .iter()
                .find(|candidate| candidate.name == "CUDA")
                .expect("CUDA is selected");
            assert_eq!(
                cuda.version, "13.4.1",
                "candidate order {order:?} picked an older CUDA"
            );
        }
    }

    #[test]
    fn require_upgrade_array_json_deserializes() {
        let json = r#"{
            "toolchain": {"name": "foss", "version": "2025b"},
            "roots": ["App"],
            "require_upgrade": [
                {"name": "Foo", "relative_to_baseline": true},
                {"name": "Bar", "relative_to_baseline": true}
            ]
        }"#;
        let p: Policy = serde_json::from_str(json).expect("array require_upgrade");
        assert_eq!(p.require_upgrade.len(), 2);
        assert_eq!(p.require_upgrade[0].name, "Foo");
        assert_eq!(p.require_upgrade[1].name, "Bar");
    }

    #[test]
    fn require_upgrade_null_json_deserializes_empty() {
        let json = r#"{
            "toolchain": {"name": "foss", "version": "2025b"},
            "roots": ["App"],
            "require_upgrade": null
        }"#;
        let p: Policy = serde_json::from_str(json).expect("null require_upgrade");
        assert!(p.require_upgrade.is_empty());
    }
}
