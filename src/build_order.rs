//! The order to build a set of easyconfigs in, as a graph problem.
//!
//! This is deliberately not [`crate::select`]. Choosing which versions a site
//! should carry is a constraint problem with one answer per package name, and
//! that is what a *stack* is. Sequencing a build is a different question: given
//! what the recipes already pin, in what order can they be built. Mokhov,
//! Mitchell and Peyton Jones separate exactly these two concerns, the task
//! description from the scheduler, in doi:10.1145/3236774, and conflating them
//! is why asking the stack solver for a build order produced conflicts that
//! were policy decisions rather than facts about the recipes.
//!
//! So a node here is a whole module, name and version and toolchain and
//! versionsuffix together, the way a functional deployment model keys a
//! package by its full identity and lets several coexist
//! (doi:10.1017/s0956796810000195). Two versions of binutils on the system
//! toolchain, or Perl at GCCcore and at SYSTEM, are two nodes. The package
//! key in [`crate::resolvo_provider`] gives those the same distinct names
//! `stack solve` uses, because EasyBuild installs them side by side
//! (doi:10.1145/2522920.2522927). A build-only tool such as CMake is the same
//! kind of node: EasyBuild loads it only while the recipe that names it builds.
//!
//! A runtime dependency does not coexist that way. `stack solve` keeps one
//! version of that name at one toolchain, and it rejects a closure where no
//! candidate satisfies every such requirement. Eigen 3.4.1 required by one
//! recipe and Eigen 5.0.0 required by another is that closure. [`build_order`]
//! refuses it before an order is written, and the error names each requester
//! and the version it resolved. The order does not repin a recipe. Choosing
//! which pin to keep would be the policy decision this module leaves to the
//! solver, and an exact pin the other recipe does not accept has no version
//! the solver can keep.
//!
//! What remains is a choice function for requirements that admit more than one
//! candidate, and a topological sort. Both are deterministic, so the same tree
//! and the same roots give the same order every time.
//!
//! The graph is petgraph's, and the algorithms are its own rather than
//! hand-rolled: `toposort` for the order, `tarjan_scc` to name every cycle in
//! full when there is one, and `greedy_feedback_arc_set` to say which edges
//! would break it. daggy was the other candidate and refuses a cyclic graph at
//! insertion, returning `WouldCycle` for the edge that closed it. That is the
//! wrong shape here: an easyconfig tree genuinely contains bootstrap cycles,
//! and the useful answer names the whole cycle rather than the one edge that
//! happened to be added last.

use crate::domain::{Candidate, DepReq};
use crate::version::{cmp_version, matches_req};
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// A module's full identity, which is what makes two builds the same build.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModuleKey {
    /// Package name.
    pub name: String,
    /// Version as the easyconfig states it.
    pub version: String,
    /// Toolchain, written as EasyBuild names it in a module.
    pub toolchain: String,
    /// Versionsuffix, empty when the recipe has none.
    pub versionsuffix: String,
}

impl ModuleKey {
    /// The key for one candidate.
    ///
    /// Built only from fields on `candidate` (no filesystem reads). The
    /// version segment is the EasyBuild install stem (`versionprefix` + bare
    /// `version`). Toolchain spelling follows EasyBuild 5.4.2: only the exact
    /// name `system` is the system toolchain; `dummy` keeps `dummy-<version>`
    /// in the key, as `det_full_ec_version` does.
    pub fn of(candidate: &Candidate) -> Self {
        Self {
            name: candidate.name.clone(),
            version: candidate.install_version_stem(),
            toolchain: if crate::robot_lookup::is_module_system_toolchain(&candidate.toolchain) {
                "system".to_string()
            } else {
                format!(
                    "{}-{}",
                    candidate.toolchain.name, candidate.toolchain.version
                )
            },
            versionsuffix: candidate.versionsuffix.clone().unwrap_or_default(),
        }
    }
}

impl std::fmt::Display for ModuleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}-{}-{}{}",
            self.name, self.version, self.toolchain, self.versionsuffix
        )
    }
}

/// Why one build has to happen before another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edge {
    /// The dependent loads it at run time.
    Runtime,
    /// The dependent needs it present to build.
    Build,
    /// The dependent is built *with* it: its toolchain, which no easyconfig
    /// lists among its dependencies because EasyBuild reads it off the
    /// `toolchain` line instead.
    Toolchain,
}

impl std::fmt::Display for Edge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime => write!(f, "runtime"),
            Self::Build => write!(f, "build"),
            Self::Toolchain => write!(f, "toolchain"),
        }
    }
}

/// How one module uses another.
///
/// A module listed in both `dependencies` and `builddependencies` is
/// [`UseKind::Runtime`]. The runtime edge is the shared-library link, so
/// "builddependency only" means the runtime list does not name it.
/// [`UseKind::Toolchain`] is the `toolchain` line. The resolver records it
/// because the build needs the toolchain first. It is not a link to a
/// patched library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UseKind {
    /// Listed in `dependencies`.
    Runtime,
    /// Listed in `builddependencies` and not in `dependencies`.
    BuildOnly,
    /// This module's name and version appear in the bundle's `exts_list`.
    Extension,
    /// The dependent is built with this module as its toolchain.
    Toolchain,
}

impl std::fmt::Display for UseKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime => write!(f, "runtime"),
            Self::BuildOnly => write!(f, "builddependency"),
            Self::Extension => write!(f, "extension"),
            Self::Toolchain => write!(f, "toolchain"),
        }
    }
}

/// One module that uses another, and the kind of use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReverseUse {
    /// The module that does the using.
    pub dependent: ModuleKey,
    /// How it uses the dependency.
    pub kind: UseKind,
}

/// A module the reverse walk reached, and the edge that reached it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureStep {
    /// The module that has to be rebuilt when the start changes.
    pub module: ModuleKey,
    /// How `module` uses the previous module on the walk.
    pub kind: UseKind,
    /// Modules between the start and `module`, nearest to the start first.
    pub via: Vec<ModuleKey>,
}

/// The build graph: an edge runs from a dependency to what needs it, so a
/// topological order is already the order to build in.
pub type BuildGraph = DiGraph<ModuleKey, Edge>;

/// Why an order could not be produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderError {
    /// No package of that name is in the tree.
    UnknownRoot {
        /// What was asked for.
        requested: String,
        /// Names close enough to be worth offering.
        suggestions: Vec<String>,
    },
    /// The package exists; that version of it does not.
    NoSuchVersion {
        /// The package name, which was found.
        name: String,
        /// The requirement that matched nothing.
        requirement: String,
        /// What the tree does carry, newest first.
        available: Vec<String>,
    },
    /// A requirement matches nothing, with the module that stated it.
    Unsatisfied {
        /// The module whose dependency could not be met.
        from: ModuleKey,
        /// The dependency as the recipe wrote it.
        requirement: String,
        /// Versions of that package the tree carries.
        available: Vec<String>,
    },
    /// The graph has a cycle. Every module in the strongly connected
    /// component is named, not just the edge that happened to close it, since
    /// a bootstrap chain is broken by choosing where to cut the whole loop.
    Cycle(Vec<ModuleKey>),
    /// Runtime requirements of one name at one toolchain disagree, and no
    /// candidate satisfies all of them. `stack solve` rejects that closure.
    /// The order does not pick a winner.
    RuntimeVersions(Vec<RuntimeConflict>),
}

/// One recipe whose runtime dependency resolved to a version in a conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePin {
    /// The module that stated the requirement.
    pub requester: ModuleKey,
    /// The version requirement as the recipe wrote it, such as `==3.4.1`.
    pub requirement: String,
    /// The version that requirement resolved to.
    pub resolved: String,
}

/// Runtime pins of one name at one toolchain that cannot share a stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConflict {
    /// Package name.
    pub name: String,
    /// Toolchain label, `foss-2026.1` or `system`.
    pub toolchain: String,
    /// Who asked, sorted by requester, then requirement, then resolved version.
    pub requests: Vec<RuntimePin>,
}

impl std::fmt::Display for OrderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownRoot {
                requested,
                suggestions,
            } => {
                write!(f, "no package named {requested} in this tree")?;
                if !suggestions.is_empty() {
                    write!(f, ". Did you mean {}?", suggestions.join(", "))?;
                }
                Ok(())
            }
            Self::NoSuchVersion {
                name,
                requirement,
                available,
            } => write!(
                f,
                "{name} has no version matching {requirement}. This tree carries {}",
                summarize(available)
            ),
            Self::Unsatisfied {
                from,
                requirement,
                available,
            } => {
                write!(f, "{from} requires {requirement}, which nothing satisfies")?;
                if available.is_empty() {
                    write!(f, ". No package of that name is in this tree")
                } else {
                    write!(f, ". This tree carries {}", summarize(available))
                }
            }
            Self::Cycle(component) => {
                let names: Vec<String> = component.iter().map(ToString::to_string).collect();
                write!(f, "dependency cycle among {}", names.join(", "))
            }
            Self::RuntimeVersions(conflicts) => {
                for (index, conflict) in conflicts.iter().enumerate() {
                    if index > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{conflict}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::fmt::Display for RuntimeConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at {} is required at more than one version, and no version satisfies every runtime requirement. stack order does not choose one: stack solve rejects this closure",
            self.name, self.toolchain
        )?;
        for (index, pin) in self.requests.iter().enumerate() {
            if index == 0 {
                write!(f, ". ")?;
            } else {
                write!(f, "; ")?;
            }
            write!(
                f,
                "{} requires {} {} (resolved {})",
                pin.requester, self.name, pin.requirement, pin.resolved
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for OrderError {}

/// A short, readable list: enough to act on, not a wall of versions.
fn summarize(items: &[String]) -> String {
    const SHOWN: usize = 6;
    if items.len() <= SHOWN {
        return items.join(", ");
    }
    format!(
        "{}, and {} more",
        items[..SHOWN].join(", "),
        items.len() - SHOWN
    )
}

/// Names worth offering when the one asked for is not there.
///
/// Case first, because a wrong capital is the commonest miss in a tree whose
/// names capitalise inconsistently, some shouted, some lowercase, some mixed.
/// Then a prefix, then a single-character typo.
fn near_names(requested: &str, candidates: &[Candidate]) -> Vec<String> {
    let wanted = requested.to_ascii_lowercase();
    let mut names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();

    let mut out: Vec<String> = Vec::new();
    for name in names {
        let lower = name.to_ascii_lowercase();
        if lower == wanted
            || lower.starts_with(&wanted)
            || wanted.starts_with(&lower)
            || within_one_edit(&lower, &wanted)
        {
            out.push(name.to_string());
        }
        if out.len() == 5 {
            break;
        }
    }
    out
}

/// Whether two names differ by at most one insertion, deletion or substitution.
fn within_one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let (long, short) = if a.len() >= b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let mut skipped = false;
    let (mut i, mut j) = (0usize, 0usize);
    while i < long.len() && j < short.len() {
        if long[i] == short[j] {
            i += 1;
            j += 1;
            continue;
        }
        if skipped {
            return false;
        }
        skipped = true;
        if long.len() == short.len() {
            i += 1;
            j += 1;
        } else {
            i += 1;
        }
    }
    true
}

/// Which candidate to take when a requirement admits several.
///
/// Sequencing does not decide policy, so this is deliberately small: the
/// question is only which of the admissible builds the order should contain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Choice {
    /// Newest version wins, which matches what a recipe means by `>=`.
    #[default]
    Newest,
    /// Oldest admissible version, for reproducing what an old tree built.
    Oldest,
}

/// Between the software version and the toolchain name, and between the
/// toolchain name and the toolchain version, in an installed module version.
pub(crate) const MODULE_VERSION_TOOLCHAIN_SEPARATOR: &str = "-";

/// The part of a module name after the `/`: install stem, then the toolchain
/// unless it is the system one, then the versionsuffix.
///
/// [`installed_module_version`] is the same string. EasyBuild 5.4.2: only the
/// exact name `system` contributes no toolchain segment.
fn module_version(candidate: &Candidate) -> String {
    let sep = MODULE_VERSION_TOOLCHAIN_SEPARATOR;
    let toolchain = if crate::robot_lookup::is_module_system_toolchain(&candidate.toolchain) {
        String::new()
    } else {
        format!(
            "{sep}{}{sep}{}",
            candidate.toolchain.name, candidate.toolchain.version
        )
    };
    format!(
        "{}{toolchain}{}",
        candidate.install_version_stem(),
        candidate.versionsuffix.as_deref().unwrap_or("")
    )
}

/// Module version EasyBuild installs for `candidate`.
///
/// The software version, then the toolchain unless it is the system
/// toolchain, then the versionsuffix. `stack shadow` compares a base-stack
/// module version with this spelling.
pub(crate) fn installed_module_version(candidate: &Candidate) -> String {
    module_version(candidate)
}

/// Whether a candidate satisfies one stated dependency.
///
/// The rules are EasyBuild's: a version requirement, an optional toolchain that
/// names one build and no other, and an optional versionsuffix.
pub(crate) fn satisfies(candidate: &Candidate, dep: &DepReq) -> bool {
    if candidate.name != dep.name {
        return false;
    }
    // A dependency names a module, and a module name puts the toolchain where
    // a reader of the tuple would not expect it: intel-2016b asks for binutils
    // 2.26 with versionsuffix -GCCcore-5.4.0, and what provides it is binutils
    // 2.26 built at GCCcore-5.4.0 carrying no versionsuffix at all. Comparing
    // whole module names accepts that without loosening anything, because it
    // is string equality rather than a relaxed match.
    if let Some(pinned) = dep.version_req.strip_prefix("==") {
        let wanted = format!("{pinned}{}", dep.versionsuffix.as_deref().unwrap_or(""));
        let toolchain_ok = match dep.toolchain.as_ref() {
            None => true,
            Some(want) => {
                crate::hierarchy::toolchains_match(&candidate.toolchain, want)
                    || (crate::hierarchy::is_system_toolchain(want)
                        && dep.versionsuffix.as_deref().is_some_and(|s| !s.is_empty()))
            }
        };
        if toolchain_ok && module_version(candidate) == wanted {
            return true;
        }
    }
    let stem = candidate.install_version_stem();
    let got_vs = candidate.versionsuffix.as_deref().unwrap_or("");
    let want_vs = dep.versionsuffix.as_deref().unwrap_or("");
    let combined_match = dep.versionsuffix.is_none()
        && !got_vs.is_empty()
        && crate::version::requirement_is_exact(&dep.version_req)
        && matches_req(&format!("{stem}{got_vs}"), &dep.version_req);
    if !dep.version_req.is_empty() {
        // A dependency may name the install stem (versionprefix + version), or
        // that stem with the versionsuffix run onto it, because that is what
        // the module ends up called: foss-2019a asks for GCC 8.2.0-2.31.1, and
        // the recipe that provides it is version 8.2.0 with versionsuffix
        // -2.31.1; a recipe that asks for mpp-1.0 selects the Mol with
        // versionprefix mpp- and bare version 1.0. Bare `candidate.version`
        // stays for SBOM/metadata and is not what dependency matching uses
        // when a prefix is present.
        if !matches_req(&stem, &dep.version_req) && !combined_match {
            return false;
        }
    }
    if let Some(want) = dep.toolchain.as_ref() {
        if !crate::hierarchy::toolchains_match(&candidate.toolchain, want) {
            return false;
        }
    }
    got_vs == want_vs || combined_match
}

/// How far a candidate sits from the recipe that needs it.
///
/// EasyBuild resolves an unpinned dependency inside the recipe's own
/// generation, parent first: the nearest level that has it, not the lowest.
/// A tuple that names a toolchain may reach outside that generation.
/// Without that discipline a closure walks into whatever generation happens
/// to hold the newest matching version, which is how a 2026 root ends up
/// pulling a GCCcore-11.3.0 bootstrap chain and closing a cycle that does
/// not exist within either generation.
fn distance(candidate: &Candidate, recipe: &Candidate, all: &[Candidate]) -> usize {
    if crate::hierarchy::toolchains_match(&candidate.toolchain, &recipe.toolchain) {
        return 0;
    }
    let members = crate::hierarchy::hierarchy_for_with_tree(&recipe.toolchain, None, all)
        .map(|h| h.members)
        .unwrap_or_default();
    // Members run lowest level first, so walking from the recipe downwards
    // gives nearer levels a smaller distance.
    if let Some(at) = members
        .iter()
        .position(|m| crate::hierarchy::toolchains_match(m, &candidate.toolchain))
    {
        let recipe_at = members
            .iter()
            .position(|m| crate::hierarchy::toolchains_match(m, &recipe.toolchain))
            .unwrap_or(members.len());
        if at <= recipe_at {
            return 1 + (recipe_at - at);
        }
    }
    usize::MAX
}

/// Keep the candidates EasyBuild would actually pick a dependency from.
///
/// With minimal toolchains off, the robot searches the recipe's own generation
/// from the parent toolchain downward. A bare tuple does not reach SYSTEM
/// unless the recipe itself is SYSTEM; an explicit `SYSTEM` element does,
/// because [`satisfies`] already kept only that toolchain. That is the same
/// rule as [`crate::resolvo_provider::EbProvider`]'s dependency keys, so
/// `stack order`, pr-overlap, rebuild-set and the reach commands agree with
/// `stack solve` and `recipe check`. A candidate outside the hierarchy is
/// not a fallback: taking it is how a 2026 root pulls a `gompi-2022a` build
/// and then the whole older generation. A dependency that names a toolchain
/// was already limited to that toolchain by [`satisfies`], and that pin is
/// allowed to point outside the generation.
fn within_generation<'a>(
    mut admissible: Vec<&'a Candidate>,
    recipe: &Candidate,
    all: &[Candidate],
    dep: &DepReq,
) -> Vec<&'a Candidate> {
    if dep.toolchain.is_none() {
        admissible.retain(|candidate| {
            crate::hierarchy::bare_dependency_allows_system(&recipe.toolchain, &candidate.toolchain)
        });
    }
    let Some(best) = admissible.iter().map(|c| distance(c, recipe, all)).min() else {
        return admissible;
    };
    if best == usize::MAX && dep.toolchain.is_none() {
        let spells_module = dep.version_req.strip_prefix("==").is_some_and(|pinned| {
            let wanted = format!("{pinned}{}", dep.versionsuffix.as_deref().unwrap_or(""));
            admissible.iter().any(|c| {
                let mv = module_version(c);
                mv == wanted && mv != c.install_version_stem()
            })
        });
        if !spells_module {
            return Vec::new();
        }
    }
    admissible.retain(|c| distance(c, recipe, all) == best);
    admissible
}

fn index_by_name(candidates: &[Candidate]) -> HashMap<&str, Vec<&Candidate>> {
    let mut by_name: HashMap<&str, Vec<&Candidate>> = HashMap::new();
    for candidate in candidates {
        by_name
            .entry(candidate.name.as_str())
            .or_default()
            .push(candidate);
    }
    by_name
}

/// The candidate [`graph_from_keys`] would pick for one dependency tuple.
fn resolve_dep<'a>(
    by_name: &HashMap<&str, Vec<&'a Candidate>>,
    recipe: &Candidate,
    dep: &DepReq,
    choice: Choice,
    all: &'a [Candidate],
) -> Option<&'a Candidate> {
    let named = by_name.get(dep.name.as_str())?;
    let admissible = within_generation(
        named
            .iter()
            .copied()
            .filter(|c| satisfies(c, dep))
            .collect(),
        recipe,
        all,
        dep,
    );
    choose(&admissible, choice)
}

/// Pick one candidate from those a requirement admits.
fn choose<'a>(admissible: &[&'a Candidate], choice: Choice) -> Option<&'a Candidate> {
    admissible.iter().copied().max_by(|a, b| {
        let by_version = cmp_version(&a.version, &b.version);
        let ordered = match choice {
            Choice::Newest => by_version,
            Choice::Oldest => by_version.reverse(),
        };
        // Ties break on the whole key so the answer cannot depend on the
        // order the tree happened to be read in.
        ordered.then_with(|| ModuleKey::of(b).cmp(&ModuleKey::of(a)))
    })
}

/// Build the graph the recipes describe, reachable from `roots`.
///
/// Nodes are whole modules and edges run from a dependency to what needs it.
/// The graph is returned even when it has a cycle, because naming the cycle is
/// more useful than refusing to hand it over.
// The error carries what someone needs to fix the failure: the versions that
// exist, the names that were nearly right. That makes it a large Err variant on
// a path that returns at most once per run, which is a trade worth taking:
// boxing it would save a few bytes and cost every caller a dereference.
#[allow(clippy::result_large_err)]
pub fn build_graph(
    candidates: &[Candidate],
    roots: &[String],
    choice: Choice,
) -> Result<BuildGraph, OrderError> {
    Ok(build_graph_against_installed(candidates, roots, choice, &|_| false)?.0)
}

/// The build graph of `roots`, stopping at modules `is_installed` names.
///
/// The graph is the one [`build_graph`] would build for everything that
/// still has to be built. An installed module is not a node: the robot
/// does not rebuild it, and it does not rebuild what was installed with
/// it. The set is those modules, in key order.
#[allow(clippy::result_large_err)]
pub fn build_graph_against_installed(
    candidates: &[Candidate],
    roots: &[String],
    choice: Choice,
    is_installed: &dyn Fn(&ModuleKey) -> bool,
) -> Result<(BuildGraph, BTreeSet<ModuleKey>), OrderError> {
    let mut starts: Vec<ModuleKey> = Vec::new();
    for root in roots {
        let (name, version_req) = match root.split_once("==") {
            Some((name, version)) => (name, format!("=={version}")),
            None => (root.as_str(), String::new()),
        };
        let admissible: Vec<&Candidate> = candidates
            .iter()
            .filter(|c| {
                c.name == name && (version_req.is_empty() || matches_req(&c.version, &version_req))
            })
            .collect();
        let start = match choose(&admissible, choice) {
            Some(picked) => picked,
            None => {
                let mut of_that_name: Vec<String> = candidates
                    .iter()
                    .filter(|c| c.name == name)
                    .map(|c| c.version.clone())
                    .collect();
                of_that_name.sort_by(|a, b| cmp_version(b, a));
                of_that_name.dedup();
                // A package that exists but not at that version is a different
                // mistake from one that does not exist, and saying which is the
                // difference between a one-line fix and a search.
                return Err(if of_that_name.is_empty() {
                    OrderError::UnknownRoot {
                        requested: name.to_string(),
                        suggestions: near_names(name, candidates),
                    }
                } else {
                    OrderError::NoSuchVersion {
                        name: name.to_string(),
                        requirement: version_req.clone(),
                        available: of_that_name,
                    }
                });
            }
        };
        starts.push(ModuleKey::of(start));
    }
    graph_from_keys_against_installed(candidates, &starts, choice, is_installed)
}

/// The build graph reachable from modules named by their full identity.
///
/// [`build_graph`] takes package names and picks one build of each; this takes
/// the builds themselves, for a caller that already knows which ones it means,
/// as an easystack does when it names easyconfig files. A key with no
/// candidate in the tree is a node with no dependencies.
#[allow(clippy::result_large_err)]
pub fn graph_from_keys(
    candidates: &[Candidate],
    starts: &[ModuleKey],
    choice: Choice,
) -> Result<BuildGraph, OrderError> {
    Ok(graph_from_keys_against_installed(candidates, starts, choice, &|_| false)?.0)
}

/// [`graph_from_keys`], stopping at modules `is_installed` names.
///
/// An installed module is not added, and nothing it depends on is walked.
/// The set is those modules, in key order. A predicate that is never true
/// builds the same graph as [`graph_from_keys`].
#[allow(clippy::result_large_err)]
pub fn graph_from_keys_against_installed(
    candidates: &[Candidate],
    starts: &[ModuleKey],
    choice: Choice,
    is_installed: &dyn Fn(&ModuleKey) -> bool,
) -> Result<(BuildGraph, BTreeSet<ModuleKey>), OrderError> {
    let mut graph: BuildGraph = DiGraph::new();
    let mut index: HashMap<ModuleKey, NodeIndex> = HashMap::new();
    let mut stopped: BTreeSet<ModuleKey> = BTreeSet::new();
    let by_key: BTreeMap<ModuleKey, &Candidate> =
        candidates.iter().map(|c| (ModuleKey::of(c), c)).collect();
    let by_name = index_by_name(candidates);

    let node_for = |graph: &mut BuildGraph,
                    index: &mut HashMap<ModuleKey, NodeIndex>,
                    key: &ModuleKey|
     -> NodeIndex {
        *index
            .entry(key.clone())
            .or_insert_with(|| graph.add_node(key.clone()))
    };
    let mut queue: Vec<ModuleKey> = Vec::new();
    for key in starts {
        if is_installed(key) {
            stopped.insert(key.clone());
            continue;
        }
        node_for(&mut graph, &mut index, key);
        queue.push(key.clone());
    }

    let mut seen: HashSet<ModuleKey> = HashSet::new();
    while let Some(key) = queue.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(candidate) = by_key.get(&key) else {
            continue;
        };
        let dependent = node_for(&mut graph, &mut index, &key);

        // The toolchain a recipe is built with has to exist first, and no
        // easyconfig lists it among its dependencies: EasyBuild reads it off
        // the `toolchain` line. Without this edge a gompi recipe can be
        // ordered ahead of the OpenMPI its toolchain is made of, which reads
        // as a valid order and is not one.
        if !crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
            if let Some(tc) = candidates.iter().find(|c| {
                c.name == candidate.toolchain.name && c.version == candidate.toolchain.version
            }) {
                let tc_key = ModuleKey::of(tc);
                if tc_key != key {
                    if is_installed(&tc_key) {
                        stopped.insert(tc_key);
                    } else {
                        let node = node_for(&mut graph, &mut index, &tc_key);
                        graph.add_edge(node, dependent, Edge::Toolchain);
                        queue.push(tc_key);
                    }
                }
            }
        }

        // Deps are walked in a stable order so the graph, and the order read
        // out of it, are properties of the tree and not of hash iteration.
        let mut deps: Vec<(&DepReq, Edge)> = candidate
            .dependencies
            .iter()
            .map(|d| (d, Edge::Runtime))
            .chain(candidate.builddependencies.iter().map(|d| (d, Edge::Build)))
            .collect();
        deps.sort_by(|(a, _), (b, _)| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.version_req.cmp(&b.version_req))
        });

        for (dep, kind) in deps {
            let Some(picked) = resolve_dep(&by_name, candidate, dep, choice, candidates) else {
                let mut available: Vec<String> = candidates
                    .iter()
                    .filter(|c| c.name == dep.name)
                    .map(|c| format!("{}-{}", c.version, ModuleKey::of(c).toolchain))
                    .collect();
                available.sort();
                available.dedup();
                return Err(OrderError::Unsatisfied {
                    from: key.clone(),
                    requirement: format!("{} {}", dep.name, dep.version_req)
                        .trim()
                        .to_string(),
                    available,
                });
            };
            let dep_key = ModuleKey::of(picked);
            if is_installed(&dep_key) {
                stopped.insert(dep_key);
                continue;
            }
            let node = node_for(&mut graph, &mut index, &dep_key);
            graph.add_edge(node, dependent, kind);
            queue.push(dep_key);
        }
    }
    Ok((graph, stopped))
}

/// The build graph reachable from `starts`, including modules that are already
/// installed.
///
/// [`graph_from_keys`] returns on the first requirement nothing satisfies. A
/// deployed stack still has a graph when one recipe names a dependency the
/// tree cannot fill: that requirement is recorded and the walk continues.
/// Edge kinds are kept. Nothing here is treated as installed. The caller
/// decides which of these modules are on the machine.
pub fn reachable_graph(
    candidates: &[Candidate],
    starts: &[ModuleKey],
    choice: Choice,
) -> (BuildGraph, Vec<UnresolvedRequirement>) {
    let mut graph: BuildGraph = DiGraph::new();
    let mut index: HashMap<ModuleKey, NodeIndex> = HashMap::new();
    let by_key: BTreeMap<ModuleKey, &Candidate> =
        candidates.iter().map(|c| (ModuleKey::of(c), c)).collect();
    let by_name = index_by_name(candidates);
    let mut unresolved: BTreeSet<UnresolvedRequirement> = BTreeSet::new();

    let mut node_for = |graph: &mut BuildGraph, key: &ModuleKey| -> NodeIndex {
        *index
            .entry(key.clone())
            .or_insert_with(|| graph.add_node(key.clone()))
    };

    let mut queue: Vec<ModuleKey> = Vec::new();
    for key in starts {
        if by_key.contains_key(key) {
            node_for(&mut graph, key);
            queue.push(key.clone());
        } else {
            unresolved.insert(UnresolvedRequirement {
                from: key.clone(),
                requirement: key.to_string(),
            });
        }
    }

    let mut seen: HashSet<ModuleKey> = HashSet::new();
    while let Some(key) = queue.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(candidate) = by_key.get(&key) else {
            continue;
        };
        let dependent = node_for(&mut graph, &key);
        if !crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
            if let Some(toolchain) =
                by_name
                    .get(candidate.toolchain.name.as_str())
                    .and_then(|named| {
                        named
                            .iter()
                            .copied()
                            .find(|item| item.version == candidate.toolchain.version)
                    })
            {
                let toolchain_key = ModuleKey::of(toolchain);
                if toolchain_key != key {
                    let node = node_for(&mut graph, &toolchain_key);
                    graph.add_edge(node, dependent, Edge::Toolchain);
                    queue.push(toolchain_key);
                }
            }
        }
        let mut deps: Vec<(&DepReq, Edge)> = candidate
            .dependencies
            .iter()
            .map(|dep| (dep, Edge::Runtime))
            .chain(
                candidate
                    .builddependencies
                    .iter()
                    .map(|dep| (dep, Edge::Build)),
            )
            .collect();
        deps.sort_by(|(left, _), (right, _)| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.version_req.cmp(&right.version_req))
        });
        for (dep, kind) in deps {
            match resolve_dep(&by_name, candidate, dep, choice, candidates) {
                Some(picked) => {
                    let dep_key = ModuleKey::of(picked);
                    let node = node_for(&mut graph, &dep_key);
                    graph.add_edge(node, dependent, kind);
                    queue.push(dep_key);
                }
                None => {
                    unresolved.insert(UnresolvedRequirement {
                        from: key.clone(),
                        requirement: format!("{} {}", dep.name, dep.version_req)
                            .trim()
                            .to_string(),
                    });
                }
            }
        }
    }
    (graph, unresolved.into_iter().collect())
}

/// Who uses each module in `graph`.
///
/// Edges in the graph run from a dependency to the module that needs it, so
/// the reverse of that edge is one entry here. A pair that has both a runtime
/// edge and a build edge is recorded once, as [`UseKind::Runtime`]. A
/// builddependency with no runtime edge is [`UseKind::BuildOnly`].
///
/// `exts_list` is not a dependency tuple, so it is not a graph edge. A bundle
/// whose extension name and version match a module in the graph gets an
/// [`UseKind::Extension`] entry from that module to the bundle. The toolchain
/// is the bundle's: an extension is built as part of the bundle.
pub fn reverse_index(
    graph: &BuildGraph,
    candidates: &[Candidate],
) -> BTreeMap<ModuleKey, Vec<ReverseUse>> {
    let mut flags: BTreeMap<(ModuleKey, ModuleKey), (bool, bool, bool)> = BTreeMap::new();
    for edge in graph.edge_references() {
        let dependency = graph[edge.source()].clone();
        let dependent = graph[edge.target()].clone();
        let slot = flags.entry((dependency, dependent)).or_default();
        match edge.weight() {
            Edge::Runtime => slot.0 = true,
            Edge::Build => slot.1 = true,
            Edge::Toolchain => slot.2 = true,
        }
    }

    let mut out: BTreeMap<ModuleKey, Vec<ReverseUse>> = BTreeMap::new();
    for node in graph.node_weights() {
        out.entry(node.clone()).or_default();
    }
    for ((dependency, dependent), (runtime, build, toolchain)) in flags {
        let slot = out.entry(dependency).or_default();
        if runtime {
            slot.push(ReverseUse {
                dependent: dependent.clone(),
                kind: UseKind::Runtime,
            });
        } else if build {
            slot.push(ReverseUse {
                dependent: dependent.clone(),
                kind: UseKind::BuildOnly,
            });
        }
        if toolchain {
            slot.push(ReverseUse {
                dependent,
                kind: UseKind::Toolchain,
            });
        }
    }

    let nodes: BTreeSet<ModuleKey> = graph.node_weights().cloned().collect();
    let mut by_name_version: BTreeMap<(&str, &str), Vec<ModuleKey>> = BTreeMap::new();
    for candidate in candidates {
        let key = ModuleKey::of(candidate);
        if nodes.contains(&key) {
            by_name_version
                .entry((candidate.name.as_str(), candidate.version.as_str()))
                .or_default()
                .push(key);
        }
    }
    for candidate in candidates {
        let bundle = ModuleKey::of(candidate);
        if !nodes.contains(&bundle) {
            continue;
        }
        for extension in &candidate.exts_list {
            if extension.name.is_empty() || extension.version.is_empty() {
                continue;
            }
            let Some(matches) =
                by_name_version.get(&(extension.name.as_str(), extension.version.as_str()))
            else {
                continue;
            };
            for key in matches {
                if key == &bundle {
                    continue;
                }
                out.entry(key.clone()).or_default().push(ReverseUse {
                    dependent: bundle.clone(),
                    kind: UseKind::Extension,
                });
            }
        }
    }
    for uses in out.values_mut() {
        uses.sort();
        uses.dedup();
    }
    out
}

/// A requirement the closure walk found no easyconfig for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnresolvedRequirement {
    /// The module that asked for it.
    pub from: ModuleKey,
    /// The requirement as `name version`, or the whole key when the start
    /// itself has no easyconfig in the tree.
    pub requirement: String,
}

/// What a set of starts would make EasyBuild's robot build on a given stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstalledClosure {
    /// Modules not yet installed, in build order (dependencies first).
    pub to_build: Vec<ModuleKey>,
    /// Installed modules the walk reached and stopped at, sorted.
    pub installed: Vec<ModuleKey>,
    /// Requirements no easyconfig in the tree satisfies, sorted.
    pub unresolved: Vec<UnresolvedRequirement>,
}

/// Close `starts` over the tree the way `eb --robot` does against an
/// existing install: an installed module is a leaf, because its own
/// dependencies were installed with it, and everything reachable through
/// modules that are not installed has to be built.
///
/// Unlike [`graph_from_keys`] a requirement nothing satisfies does not abort
/// the walk. It is recorded and the walk goes on, so one missing recipe in one
/// pull request does not hide the rest of its build set.
pub fn closure_against_installed(
    candidates: &[Candidate],
    starts: &[ModuleKey],
    choice: Choice,
    is_installed: &dyn Fn(&ModuleKey) -> bool,
) -> InstalledClosure {
    let mut graph: BuildGraph = DiGraph::new();
    let mut index: HashMap<ModuleKey, NodeIndex> = HashMap::new();
    let by_key: BTreeMap<ModuleKey, &Candidate> =
        candidates.iter().map(|c| (ModuleKey::of(c), c)).collect();
    let by_name = index_by_name(candidates);
    let mut installed: BTreeSet<ModuleKey> = BTreeSet::new();
    let mut unresolved: BTreeSet<UnresolvedRequirement> = BTreeSet::new();

    let mut node_for = |graph: &mut BuildGraph, key: &ModuleKey| -> NodeIndex {
        *index
            .entry(key.clone())
            .or_insert_with(|| graph.add_node(key.clone()))
    };

    let mut queue: Vec<ModuleKey> = starts.to_vec();
    let mut seen: HashSet<ModuleKey> = HashSet::new();
    let mut edges: Vec<(ModuleKey, ModuleKey)> = Vec::new();
    while let Some(key) = queue.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        if is_installed(&key) {
            installed.insert(key);
            continue;
        }
        node_for(&mut graph, &key);
        let Some(candidate) = by_key.get(&key) else {
            unresolved.insert(UnresolvedRequirement {
                from: key.clone(),
                requirement: key.to_string(),
            });
            continue;
        };
        if !crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
            if let Some(tc) = candidates.iter().find(|c| {
                c.name == candidate.toolchain.name && c.version == candidate.toolchain.version
            }) {
                let tc_key = ModuleKey::of(tc);
                if tc_key != key {
                    edges.push((tc_key.clone(), key.clone()));
                    queue.push(tc_key);
                }
            }
        }
        let mut deps: Vec<&DepReq> = candidate
            .dependencies
            .iter()
            .chain(candidate.builddependencies.iter())
            .collect();
        deps.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.version_req.cmp(&b.version_req))
        });
        for dep in deps {
            match resolve_dep(&by_name, candidate, dep, choice, candidates) {
                Some(picked) => {
                    let dep_key = ModuleKey::of(picked);
                    edges.push((dep_key.clone(), key.clone()));
                    queue.push(dep_key);
                }
                None => {
                    unresolved.insert(UnresolvedRequirement {
                        from: key.clone(),
                        requirement: format!("{} {}", dep.name, dep.version_req)
                            .trim()
                            .to_string(),
                    });
                }
            }
        }
    }
    for (from, to) in edges {
        if installed.contains(&from) || installed.contains(&to) {
            continue;
        }
        let a = node_for(&mut graph, &from);
        let b = node_for(&mut graph, &to);
        graph.add_edge(a, b, Edge::Runtime);
    }
    // Build order when there is one; a cycle falls back to sorted keys so the
    // set is still reported, which is what an overlap check needs.
    let to_build = match petgraph::algo::toposort(&graph, None) {
        Ok(order) => order.into_iter().map(|n| graph[n].clone()).collect(),
        Err(_) => {
            let mut keys: Vec<ModuleKey> = graph.node_weights().cloned().collect();
            keys.sort();
            keys
        }
    };
    InstalledClosure {
        to_build,
        installed: installed.into_iter().collect(),
        unresolved: unresolved.into_iter().collect(),
    }
}

/// A slot disagrees once the closure selected this many modules for it.
///
/// The package key in `resolvo_provider` keeps one runtime version. The
/// second selected module is the disagreement `stack solve` rejects.
const MODULES_THAT_DISAGREE: usize = 2;

/// One runtime requirement that resolved into a slot under inspection.
struct RuntimeAsk<'a> {
    requester: ModuleKey,
    recipe: &'a Candidate,
    dep: &'a DepReq,
    resolved: String,
}

/// The version a resolved candidate contributes to an error.
///
/// A versionsuffix is part of the module identity, so two builds that share
/// a version string and differ only there stay distinguishable.
fn resolved_label(candidate: &Candidate) -> String {
    match candidate.versionsuffix.as_deref() {
        Some(suffix) if !suffix.is_empty() => format!("{}{suffix}", candidate.version),
        _ => candidate.version.clone(),
    }
}

/// Refuse a closure whose runtime requirements cannot share one version.
///
/// Slots come from the modules the graph selected, using the same package
/// key as `stack solve`. A system bootstrap pair and a build-only tool carry
/// the version in that key, so they are not inspected. A runtime slot with
/// two selected modules is an error when no candidate satisfies every runtime
/// requirement that resolved into it. A requirement that does admit one
/// shared version is left alone: each recipe still resolves on its own, and
/// this function does not rewrite a pin.
// The error names every requester. That makes it a large Err variant on a
// path that returns at most once per run, the same trade as [`build_order`].
#[allow(clippy::result_large_err)]
fn refuse_disjoint_runtime_versions(
    graph: &BuildGraph,
    candidates: &[Candidate],
    choice: Choice,
) -> Result<(), OrderError> {
    let by_module: BTreeMap<ModuleKey, &Candidate> = candidates
        .iter()
        .map(|candidate| (ModuleKey::of(candidate), candidate))
        .collect();
    let closure: Vec<&Candidate> = graph
        .node_weights()
        .filter_map(|key| by_module.get(key).copied())
        .collect();
    let slots = crate::resolvo_provider::InstallSlots::from_candidates(closure.iter().copied());
    let mut groups: BTreeMap<String, BTreeSet<ModuleKey>> = BTreeMap::new();
    for candidate in &closure {
        if slots.version_in_key(candidate) {
            continue;
        }
        groups
            .entry(slots.package_key(candidate))
            .or_default()
            .insert(ModuleKey::of(candidate));
    }

    let by_name = index_by_name(candidates);
    let mut conflicts = Vec::new();
    for (slot, members) in &groups {
        if members.len() < MODULES_THAT_DISAGREE {
            continue;
        }
        let mut asks: Vec<RuntimeAsk<'_>> = Vec::new();
        for recipe in closure.iter().copied() {
            for dep in &recipe.dependencies {
                let Some(picked) = resolve_dep(&by_name, recipe, dep, choice, candidates) else {
                    continue;
                };
                let resolved_key = ModuleKey::of(picked);
                if !members.contains(&resolved_key) {
                    continue;
                }
                asks.push(RuntimeAsk {
                    requester: ModuleKey::of(recipe),
                    recipe,
                    dep,
                    resolved: resolved_label(picked),
                });
            }
        }
        asks.sort_by(|left, right| {
            left.requester
                .cmp(&right.requester)
                .then_with(|| left.dep.version_req.cmp(&right.dep.version_req))
                .then_with(|| left.resolved.cmp(&right.resolved))
        });
        asks.dedup_by(|left, right| {
            left.requester == right.requester
                && left.dep.version_req == right.dep.version_req
                && left.resolved == right.resolved
        });
        if asks.is_empty() {
            continue;
        }
        let jointly_satisfiable = candidates.iter().any(|candidate| {
            !slots.version_in_key(candidate)
                && slots.package_key(candidate) == *slot
                && asks.iter().all(|ask| {
                    satisfies(candidate, ask.dep)
                        && !within_generation(vec![candidate], ask.recipe, candidates, ask.dep)
                            .is_empty()
                })
        });
        if jointly_satisfiable {
            continue;
        }
        let Some(first) = members.iter().next() else {
            continue;
        };
        let toolchain = members
            .iter()
            .map(|key| key.toolchain.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        conflicts.push(RuntimeConflict {
            name: first.name.clone(),
            toolchain,
            requests: asks
                .iter()
                .map(|ask| RuntimePin {
                    requester: ask.requester.clone(),
                    requirement: ask.dep.version_req.clone(),
                    resolved: ask.resolved.clone(),
                })
                .collect(),
        });
    }
    conflicts.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.toolchain.cmp(&right.toolchain))
    });
    if conflicts.is_empty() {
        Ok(())
    } else {
        Err(OrderError::RuntimeVersions(conflicts))
    }
}

/// What to build, in the order to build it.
///
/// Roots are package names, optionally `name==version`. Every dependency the
/// reachable recipes state is included, build-time and runtime alike, since
/// both have to exist before the build starts.
// The error carries what someone needs to fix the failure: the versions that
// exist, the names that were nearly right. That makes it a large Err variant on
// a path that returns at most once per run, which is a trade worth taking:
// boxing it would save a few bytes and cost every caller a dereference.
#[allow(clippy::result_large_err)]
pub fn build_order(
    candidates: &[Candidate],
    roots: &[String],
    choice: Choice,
) -> Result<Vec<Candidate>, OrderError> {
    Ok(build_order_against_installed(candidates, roots, choice, &|_| false)?.order)
}

/// What still has to be built once modules already on the machine are leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderAgainstInstalled {
    /// Modules that are not installed, dependencies first.
    pub order: Vec<Candidate>,
    /// Installed modules the walk stopped at, in key order.
    ///
    /// A module is here when a root or a dependency resolved to it and the
    /// predicate said it was installed. Its own dependencies are not walked
    /// and are not listed.
    pub installed: Vec<ModuleKey>,
}

/// [`build_order`] against an installed module list.
///
/// `is_installed` is the robot's view of the machine: a module it names is
/// left out of the order, and so is everything reachable only through it.
/// Resolution is otherwise the same walk, including the synthetic GCC-family
/// hierarchy and the refusal of two runtime versions in one toolchain.
/// A predicate that is never true returns the same order as [`build_order`]
/// and an empty `installed` list.
#[allow(clippy::result_large_err)]
pub fn build_order_against_installed(
    candidates: &[Candidate],
    roots: &[String],
    choice: Choice,
    is_installed: &dyn Fn(&ModuleKey) -> bool,
) -> Result<OrderAgainstInstalled, OrderError> {
    let (graph, stopped) = build_graph_against_installed(candidates, roots, choice, is_installed)?;
    // Refuse before sorting. A closure `stack solve` cannot install is not
    // an order, even when the graph itself is acyclic. Installed modules
    // are not in the graph, so a disagreement that lives only under one
    // of them is not a disagreement about what this order builds.
    refuse_disjoint_runtime_versions(&graph, candidates, choice)?;
    let by_key: BTreeMap<ModuleKey, &Candidate> =
        candidates.iter().map(|c| (ModuleKey::of(c), c)).collect();

    let sorted = petgraph::algo::toposort(&graph, None).map_err(|cycle| {
        // toposort names one node in a cycle; the useful answer is the whole
        // component, and which edges would break it.
        let components = petgraph::algo::tarjan_scc(&graph);
        let guilty = components
            .into_iter()
            .find(|component| component.contains(&cycle.node_id()))
            .unwrap_or_else(|| vec![cycle.node_id()]);
        OrderError::Cycle(guilty.into_iter().map(|n| graph[n].clone()).collect())
    })?;

    Ok(OrderAgainstInstalled {
        order: sorted
            .into_iter()
            .filter_map(|node| by_key.get(&graph[node]).map(|c| (*c).clone()))
            .collect(),
        installed: stopped.into_iter().collect(),
    })
}

/// Which edges would break the cycles in a graph, if any.
///
/// A bootstrap chain is a real cycle in the tree and someone has to decide
/// where to cut it, usually by taking one build from the previous generation.
/// This says where the cut is cheapest rather than leaving it to be guessed.
pub fn cycle_breaking_edges(graph: &BuildGraph) -> Vec<(ModuleKey, ModuleKey, Edge)> {
    petgraph::algo::greedy_feedback_arc_set(graph)
        .map(|edge| {
            (
                graph[edge.source()].clone(),
                graph[edge.target()].clone(),
                *edge.weight(),
            )
        })
        .collect()
}

/// The graph in Graphviz DOT, for looking at a generation rather than reading
/// six hundred lines of it.
pub fn to_dot(graph: &BuildGraph) -> String {
    use petgraph::dot::{Config, Dot};
    format!(
        "{:?}",
        Dot::with_attr_getters(
            graph,
            &[Config::EdgeNoLabel],
            &|_, edge| match edge.weight() {
                Edge::Runtime => "color=\"#004D40\"".to_string(),
                Edge::Build => "color=\"#004D40\",style=dashed".to_string(),
                Edge::Toolchain => "color=\"#FF655D\",penwidth=2".to_string(),
            },
            &|_, (_, key)| format!("label=\"{key}\",fontname=\"Jost\",shape=box"),
        )
    )
}

/// The order as easyconfig paths, one per line, ready for a build list.
///
/// A path that cannot be one word of a build-list line is a usage error
/// naming it (see [`crate::list_word`]).
pub fn format_order(order: &[Candidate]) -> Result<String, crate::cli_parse::UsageError> {
    let mut out = String::new();
    for c in order {
        if c.easyconfig_path.is_empty() {
            continue;
        }
        out.push_str(crate::list_word::first_word(
            &c.easyconfig_path,
            &c.easyconfig_path,
        )?);
        out.push('\n');
    }
    Ok(out)
}

/// The order as easyconfig file names, one per line: the form
/// `stack shard --build-list` reads, where the robot path finds each name.
///
/// A file name that cannot be one word of a build-list line is a usage error
/// naming its path.
pub fn format_order_names(order: &[Candidate]) -> Result<String, crate::cli_parse::UsageError> {
    let mut out = String::new();
    for c in order {
        if c.easyconfig_path.is_empty() {
            continue;
        }
        let name = std::path::Path::new(&c.easyconfig_path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&c.easyconfig_path);
        out.push_str(crate::list_word::first_word(name, &c.easyconfig_path)?);
        out.push('\n');
    }
    Ok(out)
}

/// How many distinct builds of each name the order contains.
///
/// A name with more than one build is the case a stack solve cannot express,
/// so it is worth reporting rather than leaving for someone to notice.
pub fn multi_build_names(order: &[Candidate]) -> BTreeMap<String, Vec<String>> {
    let mut seen: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in order {
        let key = ModuleKey::of(c);
        seen.entry(c.name.clone())
            .or_default()
            .push(format!("{}-{}", key.version, key.toolchain));
    }
    seen.retain(|_, builds| {
        builds.sort();
        builds.dedup();
        builds.len() > 1
    });
    seen
}

/// The EasyBuild module name of a key: `name/version[-toolchain]versionsuffix`,
/// the way it appears under `modules/all` and `software/` in an install tree.
pub fn module_name(key: &ModuleKey) -> String {
    let toolchain = if key.toolchain == "system" {
        String::new()
    } else {
        format!("-{}", key.toolchain)
    };
    format!(
        "{}/{}{toolchain}{}",
        key.name, key.version, key.versionsuffix
    )
}

/// Direct dependency adjacency (`dependent_module -> prereq_modules`) across
/// `candidates`, following the same toolchain, runtime dependency, and build
/// dependency resolution rules as [`closure_against_installed`].
pub fn direct_dependencies(
    candidates: &[Candidate],
    choice: Choice,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut by_name: HashMap<&str, Vec<&Candidate>> = HashMap::new();
    for candidate in candidates {
        by_name
            .entry(candidate.name.as_str())
            .or_default()
            .push(candidate);
    }
    let mut deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for candidate in candidates {
        let key = ModuleKey::of(candidate);
        let name = module_name(&key);
        let entry = deps_map.entry(name.clone()).or_default();
        if !crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
            if let Some(tc) = candidates.iter().find(|c| {
                c.name == candidate.toolchain.name && c.version == candidate.toolchain.version
            }) {
                let tc_name = module_name(&ModuleKey::of(tc));
                if tc_name != name {
                    entry.insert(tc_name);
                }
            }
        }
        for dep in candidate
            .dependencies
            .iter()
            .chain(candidate.builddependencies.iter())
        {
            if let Some(picked) = resolve_dep(&by_name, candidate, dep, choice, candidates) {
                let dep_name = module_name(&ModuleKey::of(picked));
                if dep_name != name {
                    entry.insert(dep_name);
                }
            }
        }
    }
    deps_map
}

fn resolve_use<'a>(
    dependent: &Candidate,
    dep: &DepReq,
    by_name: &HashMap<&str, Vec<&'a Candidate>>,
    candidates: &'a [Candidate],
    choice: Choice,
) -> Option<&'a Candidate> {
    let named = by_name.get(dep.name.as_str())?;
    let mut admissible: Vec<&Candidate> = named
        .iter()
        .copied()
        .filter(|candidate| satisfies(candidate, dep))
        .collect();
    if admissible.is_empty() {
        return None;
    }
    if let Some(best) = admissible
        .iter()
        .map(|candidate| distance(candidate, dependent, candidates))
        .min()
    {
        admissible.retain(|candidate| distance(candidate, dependent, candidates) == best);
    }
    choose(&admissible, choice)
}

fn push_use(
    out: &mut BTreeMap<ModuleKey, Vec<ReverseUse>>,
    dependency: ModuleKey,
    dependent: ModuleKey,
    kind: UseKind,
) {
    if dependency == dependent {
        return;
    }
    let slot = out.entry(dependency).or_default();
    let edge = ReverseUse { dependent, kind };
    if !slot.contains(&edge) {
        slot.push(edge);
    }
}

/// Who uses each module, resolved the same way [`graph_from_keys`] resolves a
/// dependency.
///
/// The map's key is the module being used. A pair that has both a runtime
/// edge and a build edge is recorded once, as [`UseKind::Runtime`]. An
/// `exts_list` entry is not a dependency tuple, so a bundle whose extension
/// name and version match a module gets an [`UseKind::Extension`] edge. A
/// requirement nothing satisfies is left out: one missing recipe must not
/// hide the rest of the closure.
pub fn reverse_uses(
    candidates: &[Candidate],
    choice: Choice,
) -> BTreeMap<ModuleKey, Vec<ReverseUse>> {
    let mut by_name: HashMap<&str, Vec<&Candidate>> = HashMap::new();
    for candidate in candidates {
        by_name
            .entry(candidate.name.as_str())
            .or_default()
            .push(candidate);
    }
    let mut by_name_version: HashMap<(&str, &str), Vec<ModuleKey>> = HashMap::new();
    for candidate in candidates {
        by_name_version
            .entry((candidate.name.as_str(), candidate.version.as_str()))
            .or_default()
            .push(ModuleKey::of(candidate));
    }

    let mut out: BTreeMap<ModuleKey, Vec<ReverseUse>> = BTreeMap::new();
    for candidate in candidates {
        let dependent = ModuleKey::of(candidate);
        if !crate::hierarchy::is_system_toolchain(&candidate.toolchain) {
            if let Some(named) = by_name.get(candidate.toolchain.name.as_str()) {
                if let Some(toolchain) = named
                    .iter()
                    .copied()
                    .find(|item| item.version == candidate.toolchain.version)
                {
                    push_use(
                        &mut out,
                        ModuleKey::of(toolchain),
                        dependent.clone(),
                        UseKind::Toolchain,
                    );
                }
            }
        }
        let mut runtime = HashSet::new();
        for dep in &candidate.dependencies {
            if let Some(picked) = resolve_use(candidate, dep, &by_name, candidates, choice) {
                let key = ModuleKey::of(picked);
                runtime.insert(key.clone());
                push_use(&mut out, key, dependent.clone(), UseKind::Runtime);
            }
        }
        for dep in &candidate.builddependencies {
            if let Some(picked) = resolve_use(candidate, dep, &by_name, candidates, choice) {
                let key = ModuleKey::of(picked);
                if !runtime.contains(&key) {
                    push_use(&mut out, key, dependent.clone(), UseKind::BuildOnly);
                }
            }
        }
        for extension in &candidate.exts_list {
            if extension.name.is_empty() || extension.version.is_empty() {
                continue;
            }
            let Some(matches) =
                by_name_version.get(&(extension.name.as_str(), extension.version.as_str()))
            else {
                continue;
            };
            for key in matches {
                push_use(&mut out, key.clone(), dependent.clone(), UseKind::Extension);
            }
        }
    }
    for uses in out.values_mut() {
        uses.sort();
    }
    out
}

/// Modules that depend on `starts`, directly or through other dependents.
///
/// `starts` themselves are not returned: they are the modules the caller
/// already has. Each other module is reported once, on the shortest walk,
/// with the edge that reached it.
pub fn reverse_closure(
    uses: &BTreeMap<ModuleKey, Vec<ReverseUse>>,
    starts: &[ModuleKey],
) -> Vec<ClosureStep> {
    let mut seen: HashSet<ModuleKey> = starts.iter().cloned().collect();
    let mut queue: VecDeque<(ModuleKey, UseKind, Vec<ModuleKey>)> = VecDeque::new();
    for start in starts {
        if let Some(edges) = uses.get(start) {
            for edge in edges {
                queue.push_back((edge.dependent.clone(), edge.kind, Vec::new()));
            }
        }
    }
    let mut out = Vec::new();
    while let Some((module, kind, via)) = queue.pop_front() {
        if !seen.insert(module.clone()) {
            continue;
        }
        if let Some(edges) = uses.get(&module) {
            for edge in edges {
                let mut next = via.clone();
                next.push(module.clone());
                queue.push_back((edge.dependent.clone(), edge.kind, next));
            }
        }
        out.push(ClosureStep { module, kind, via });
    }
    out.sort_by(|left, right| left.module.cmp(&right.module));
    out
}

/// Index of runtime edges for callers that want the graph rather than the list.
pub fn runtime_edges(order: &[Candidate]) -> HashMap<String, Vec<String>> {
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    for c in order {
        edges.insert(
            ModuleKey::of(c).to_string(),
            c.dependencies.iter().map(|d| d.name.clone()).collect(),
        );
    }
    edges
}

/// One dependency resolution record emitted for EasyBuild parity checks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ParityDepResolution {
    /// Dependency section: `"runtime"` or `"build"`.
    pub kind: &'static str,
    /// Dependency package name.
    pub name: String,
    /// Requested version string.
    pub version_req: String,
    /// Optional versionsuffix constraint.
    pub versionsuffix: Option<String>,
    /// Resolved dependency toolchain name, or the tuple's own toolchain.
    /// Empty when neither is known.
    pub toolchain_name: String,
    /// Resolved dependency toolchain version. Empty when [`Self::toolchain_name`] is.
    pub toolchain_version: String,
    /// Selected dependency module name (`Name/full_version`), if found.
    pub resolved_module: Option<String>,
    /// Whether the dependency is an EasyBuild external module. eb-stack
    /// refuses a recipe that lists one (`EXTERNAL_MODULE` does not parse),
    /// so every record it emits is an in-tree resolution and says so; the
    /// comparator never has to guess it from the dependency's identity.
    pub external_module: bool,
}

/// Pre-indexed candidate table for resolving dependencies across a tree.
pub struct ParityTreeIndex<'a> {
    all: &'a [Candidate],
    by_name: HashMap<&'a str, Vec<&'a Candidate>>,
}

impl<'a> ParityTreeIndex<'a> {
    /// Index `candidates` by package name once for repeated parity lookups.
    pub fn new(candidates: &'a [Candidate]) -> Self {
        Self {
            all: candidates,
            by_name: index_by_name(candidates),
        }
    }

    /// Resolve every runtime and build dependency of `candidate` at its
    /// nearest toolchain hierarchy level.
    pub fn resolve_candidate_deps(&self, candidate: &Candidate) -> Vec<ParityDepResolution> {
        let mut out =
            Vec::with_capacity(candidate.dependencies.len() + candidate.builddependencies.len());
        for (kind, deps) in [
            ("runtime", &candidate.dependencies),
            ("build", &candidate.builddependencies),
        ] {
            for dep in deps {
                let matched = resolve_dep(&self.by_name, candidate, dep, Choice::Newest, self.all);
                let toolchain = matched
                    .map(|found| &found.toolchain)
                    .or(dep.toolchain.as_ref());
                out.push(ParityDepResolution {
                    kind,
                    name: dep.name.clone(),
                    version_req: dep.version_req.clone(),
                    versionsuffix: dep.versionsuffix.clone(),
                    toolchain_name: toolchain.map(|tc| tc.name.clone()).unwrap_or_default(),
                    toolchain_version: toolchain.map(|tc| tc.version.clone()).unwrap_or_default(),
                    resolved_module: matched.map(|found| module_name(&ModuleKey::of(found))),
                    external_module: false,
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ExtEntry, Toolchain};

    fn tc(name: &str, version: &str) -> Toolchain {
        Toolchain {
            name: name.into(),
            version: version.into(),
        }
    }

    fn dep(name: &str, req: &str, toolchain: Option<Toolchain>) -> DepReq {
        DepReq {
            name: name.into(),
            version_req: req.into(),
            toolchain,
            versionsuffix: None,
        }
    }

    fn candidate(name: &str, version: &str, toolchain: Toolchain, deps: Vec<DepReq>) -> Candidate {
        Candidate {
            easyblock: None,
            name: name.into(),
            version: version.into(),
            toolchain,
            versionsuffix: None,
            versionprefix: None,
            dependencies: deps,
            builddependencies: Vec::new(),
            easyconfig_path: format!("x/{name}/{name}-{version}.eb"),
            exts_list: Vec::new(),
            moduleclass: None,
        }
    }

    fn names(order: &[Candidate]) -> Vec<String> {
        order.iter().map(|c| ModuleKey::of(c).to_string()).collect()
    }

    #[test]
    fn dependencies_come_before_what_needs_them() {
        let all = vec![
            candidate(
                "App",
                "1.0",
                tc("foss", "2026.1"),
                vec![dep("Lib", ">=2.0", None)],
            ),
            candidate(
                "Lib",
                "2.1",
                tc("foss", "2026.1"),
                vec![dep("Base", "", None)],
            ),
            candidate("Base", "0.9", tc("GCCcore", "15.2.0"), vec![]),
        ];
        let order = build_order(&all, &["App".into()], Choice::Newest).expect("order");
        let seq = names(&order);
        let at = |n: &str| seq.iter().position(|s| s.starts_with(n)).unwrap();
        assert!(at("Base") < at("Lib"), "{seq:?}");
        assert!(at("Lib") < at("App"), "{seq:?}");
    }

    /// Eigen 3.4.1 and 5.0.0 are the runtime pair in
    /// `a_runtime_dependency_still_takes_one_version_per_stack`. LAMMPS and
    /// SciPy-bundle are the two requesters. One toolchain, two exact pins,
    /// no version satisfies both.
    #[test]
    fn two_runtime_versions_of_one_dependency_are_refused() {
        let foss = tc("foss", "2026.1");
        let all = vec![
            candidate("Eigen", "3.4.1", foss.clone(), vec![]),
            candidate("Eigen", "5.0.0", foss.clone(), vec![]),
            candidate(
                "LAMMPS",
                "2025.07",
                foss.clone(),
                vec![dep("Eigen", "==3.4.1", None)],
            ),
            candidate(
                "SciPy-bundle",
                "2026.06",
                foss,
                vec![dep("Eigen", "==5.0.0", None)],
            ),
        ];
        let err = build_order(
            &all,
            &["LAMMPS".into(), "SciPy-bundle".into()],
            Choice::Newest,
        )
        .expect_err("two Eigen versions must not be ordered");
        let shown = err.to_string();
        assert!(shown.contains("Eigen"), "{shown}");
        assert!(shown.contains("3.4.1"), "{shown}");
        assert!(shown.contains("5.0.0"), "{shown}");
        assert!(shown.contains("LAMMPS"), "{shown}");
        assert!(shown.contains("SciPy-bundle"), "{shown}");
        assert!(
            matches!(err, OrderError::RuntimeVersions(_)),
            "expected a runtime version conflict, got {err}"
        );
    }

    /// CMake 3.31.11 and 4.2.1 are the pair in
    /// `two_recipes_may_build_with_different_versions_of_one_tool`. A
    /// builddependency is loaded only for the recipe that names it.
    #[test]
    fn two_build_only_versions_of_one_tool_both_appear() {
        let foss = tc("foss", "2026.1");
        let mut parmetis = candidate("ParMETIS", "4.0.3", foss.clone(), vec![]);
        parmetis.builddependencies = vec![dep("CMake", "==3.31.11", None)];
        let mut petsc = candidate(
            "PETSc",
            "3.25.0",
            foss.clone(),
            vec![dep("ParMETIS", "==4.0.3", None)],
        );
        petsc.builddependencies = vec![dep("CMake", "==4.2.1", None)];
        let all = vec![
            candidate("CMake", "3.31.11", foss.clone(), vec![]),
            candidate("CMake", "4.2.1", foss, vec![]),
            parmetis,
            petsc,
        ];
        let order = build_order(&all, &["PETSc".into()], Choice::Newest)
            .expect("both CMake builds stay in the order");
        let seq = names(&order);
        assert!(
            seq.iter().any(|module| module.starts_with("CMake-3.31.11")),
            "{seq:?}"
        );
        assert!(
            seq.iter().any(|module| module.starts_with("CMake-4.2.1")),
            "{seq:?}"
        );
    }

    /// binutils 2.40 and 2.42 are the system pair in
    /// `a_generation_can_carry_both_halves_of_a_bootstrap_pair`.
    #[test]
    fn a_system_bootstrap_pair_still_orders_both_versions() {
        let system = tc("system", "system");
        let all = vec![
            candidate("binutils", "2.40", system.clone(), vec![]),
            candidate(
                "binutils",
                "2.42",
                system.clone(),
                vec![dep("Perl", "==5.38.0", Some(system.clone()))],
            ),
            candidate(
                "Perl",
                "5.38.0",
                system.clone(),
                vec![dep("binutils", "==2.40", Some(system.clone()))],
            ),
            candidate(
                "App",
                "1.0",
                tc("foss", "2026.1"),
                vec![dep("binutils", "==2.42", Some(system))],
            ),
        ];
        let order = build_order(&all, &["App".into()], Choice::Newest)
            .expect("both binutils builds stay in the order");
        let seq = names(&order);
        assert!(
            seq.iter().any(|module| module == "binutils-2.40-system"),
            "{seq:?}"
        );
        assert!(
            seq.iter().any(|module| module == "binutils-2.42-system"),
            "{seq:?}"
        );
    }

    /// An unpinned requirement and an exact pin share a version, so the
    /// closure is solvable. The order still lists both resolutions and does
    /// not rewrite the pin.
    #[test]
    fn a_shared_version_is_not_repinned() {
        let foss = tc("foss", "2026.1");
        let all = vec![
            candidate("Eigen", "3.4.1", foss.clone(), vec![]),
            candidate("Eigen", "5.0.0", foss.clone(), vec![]),
            candidate(
                "LAMMPS",
                "2025.07",
                foss.clone(),
                vec![dep("Eigen", "", None)],
            ),
            candidate(
                "SciPy-bundle",
                "2026.06",
                foss,
                vec![dep("Eigen", "==3.4.1", None)],
            ),
        ];
        let order = build_order(
            &all,
            &["LAMMPS".into(), "SciPy-bundle".into()],
            Choice::Newest,
        )
        .expect("a shared version is not a refusal");
        let seq = names(&order);
        assert!(
            seq.iter().any(|module| module.starts_with("Eigen-3.4.1")),
            "{seq:?}"
        );
        assert!(
            seq.iter().any(|module| module.starts_with("Eigen-5.0.0")),
            "{seq:?}"
        );
    }

    /// The case a stack solve cannot express: two builds of one name, both
    /// required, both installed side by side as different modules.
    #[test]
    fn two_builds_of_one_package_both_appear() {
        let all = vec![
            candidate(
                "App",
                "1.0",
                tc("GCC", "15.2.0"),
                vec![
                    dep("Perl", "==5.42.0", Some(tc("GCCcore", "15.2.0"))),
                    dep("zlib", "", None),
                ],
            ),
            candidate(
                "zlib",
                "2.3.2",
                tc("GCCcore", "15.2.0"),
                vec![dep("Perl", "==5.38.0", Some(tc("system", "system")))],
            ),
            candidate("Perl", "5.42.0", tc("GCCcore", "15.2.0"), vec![]),
            candidate("Perl", "5.38.0", tc("system", "system"), vec![]),
        ];
        let order = build_order(&all, &["App".into()], Choice::Newest).expect("order");
        let seq = names(&order);
        assert!(
            seq.iter().any(|s| s == "Perl-5.42.0-GCCcore-15.2.0"),
            "{seq:?}"
        );
        assert!(seq.iter().any(|s| s == "Perl-5.38.0-system"), "{seq:?}");

        let multi = multi_build_names(&order);
        assert_eq!(multi.get("Perl").map(Vec::len), Some(2), "{multi:?}");
    }

    #[test]
    fn a_cycle_is_reported_with_the_path() {
        let all = vec![
            candidate("A", "1.0", tc("foss", "2026.1"), vec![dep("B", "", None)]),
            candidate("B", "1.0", tc("foss", "2026.1"), vec![dep("A", "", None)]),
        ];
        let err = build_order(&all, &["A".into()], Choice::Newest).unwrap_err();
        match err {
            OrderError::Cycle(component) => {
                let shown: Vec<String> = component.iter().map(ToString::to_string).collect();
                // The whole component, so both ends of the loop are named.
                assert!(shown.iter().any(|s| s.starts_with("A-")), "{shown:?}");
                assert!(shown.iter().any(|s| s.starts_with("B-")), "{shown:?}");
            }
            other => panic!("expected a cycle, got {other}"),
        }
    }

    /// A failure that only says no is a failure someone has to investigate by
    /// hand. These three say what to do next.
    #[test]
    fn a_misspelled_root_is_offered_the_name_it_missed() {
        let all = vec![candidate("GROMACS", "2026.3", tc("foss", "2026.1"), vec![])];
        let err = build_order(&all, &["GROMAC".into()], Choice::Newest).unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains("GROMACS"), "{shown}");
        assert!(shown.contains("Did you mean"), "{shown}");
    }

    #[test]
    fn a_wrong_capital_is_still_found() {
        let all = vec![candidate("pkgconf", "2.5.1", tc("foss", "2026.1"), vec![])];
        let err = build_order(&all, &["PkgConf".into()], Choice::Newest).unwrap_err();
        assert!(err.to_string().contains("pkgconf"), "{err}");
    }

    /// The package is there; the version is not. Saying so is the difference
    /// between a one-line fix and a search.
    #[test]
    fn a_version_that_does_not_exist_lists_the_ones_that_do() {
        let all = vec![
            candidate("GROMACS", "2026.3", tc("foss", "2026.1"), vec![]),
            candidate("GROMACS", "2025.0", tc("foss", "2026.1"), vec![]),
        ];
        let err = build_order(&all, &["GROMACS==99.0".into()], Choice::Newest).unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains("no version matching"), "{shown}");
        assert!(shown.contains("2026.3"), "{shown}");
        assert!(shown.contains("2025.0"), "{shown}");
        assert!(!shown.contains("no package named"), "{shown}");
    }

    /// A bare tuple inherits the parent toolchain. SYSTEM is not a fallback,
    /// which is what `stack solve` and `recipe check` already refuse.
    #[test]
    fn a_bare_tuple_does_not_resolve_to_system() {
        let system = tc("system", "system");
        let all = vec![
            candidate("zlib", "1.3.1", system.clone(), vec![]),
            candidate(
                "App",
                "1.0",
                tc("foss", "2025b"),
                vec![dep("zlib", "1.3.1", None)],
            ),
        ];
        let err = build_order(&all, &["App".into()], Choice::Newest).unwrap_err();
        assert!(
            matches!(err, OrderError::Unsatisfied { .. }),
            "bare zlib resolved to SYSTEM: {err}"
        );

        let pinned = vec![
            candidate("zlib", "1.3.1", system.clone(), vec![]),
            candidate(
                "App",
                "1.0",
                tc("foss", "2025b"),
                vec![dep("zlib", "1.3.1", Some(system))],
            ),
        ];
        let order = build_order(&pinned, &["App".into()], Choice::Newest).expect("explicit SYSTEM");
        assert!(
            order.iter().any(|candidate| candidate.name == "zlib"),
            "an explicit SYSTEM tuple must still select the SYSTEM recipe"
        );
    }

    #[test]
    fn an_unsatisfiable_dependency_lists_what_the_tree_has() {
        let all = vec![
            candidate(
                "App",
                "1.0",
                tc("foss", "2026.1"),
                vec![dep("Lib", ">=9", None)],
            ),
            candidate("Lib", "2.0", tc("foss", "2026.1"), vec![]),
        ];
        let err = build_order(&all, &["App".into()], Choice::Newest).unwrap_err();
        let shown = err.to_string();
        assert!(shown.contains("Lib >=9"), "{shown}");
        assert!(shown.contains("2.0-foss-2026.1"), "{shown}");
    }

    #[test]
    fn a_long_list_of_versions_is_summarized_rather_than_dumped() {
        let all: Vec<Candidate> = (1..=12)
            .map(|n| candidate("Many", &format!("{n}.0"), tc("foss", "2026.1"), vec![]))
            .collect();
        let err = build_order(&all, &["Many==99".into()], Choice::Newest).unwrap_err();
        assert!(err.to_string().contains("and 6 more"), "{err}");
    }

    #[test]
    fn an_unsatisfiable_requirement_names_who_asked() {
        let all = vec![candidate(
            "App",
            "1.0",
            tc("foss", "2026.1"),
            vec![dep("Missing", ">=9", None)],
        )];
        let err = build_order(&all, &["App".into()], Choice::Newest).unwrap_err();
        match err {
            OrderError::Unsatisfied {
                from, requirement, ..
            } => {
                assert_eq!(from.name, "App");
                assert!(requirement.contains("Missing"), "{requirement}");
            }
            other => panic!("expected an unsatisfied requirement, got {other}"),
        }
    }

    #[test]
    fn the_order_does_not_depend_on_how_the_tree_was_read() {
        let mut all = vec![
            candidate(
                "App",
                "1.0",
                tc("foss", "2026.1"),
                vec![dep("Lib", "", None)],
            ),
            candidate("Lib", "2.0", tc("foss", "2026.1"), vec![]),
            candidate("Lib", "2.1", tc("foss", "2026.1"), vec![]),
        ];
        let first = names(&build_order(&all, &["App".into()], Choice::Newest).unwrap());
        all.reverse();
        let second = names(&build_order(&all, &["App".into()], Choice::Newest).unwrap());
        assert_eq!(first, second);
        // Newest wins by default; oldest is available for reproducing a tree.
        assert!(first.iter().any(|s| s.starts_with("Lib-2.1")), "{first:?}");
        let oldest = names(&build_order(&all, &["App".into()], Choice::Oldest).unwrap());
        assert!(
            oldest.iter().any(|s| s.starts_with("Lib-2.0")),
            "{oldest:?}"
        );
    }

    /// EasyBuild does not satisfy an unpinned dependency from an older
    /// generation. The only `ParMETIS` in a mixed tree is often `gompi-2022a`;
    /// walking it pulls that generation's GCCcore chain into a 2026 closure.
    #[test]
    fn an_unpinned_dependency_stays_inside_its_generation() {
        let old_chain = candidate("OldBase", "11.3.0", tc("GCCcore", "11.3.0"), vec![]);
        let old = candidate(
            "ParMETIS",
            "4.0.3",
            tc("gompi", "2022a"),
            vec![dep("OldBase", "", None)],
        );
        let cmake = candidate("CMake", "4.2.1", tc("GCCcore", "15.2.0"), vec![]);
        let app = candidate(
            "App",
            "1.0",
            tc("foss", "2026.1"),
            vec![
                dep("ParMETIS", "==4.0.3", None),
                dep("CMake", "==4.2.1", None),
            ],
        );
        let all = vec![app.clone(), old.clone(), old_chain, cmake];
        let closure =
            closure_against_installed(&all, &[ModuleKey::of(&app)], Choice::Newest, &|_| false);
        let built: Vec<String> = closure.to_build.iter().map(ToString::to_string).collect();
        assert!(
            built.iter().any(|s| s.starts_with("CMake-4.2.1")),
            "{built:?}"
        );
        assert!(
            built
                .iter()
                .all(|s| !s.contains("ParMETIS") && !s.contains("OldBase")),
            "{built:?}"
        );
        assert!(
            closure
                .unresolved
                .iter()
                .any(|u| u.requirement.contains("ParMETIS")),
            "{:?}",
            closure.unresolved
        );
        let err = build_order(&all, &["App".into()], Choice::Newest).unwrap_err();
        assert!(matches!(err, OrderError::Unsatisfied { .. }), "{err}");

        // A tuple that names the old toolchain is the one way out of the generation.
        let pinned = candidate(
            "Pinned",
            "1.0",
            tc("foss", "2026.1"),
            vec![dep("ParMETIS", "==4.0.3", Some(tc("gompi", "2022a")))],
        );
        let pinned_all = vec![pinned.clone(), old];
        let pinned_closure = closure_against_installed(
            &pinned_all,
            &[ModuleKey::of(&pinned)],
            Choice::Newest,
            &|_| false,
        );
        assert!(
            pinned_closure.to_build.iter().any(|k| k.name == "ParMETIS"),
            "{:?}",
            pinned_closure.to_build
        );
    }

    #[test]
    fn a_root_can_pin_its_own_version() {
        let all = vec![
            candidate("Lib", "2.0", tc("foss", "2026.1"), vec![]),
            candidate("Lib", "2.1", tc("foss", "2026.1"), vec![]),
        ];
        let order = build_order(&all, &["Lib==2.0".into()], Choice::Newest).unwrap();
        assert_eq!(names(&order), vec!["Lib-2.0-foss-2026.1".to_string()]);
    }

    #[test]
    fn reverse_closure_follows_runtime_build_extension_and_toolchain() {
        let foss = tc("foss", "2026.1");
        let mut tool = candidate("Tool", "1.0", foss.clone(), vec![]);
        tool.builddependencies = vec![dep("Lib", "==2.0", None)];
        let mut bundle = candidate("PyBundle", "1.0", foss.clone(), vec![]);
        bundle.exts_list = vec![ExtEntry {
            name: "Lib".into(),
            version: "2.0".into(),
        }];
        let all = vec![
            candidate("foss", "2026.1", tc("GCCcore", "15.2.0"), vec![]),
            candidate("Lib", "2.0", foss.clone(), vec![]),
            candidate("App", "1.0", foss.clone(), vec![dep("Lib", "==2.0", None)]),
            candidate("Mega", "1.0", foss.clone(), vec![dep("App", "==1.0", None)]),
            tool,
            bundle,
            candidate("Other", "1.0", foss, vec![]),
        ];
        let uses = reverse_uses(&all, Choice::Newest);
        let lib = ModuleKey::of(all.iter().find(|c| c.name == "Lib").unwrap());
        let hit = reverse_closure(&uses, std::slice::from_ref(&lib));
        let found: Vec<_> = hit.iter().map(|step| step.module.name.as_str()).collect();
        assert!(found.contains(&"App"), "{found:?}");
        assert!(found.contains(&"Mega"), "{found:?}");
        assert!(found.contains(&"Tool"), "{found:?}");
        assert!(found.contains(&"PyBundle"), "{found:?}");
        assert!(!found.contains(&"Other"), "{found:?}");
        assert!(!found.contains(&"foss"), "{found:?}");
        assert_eq!(
            hit.iter()
                .find(|step| step.module.name == "App")
                .unwrap()
                .kind,
            UseKind::Runtime
        );
        assert_eq!(
            hit.iter()
                .find(|step| step.module.name == "Mega")
                .unwrap()
                .via
                .iter()
                .map(|key| key.name.as_str())
                .collect::<Vec<_>>(),
            vec!["App"]
        );
        assert_eq!(
            hit.iter()
                .find(|step| step.module.name == "Tool")
                .unwrap()
                .kind,
            UseKind::BuildOnly
        );
        assert_eq!(
            hit.iter()
                .find(|step| step.module.name == "PyBundle")
                .unwrap()
                .kind,
            UseKind::Extension
        );
        let foss_key = ModuleKey::of(all.iter().find(|c| c.name == "foss").unwrap());
        let from_toolchain = reverse_closure(&uses, &[foss_key]);
        assert!(from_toolchain.iter().any(|step| step.module.name == "Lib"));
        assert!(from_toolchain
            .iter()
            .any(|step| step.module.name == "Lib" && step.kind == UseKind::Toolchain));
        assert_eq!(module_name(&lib), "Lib/2.0-foss-2026.1");
    }

    #[test]
    fn the_reverse_index_keeps_runtime_build_extension_and_toolchain() {
        let gcc = candidate("GCCcore", "15.2.0", tc("system", "system"), vec![]);
        let zlib = candidate("zlib", "1.3.1", tc("GCCcore", "15.2.0"), vec![]);
        let mut linked = candidate(
            "Linked",
            "1.0",
            tc("GCCcore", "15.2.0"),
            vec![dep("zlib", "==1.3.1", None)],
        );
        linked.builddependencies.push(dep("zlib", "==1.3.1", None));
        let mut built = candidate("Built", "1.0", tc("GCCcore", "15.2.0"), vec![]);
        built.builddependencies.push(dep("zlib", "==1.3.1", None));
        let mut bundle = candidate("Bundle", "1.0", tc("GCCcore", "15.2.0"), vec![]);
        bundle.exts_list.push(ExtEntry {
            name: "zlib".into(),
            version: "1.3.1".into(),
        });
        let all = vec![gcc, zlib.clone(), linked, built, bundle];
        let (graph, unresolved) = reachable_graph(
            &all,
            &[
                ModuleKey::of(&all[2]),
                ModuleKey::of(&all[3]),
                ModuleKey::of(&all[4]),
            ],
            Choice::Newest,
        );
        assert!(unresolved.is_empty(), "{unresolved:?}");
        let reverse = reverse_index(&graph, &all);
        let uses = &reverse[&ModuleKey::of(&zlib)];
        let kinds: BTreeMap<String, UseKind> = uses
            .iter()
            .map(|use_| (use_.dependent.name.clone(), use_.kind))
            .collect();
        assert_eq!(
            kinds.get("Linked"),
            Some(&UseKind::Runtime),
            "a runtime edge wins over a build edge: {kinds:?}"
        );
        assert_eq!(kinds.get("Built"), Some(&UseKind::BuildOnly), "{kinds:?}");
        assert_eq!(kinds.get("Bundle"), Some(&UseKind::Extension), "{kinds:?}");
        assert!(
            !kinds.contains_key("GCCcore"),
            "the toolchain is not a user of zlib: {kinds:?}"
        );
        let toolchain_users = &reverse[&ModuleKey::of(&all[0])];
        assert!(
            toolchain_users
                .iter()
                .any(|use_| use_.dependent.name == "zlib" && use_.kind == UseKind::Toolchain),
            "{toolchain_users:?}"
        );
    }

    #[test]
    fn a_missing_dependency_does_not_stop_the_reachable_graph() {
        let app = candidate(
            "App",
            "1.0",
            tc("GCCcore", "15.2.0"),
            vec![dep("Missing", "==1", None), dep("Lib", "==1", None)],
        );
        let lib = candidate("Lib", "1", tc("GCCcore", "15.2.0"), vec![]);
        let (graph, unresolved) =
            reachable_graph(&[app.clone(), lib], &[ModuleKey::of(&app)], Choice::Newest);
        assert!(graph.node_weights().any(|key| key.name == "Lib"));
        assert!(unresolved
            .iter()
            .any(|item| item.requirement.contains("Missing")));
    }

    /// `recipe hierarchy --export` describes this rule instead of enumerating
    /// versions: GCC admits system and the same-version GCCcore, and no other
    /// generation. A version that is not a fixture has to follow that rule or
    /// the order either fails or pulls an unrelated build.
    #[test]
    fn a_gcc_recipe_uses_the_synthetic_gcc_family_hierarchy() {
        let all = vec![
            candidate("GCCcore", "9.9.9", tc("system", ""), vec![]),
            candidate("GCC", "9.9.9", tc("GCCcore", "9.9.9"), vec![]),
            candidate("Lib", "1.0", tc("GCCcore", "9.9.9"), vec![]),
            candidate("Lib", "1.0", tc("GCCcore", "8.0.0"), vec![]),
            candidate("Lib", "1.0", tc("foss", "2026.1"), vec![]),
            candidate(
                "App",
                "1.0",
                tc("GCC", "9.9.9"),
                vec![dep("Lib", "==1.0", None)],
            ),
        ];
        let order = build_order(&all, &["App".into()], Choice::Newest).expect("order");
        let listed = names(&order);
        assert!(
            listed.iter().any(|name| name == "Lib-1.0-GCCcore-9.9.9"),
            "{listed:?}"
        );
        assert!(
            listed
                .iter()
                .all(|name| !name.contains("8.0.0") && !name.contains("foss-2026.1")),
            "{listed:?}"
        );
        let at = |needle: &str| {
            listed
                .iter()
                .position(|name| name == needle)
                .unwrap_or_else(|| panic!("{needle} missing from {listed:?}"))
        };
        assert!(at("GCCcore-9.9.9-system") < at("GCC-9.9.9-GCCcore-9.9.9"));
        assert!(at("GCC-9.9.9-GCCcore-9.9.9") < at("App-1.0-GCC-9.9.9"));
        assert!(at("Lib-1.0-GCCcore-9.9.9") < at("App-1.0-GCC-9.9.9"));
    }

    #[test]
    fn an_installed_module_is_a_leaf_and_its_dependencies_stay_out() {
        let base = candidate("Base", "1.0", tc("foss", "2026.1"), vec![]);
        let mid = candidate(
            "Mid",
            "1.0",
            tc("foss", "2026.1"),
            vec![dep("Base", "==1.0", None)],
        );
        let app = candidate(
            "App",
            "1.0",
            tc("foss", "2026.1"),
            vec![dep("Mid", "==1.0", None), dep("Side", "==1.0", None)],
        );
        let side = candidate("Side", "1.0", tc("foss", "2026.1"), vec![]);
        let all = vec![base, mid, app, side];
        let installed = |key: &ModuleKey| key.name == "Mid";
        let report =
            build_order_against_installed(&all, &["App".into()], Choice::Newest, &installed)
                .expect("order");
        let listed = names(&report.order);
        assert!(
            listed.iter().any(|name| name.starts_with("Side-"))
                && listed.iter().any(|name| name.starts_with("App-")),
            "{listed:?}"
        );
        assert!(
            listed
                .iter()
                .all(|name| !name.starts_with("Mid-") && !name.starts_with("Base-")),
            "{listed:?}"
        );
        let side = listed
            .iter()
            .position(|name| name.starts_with("Side-"))
            .unwrap();
        let app_at = listed
            .iter()
            .position(|name| name.starts_with("App-"))
            .unwrap();
        assert!(side < app_at, "{listed:?}");
        assert_eq!(
            report
                .installed
                .iter()
                .map(|key| key.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Mid"]
        );

        let root_installed = |key: &ModuleKey| key.name == "App";
        let empty =
            build_order_against_installed(&all, &["App".into()], Choice::Newest, &root_installed)
                .expect("installed root");
        assert!(empty.order.is_empty(), "{:?}", names(&empty.order));
        assert_eq!(empty.installed.len(), 1);

        let plain = build_order(&all, &["App".into()], Choice::Newest).expect("plain");
        assert!(names(&plain).iter().any(|name| name.starts_with("Base-")));
        assert!(names(&plain).iter().any(|name| name.starts_with("Mid-")));
    }

    #[test]
    fn satisfies_honors_explicit_toolchain_when_system_variant_shares_version() {
        let binutils_system = Candidate {
            name: "binutils".into(),
            version: "2.38".into(),
            toolchain: tc("system", "system"),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: String::new(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            easyblock: None,
            moduleclass: None,
        };
        let binutils_gcccore = Candidate {
            name: "binutils".into(),
            version: "2.38".into(),
            toolchain: tc("GCCcore", "11.3.0"),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: String::new(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            easyblock: None,
            moduleclass: None,
        };
        let dep = DepReq {
            name: "binutils".into(),
            version_req: "==2.38".into(),
            versionsuffix: Some(String::new()),
            toolchain: Some(tc("GCCcore", "11.3.0")),
        };
        assert!(!satisfies(&binutils_system, &dep));
        assert!(satisfies(&binutils_gcccore, &dep));

        let system_suffixed = Candidate {
            name: "cuQuantum".into(),
            version: "25.03.0.11".into(),
            toolchain: tc("system", "system"),
            versionsuffix: Some("-CUDA-12.6.0".into()),
            versionprefix: None,
            easyconfig_path: String::new(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            easyblock: None,
            moduleclass: None,
        };
        let system_dep = DepReq {
            name: "cuQuantum".into(),
            version_req: "==25.03.0.11-CUDA-12.6.0".into(),
            versionsuffix: Some(String::new()),
            toolchain: Some(tc("system", "system")),
        };
        assert!(satisfies(&system_suffixed, &system_dep));
    }

    #[test]
    fn satisfies_rejects_suffixed_candidate_for_bare_dep_unless_combined() {
        let suitesparse_foss_metis = Candidate {
            name: "SuiteSparse".into(),
            version: "7.11.0".into(),
            toolchain: tc("foss", "2025b"),
            versionsuffix: Some("-METIS-5.1.0".into()),
            versionprefix: None,
            easyconfig_path: String::new(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            easyblock: None,
            moduleclass: None,
        };
        let suitesparse_gfbf = Candidate {
            name: "SuiteSparse".into(),
            version: "7.11.0".into(),
            toolchain: tc("gfbf", "2025b"),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: String::new(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            easyblock: None,
            moduleclass: None,
        };
        let bare_dep = DepReq {
            name: "SuiteSparse".into(),
            version_req: "==7.11.0".into(),
            versionsuffix: None,
            toolchain: None,
        };
        assert!(
            !satisfies(&suitesparse_foss_metis, &bare_dep),
            "2-tuple ('SuiteSparse', '7.11.0') must not match -METIS-5.1.0 suffixed build"
        );
        assert!(satisfies(&suitesparse_gfbf, &bare_dep));

        let mcr_dot = Candidate {
            name: "MCR".into(),
            version: "R2019b".into(),
            toolchain: tc("system", "system"),
            versionsuffix: Some(".8".into()),
            versionprefix: None,
            easyconfig_path: String::new(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            easyblock: None,
            moduleclass: None,
        };
        let mcr_combined_dep = DepReq {
            name: "MCR".into(),
            version_req: "==R2019b.8".into(),
            versionsuffix: None,
            toolchain: None,
        };
        assert!(
            satisfies(&mcr_dot, &mcr_combined_dep),
            "exact combined stem+suffix pin such as ('MCR', 'R2019b.8') must still match"
        );
    }

    /// Easyconfig file names that would add `eb` words or lines to a list.
    const HOSTILE_NAMES: &[&str] = &[
        "a b.eb",
        "x.eb\n--hooks=h.py",
        "-x.eb",
        "a\tb.eb",
        "it's.eb",
        "a\"b.eb",
    ];

    #[test]
    fn a_hostile_easyconfig_path_is_refused_in_both_order_lists() {
        for name in HOSTILE_NAMES {
            let mut hostile = candidate("Tool", "1.0", tc("GCCcore", "15.2.0"), vec![]);
            hostile.easyconfig_path = format!("/home/alice/easyconfigs/t/Tool/{name}");
            let order = vec![
                candidate("Base", "0.9", tc("GCCcore", "15.2.0"), vec![]),
                hostile,
            ];
            let error = format_order_names(&order).unwrap_err();
            let text = error.to_string();
            assert!(
                text.contains(&format!("{:?}", order[1].easyconfig_path)),
                "{text}"
            );
            assert!(
                text.contains("cannot be written into a build list"),
                "{text}"
            );
            // The path list holds the whole path as its word, so a leading
            // `-` of the file name is inside the word and harmless there.
            if !name.starts_with('-') {
                let error = format_order(&order).unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("cannot be written into a build list"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn order_lists_keep_ordinary_names() {
        let order = vec![
            candidate("Base", "0.9", tc("GCCcore", "15.2.0"), vec![]),
            candidate("App", "1.0", tc("foss", "2026.1"), vec![]),
        ];
        assert_eq!(
            format_order(&order).unwrap(),
            "x/Base/Base-0.9.eb\nx/App/App-1.0.eb\n"
        );
        assert_eq!(
            format_order_names(&order).unwrap(),
            "Base-0.9.eb\nApp-1.0.eb\n"
        );
        // A module without an easyconfig has no line in either list.
        let mut bare = candidate("Bare", "1.0", tc("GCCcore", "15.2.0"), vec![]);
        bare.easyconfig_path = String::new();
        assert_eq!(format_order(&[bare.clone()]).unwrap(), "");
        assert_eq!(format_order_names(&[bare]).unwrap(), "");
    }
}
