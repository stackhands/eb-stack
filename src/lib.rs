//! EasyBuild stack lock: parse `.eb` files, resolvo SAT co-select, planned SBOM.
#![warn(missing_docs)]

pub mod accel_install;
pub mod arch_known_failures;
pub mod arch_support;
pub mod artifact_class;
pub mod backport;
pub mod batch;
pub mod bot_result;
pub mod build_backend;
pub mod build_order;
pub mod buildenv;
pub mod bump_companion;
pub mod campaign;
pub mod cargo;
mod classified_open;
pub mod cli_parse;
pub mod component_reach;
mod conda_build_script;
pub mod cran;
pub mod cuda_cc;
pub mod dep_filter;
pub mod dep_versions;
pub mod domain;
pub mod easyblock_reach;
pub mod easyblock_skeleton;
mod easyconfig_tree;
pub mod easystack;
pub mod eb_easyblock;
mod eb_emit;
pub mod eb_engine_export;
pub mod eb_hooks;
pub mod eb_maintainer;
pub mod eb_module;
pub mod eb_parse;
pub mod eb_run;
pub mod eb_style;
/// EasyBuild's built-in `%(...)s` template constants and their expansions.
pub mod eb_template_constants;
pub mod ecosystem;
pub mod file_presence;
pub mod findings;
pub mod fix_cost;
pub mod fs_probe;
pub mod gap;
pub mod generation_lint;
mod git_cmd;
pub use crate::ecosystem::parse_package_index;
mod foreign;
pub mod from_commit;
pub mod fuzz_harness;
pub mod hierarchy;
mod index_bump;
pub mod inode_budget;
pub mod input_hash;
mod install_prefix;
pub mod jenkins;
pub mod ledger;
#[cfg(unix)]
pub mod ledger_evidence;
#[cfg(unix)]
pub mod ledger_maintenance;
pub mod ledger_provider;
pub mod ledger_tiles;
pub mod list_word;
pub mod luarocks;
mod manifest;
pub mod mcp;
mod patch_apply;
#[rustfmt::skip]
pub mod merge_order;
pub mod miner;
pub mod modulerc;
pub mod observed_bindings;
pub mod oom_profile;
pub mod osv;
mod osv_git;
pub mod package;
pub mod package_catalog;
pub mod package_closure;
pub mod package_config;
pub mod package_emit;
pub mod package_solve;
pub mod package_sources;
pub mod package_workflow;
pub mod patch_evolution;
pub mod planning_capacity;
pub mod planning_storage;
pub mod pr_overlap;
pub mod provided;
pub mod provides;
pub mod pypi;
pub mod raku;
pub mod rebuild_set;
pub mod recipe_review;
pub mod registry;
pub mod report;
pub mod repro_report;
pub mod resolvo_provider;
pub mod robot_lookup;
pub mod sbom;
pub mod sbom_det;
pub mod schedule;
pub mod schedule_node;
pub mod schedule_run;
pub mod select;
pub mod shadow;
pub mod shard;
mod shard_sources;
pub mod shard_trees;
pub mod site_commands;
pub mod source_fetch;
pub mod source_probe;
pub mod source_tree;
mod spack_syntax;
pub mod target;
pub mod test_selector;
#[cfg(test)]
mod test_support;
pub mod upstream;
pub mod version;
pub mod wheel_tags;
pub mod where_inventory;
pub mod workflows;
pub mod workspace_fs;

pub use artifact_class::{
    classify_foreign, classify_url, declared_version, verify_declared_version, verify_sources,
    ArtifactClass, DeclaredVersion, FindingLevel, SeededChecksum, SourceFinding,
};
pub use build_order::{
    build_order, format_order, module_name, reverse_closure, reverse_uses, Choice, ClosureStep,
    ModuleKey, OrderError, ReverseUse, UseKind,
};
pub use domain::*;
pub use easystack::{lock_to_easystack, parse_easystack_entries, EasystackEntry, EasystackOptions};
pub use eb_maintainer::{
    check_cross_generation_pins, check_dep_toolchain_pins, check_duplicate_upstream,
    check_fat_build, check_maintainer_acceptability, check_maintainer_acceptability_text,
    check_shell_monsters, MaintainerFinding, MaintainerReport, MaintainerSeverity,
};
pub use eb_parse::candidate_matches_dep_for_recipe;
pub use eb_parse::{
    candidate_matches_dep, check_recipe_deps, easyconfig_basename, easyconfig_basename_with_prefix,
    easyconfig_letter_dir, existing_versions, filter_toolchain, filter_toolchain_hierarchy,
    lock_from_candidates, merge_candidates_with_precedence, packaging_gate, parse_easyconfig_file,
    parse_easyconfig_tree, parse_easyconfig_trees, resolve_easyconfig_file,
    resolve_easyconfig_file_for_arch, resolve_easyconfig_file_reporting,
    resolve_easyconfig_file_reporting_for_arch, resolve_easyconfig_str,
    resolve_easyconfig_str_for_arch, resolve_easyconfig_str_reporting,
    resolve_easyconfig_str_reporting_for_arch, validate_lock_deps, version_field_to_req,
    ExistingVersionsQuery, MissingDep, ParseTreeResult, RecipeDepCheck, ResolvedDep,
    ResolvedEasyconfig, ResolvedExt, SkippedEasyconfig, SkippedStatement,
};
pub use eb_style::{
    blocks_clean, findings_clean, findings_error_free, format_style, format_style_file,
    is_formatting_code, lint_recipe_files, lint_recipe_files_against, lint_recipe_files_scoped,
    lint_style, lint_style_with, python_syntax_error, severity_for, CheckContribReport,
    FormatStyleResult, LintOptions, RecipeLintFile, RecipeLintReport, RecipeScope, Severity,
    StyleError, StyleFinding, EB_MAX_LINE,
};
pub use foreign::{
    detect_foreign_format, parse_foreign_path, parse_foreign_str, ForeignDep, ForeignError,
    ForeignFormat, ForeignPatch, ForeignRecipe, ForeignResidual, ForeignRule, ForeignRuleKind,
    ForeignSanityPaths, ForeignSource, ForeignVariant,
};
pub use hierarchy::hierarchy_for_with_tree;
pub use hierarchy::{
    count_generation_dep_versions, filter_candidates_in_hierarchy, hierarchy_for,
    hierarchy_member_rank, is_system_toolchain, known_hierarchy, load_hierarchy_fixture,
    pick_consensus_version, prefer_non_system_candidates, resolve_dep_version_in_hierarchy,
    resolve_dep_version_in_hierarchy_opts, resolve_dep_versions_for_specs,
    resolve_dep_versions_in_hierarchy, resolve_dep_versions_in_hierarchy_strict, toolchains_match,
    HierarchyError, ResolveDepOpts, SourceDepSpec, ToolchainHierarchy,
};
pub use input_hash::{changed, input_hashes, InputHash};
pub use manifest::package_plan_from_foreign;
pub use miner::{
    compare_reproduction, is_backfill, is_toolchain_meta_recipe, normalize_for_scoring,
    score_reproduction, DiffLine, DiffTag, ReproComparison, ReproScore,
};
pub use package_catalog::{
    resolve_package_catalog_layers, CatalogProviderKind, PackageCatalogError, PackageCatalogLayer,
    PackageSourceCatalog, PackageSourceProvider, PACKAGE_CATALOG_SCHEMA_VERSION,
};
pub use package_closure::{
    merge_closure_sboms, package_layout_segment, plan_package_closure,
    plan_package_closure_with_options, plan_package_closure_with_sources, write_package_closure,
    ClosureBuildOrder, ClosurePackageRef, ClosurePlanDocument, PackageClosure, PackageClosureError,
    WrittenPackageClosure, CLOSURE_BUNDLE_SCHEMA_VERSION,
};
pub use package_emit::{emit_profile_easyconfigs, EmittedEasyconfig, PackageEmitError};
pub use package_solve::{
    check_plan_solvable_across_variants, solve_package_profile,
    solve_package_profile_with_hierarchy, solve_package_profile_with_hierarchy_timeout,
    unsatisfied_direct_dependencies, unsatisfied_direct_dependencies_with_hierarchy,
    MultiVariantSolvability, ProfileSolveError, UnsatisfiedDirectDependency, VariantSolvability,
    VariantSolvabilityStatus, VariantSolveTarget,
};
pub use package_sources::{
    discover_provider_for_hole, map_source_toolchain_to_target,
    package_identity as source_package_identity, DiscoveredCandidate, PackageSourceError,
    PackageSourceIndex, PackageSourceRoots, ProviderDiscoveryError, SourceParseFailure, SourceRoot,
    SourceRootKind, PACKAGE_SOURCE_ROOTS_SCHEMA_VERSION,
};
pub use package_workflow::{
    complete_package_bump, complete_package_bump_with_options, complete_package_bundle,
    complete_package_bundle_with_hierarchy, complete_package_bundle_with_options,
    emit_easyblock_skeleton, inspect_new_package, missing_easyblock_residual, plan_new_package,
    plan_new_package_with, plan_package_bump, plan_package_bump_with, prepare_new_package_plan,
    prepare_package_bump, raise_missing_easyblock, relative_posix,
    stack_policy_with_bump_overrides, validate_path_segment, write_package_bundle,
    write_package_bundle_into, BumpPackageRequest, NewPackageRequest, PackageBundle,
    PackageEmitOptions, PackageWorkflowError, WrittenPackageBundle,
};
pub use provides::{
    existing_language_provider, expand_extension_provides, extension_parent_path,
    overlay_package_identity, path_is_extension_provide, refuses_pip_overlay,
    resolve_extension_provider, EXT_PROVIDE_MARKER,
};
pub use registry::{
    is_registry_name, materialize_pypi, materialize_registry_name, MapClient, MaterializedIngest,
    RegistryClient, RegistryError, UreqClient,
};
pub use report::{
    classify_stack_diff, format_build_list, format_stack_diff_markdown, ordered_build_paths,
    ordered_packages, PackageChange, PackageChangeKind,
};
pub use repro_report::{
    check_case_against_ratchet, check_ratchet, read_case_scores, render_scoreboard_table,
    score_with_allowance, write_case_score, RatchetViolation, ReproCaseScore, ReproRatchet,
    ReproReportError, ScoredReproduction, StaleAllowance,
};
pub use resolvo_provider::solve_with_stack_policy;
pub use sbom::{
    artifact_facts_for_lock, build_dep_map_from_universe, dep_map_from_universe, dep_maps_for_lock,
    host_build_environment, lock_to_bom, lock_to_bom_with_facts, lock_to_cyclonedx,
    lock_to_cyclonedx_from_recipes, lock_to_cyclonedx_with_deps, lock_to_cyclonedx_with_facts,
    lock_to_cyclonedx_with_runtime_and_build, solved_dependency_dot, write_solved_dependency_graph,
    ArtifactFacts, SbomFacts, SbomReadStats,
};
pub use select::{resolvo_resolve_dep_versions, select_stack, SelectError};

use anyhow::{bail, Context, Result};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

use crate::version::cmp_version;

/// Read and deserialize a JSON file, naming the path in either failure.
pub fn load_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let s = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&s).with_context(|| format!("parse {}", path.display()))
}

/// Write pretty-printed JSON, creating the parent directory first.
pub fn write_json_pretty(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    let s = serde_json::to_string_pretty(value)?;
    fs::write(path, s + "\n").with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Errors when choosing which toolchain generation is the baseline.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BaselineGenError {
    /// `--baseline-toolchain-version` (or equivalent) is not present in the tree.
    #[error(
        "baseline toolchain version {0} not found among same-family generations in the baseline tree"
    )]
    ExplicitNotFound(String),
    /// Default rule needs a generation strictly lower than the policy target.
    #[error(
        "no toolchain generation lower than target {target} among {found:?}; \
         pass --baseline-toolchain-version or provide a lower generation in the baseline tree"
    )]
    NoLowerGeneration {
        /// Generation that was asked for.
        target: String,
        /// Generations present in the tree instead.
        found: Vec<String>,
    },
}

/// Choose the baseline toolchain version for a same-family multi-generation tree.
///
/// If explicit is set, that version must appear in versions and is used as-is.
/// Otherwise select the nearest lower generation than target_version under
/// cmp_version ordering (greatest version strictly less than the target).
///
/// This replaces an earlier first-non-target in BTreeSet sort order pick, which
/// is wrong when more than one non-target generation is present (for example
/// 2024b before 2025a when the target is 2025b).
pub fn select_baseline_generation(
    versions: impl IntoIterator<Item = impl AsRef<str>>,
    target_version: &str,
    explicit: Option<&str>,
) -> std::result::Result<String, BaselineGenError> {
    let mut vers: Vec<String> = versions
        .into_iter()
        .map(|v| v.as_ref().to_string())
        .collect();
    vers.sort_by(|a, b| cmp_version(a, b));
    vers.dedup();

    if let Some(ex) = explicit {
        if vers.iter().any(|v| v == ex) {
            return Ok(ex.to_string());
        }
        return Err(BaselineGenError::ExplicitNotFound(ex.to_string()));
    }

    // Nearest lower: greatest version strictly less than target (list is sorted ascending).
    let mut best: Option<String> = None;
    for v in &vers {
        if cmp_version(v, target_version) == Ordering::Less {
            best = Some(v.clone());
        }
    }
    best.ok_or_else(|| BaselineGenError::NoLowerGeneration {
        target: target_version.to_string(),
        found: vers,
    })
}

/// Filter baseline candidates to one generation of the policy toolchain family.
///
/// When the tree only contains the policy target version (single generation), candidates
/// are left unchanged. When other versions of the same toolchain name exist, applies
/// [`select_baseline_generation`] (optional explicit override, else nearest lower).
pub fn filter_baseline_candidates(
    base_cands: &[Candidate],
    policy_toolchain: &Toolchain,
    explicit_baseline_version: Option<&str>,
) -> Result<Vec<Candidate>> {
    let family: Vec<&Candidate> = base_cands
        .iter()
        .filter(|c| c.toolchain.name == policy_toolchain.name)
        .collect();
    if family.is_empty() {
        return Ok(base_cands.to_vec());
    }

    let versions: Vec<String> = {
        let mut v: Vec<String> = family.iter().map(|c| c.toolchain.version.clone()).collect();
        v.sort_by(|a, b| cmp_version(a, b));
        v.dedup();
        v
    };

    let only_target = versions.len() == 1 && versions[0] == policy_toolchain.version;
    if only_target && explicit_baseline_version.is_none() {
        return Ok(base_cands.to_vec());
    }

    // Multi-generation (or explicit override): pick one version of this family.
    if versions.len() > 1
        || explicit_baseline_version.is_some()
        || versions.iter().any(|v| v != &policy_toolchain.version)
    {
        let bv = select_baseline_generation(
            versions.iter().map(|s| s.as_str()),
            &policy_toolchain.version,
            explicit_baseline_version,
        )?;
        Ok(base_cands
            .iter()
            .filter(|c| c.toolchain.name == policy_toolchain.name && c.toolchain.version == bv)
            .cloned()
            .collect())
    } else {
        Ok(base_cands.to_vec())
    }
}

/// Write text to a path, creating the parent directory first.
pub fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        }
    }
    fs::write(path, text).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Optional operator artifacts written after a successful solve.
#[derive(Debug, Clone, Default)]
pub struct SolveExtraOut<'a> {
    /// Where to write the ordered build list, when one is wanted.
    pub build_list_out: Option<&'a Path>,
    /// Where to write the stack diff against the baseline, when one is wanted.
    pub stack_diff_out: Option<&'a Path>,
    /// Leave the modules the baseline provides out of the build list, so it
    /// holds only what a site layer has to build on top.
    pub build_list_excludes_baseline: bool,
    /// Where to write the same list in the Jenkins build-list format, when
    /// one is wanted. Honours `build_list_excludes_baseline` too.
    pub jenkins_build_list_out: Option<&'a Path>,
    /// Flags carried into the Jenkins list and the GPU systems for CUDA modules.
    pub jenkins: jenkins::JenkinsOptions,
    /// Dependency names to drop from every recipe before solving, as
    /// EasyBuild's `--filter-deps` does: the host or a compat layer provides
    /// them, so they are neither solved nor built.
    pub filter_deps: &'a [String],
}

/// Drop every runtime and build dependency selected by EasyBuild's
/// `--filter-deps` rules.
///
/// A bare name drops every version. `name=version` and `name=[low:high]`
/// follow `EasyConfig.dep_is_filtered`, including exclusive range limits.
/// The dependency is removed before the solve, so its own dependencies are
/// not pulled in either.
pub fn filter_deps(candidates: &mut [Candidate], specs: &[String]) -> Result<()> {
    let filter = dep_filter::FilterDeps::parse(specs)
        .map_err(|error| anyhow::anyhow!("--filter-deps: {error}"))?;
    filter.apply(candidates);
    Ok(())
}

fn write_lock_sbom_and_extras(
    lock: &StackLock,
    baseline: Option<&StackLock>,
    lock_out: &Path,
    sbom_out: Option<&Path>,
    extra: SolveExtraOut<'_>,
) -> Result<()> {
    write_json_pretty(lock_out, lock)?;
    // SBOM is opt-in: only write when the caller supplies an output path.
    // The document is the one `stack sbom` writes from this lock: edges and
    // checksums come from the easyconfigs, not from the in-memory universe.
    if let Some(path) = sbom_out {
        let (sbom, _stats) = lock_to_cyclonedx_from_recipes(lock, lock_out);
        write_json_pretty(path, &sbom)?;
    }

    if extra.build_list_excludes_baseline && baseline.is_none() {
        bail!("excluding the baseline from the build list requires a baseline");
    }
    if extra.build_list_out.is_some() || extra.jenkins_build_list_out.is_some() {
        // The same edges the SBOM just wrote: lock identity, runtime and
        // build. A name-keyed map drops the second version of one name and
        // cannot say which build a tuple needs.
        let edges = sbom::closure_edges_for_lock(lock, lock_out);
        if let Some(path) = extra.build_list_out {
            let text = match baseline.filter(|_| extra.build_list_excludes_baseline) {
                Some(base) => report::format_build_list_excluding(lock, &edges, base)?,
                None => format_build_list(lock, &edges)?,
            };
            write_text(path, &text)?;
        }
        if let Some(path) = extra.jenkins_build_list_out {
            let provided = baseline.filter(|_| extra.build_list_excludes_baseline);
            let packages = report::ordered_packages(lock, &edges)
                .into_iter()
                .filter(|p| provided.is_none_or(|b| !report::provides(b, p)));
            write_text(path, &jenkins::format_build_list(packages, &extra.jenkins)?)?;
        }
    }
    if let Some(path) = extra.stack_diff_out {
        let Some(base) = baseline else {
            bail!(
                "stack-diff-out requires a baseline lock (pass --baseline-easyconfigs or --baseline-easystack)"
            );
        };
        let md = format_stack_diff_markdown(base, lock);
        write_text(path, &md)?;
    }
    Ok(())
}

/// Parse easyconfigs dir(s), filter to policy toolchain, solve with resolvo, write lock
/// (and optional CycloneDX SBOM when `sbom_out` is `Some`).
///
/// `easyconfigs_roots` may list multiple trees; later paths override earlier ones for
/// the same name+version+toolchain (site overlay on upstream).
///
/// When `baseline_easyconfigs` is set and that tree holds multiple generations of the
/// policy toolchain family, the baseline generation is chosen by
/// [`select_baseline_generation`]: optional `baseline_toolchain_version` override, else
/// the nearest lower generation than the policy target.
pub fn solve_from_easyconfigs(
    easyconfigs_roots: &[&Path],
    policy_path: &Path,
    baseline_easyconfigs: Option<&Path>,
    lock_out: &Path,
    sbom_out: Option<&Path>,
) -> Result<StackLock> {
    solve_from_easyconfigs_with_baseline_version_and_extras(
        easyconfigs_roots,
        policy_path,
        baseline_easyconfigs,
        None,
        lock_out,
        sbom_out,
        SolveExtraOut::default(),
    )
}

/// Like [`solve_from_easyconfigs`], with an optional explicit baseline toolchain version.
pub fn solve_from_easyconfigs_with_baseline_version(
    easyconfigs_roots: &[&Path],
    policy_path: &Path,
    baseline_easyconfigs: Option<&Path>,
    baseline_toolchain_version: Option<&str>,
    lock_out: &Path,
    sbom_out: Option<&Path>,
) -> Result<StackLock> {
    solve_from_easyconfigs_with_baseline_version_and_extras(
        easyconfigs_roots,
        policy_path,
        baseline_easyconfigs,
        baseline_toolchain_version,
        lock_out,
        sbom_out,
        SolveExtraOut::default(),
    )
}

/// Like [`solve_from_easyconfigs`], optionally writing build-list and stack-diff files.
pub fn solve_from_easyconfigs_with_extras(
    easyconfigs_roots: &[&Path],
    policy_path: &Path,
    baseline_easyconfigs: Option<&Path>,
    lock_out: &Path,
    sbom_out: Option<&Path>,
    extra: SolveExtraOut<'_>,
) -> Result<StackLock> {
    solve_from_easyconfigs_with_baseline_version_and_extras(
        easyconfigs_roots,
        policy_path,
        baseline_easyconfigs,
        None,
        lock_out,
        sbom_out,
        extra,
    )
}

/// Full form: explicit baseline toolchain generation selection (see
/// [`select_baseline_generation`]) plus optional operator artifacts (build list /
/// stack diff, see [`SolveExtraOut`]). SBOM is written only when `sbom_out` is `Some`.
///
/// Multiple `easyconfigs_roots` are merged with later-path overlay precedence.
pub fn solve_from_easyconfigs_with_baseline_version_and_extras(
    easyconfigs_roots: &[&Path],
    policy_path: &Path,
    baseline_easyconfigs: Option<&Path>,
    baseline_toolchain_version: Option<&str>,
    lock_out: &Path,
    sbom_out: Option<&Path>,
    extra: SolveExtraOut<'_>,
) -> Result<StackLock> {
    let baseline = match baseline_easyconfigs {
        Some(root) => BaselineSource::Tree {
            root,
            toolchain_version: baseline_toolchain_version,
        },
        None => BaselineSource::None,
    };
    solve_with_baseline_source(
        easyconfigs_roots,
        policy_path,
        baseline,
        lock_out,
        sbom_out,
        extra,
    )
}

/// The modules a set of easystacks installs, restricted to one toolchain family.
///
/// Every entry is matched by filename against `candidates`; an entry pinned
/// with `from-commit` is read from that commit of `commits_repo` instead, when
/// one is given, since the commit is what was built and develop may since have
/// changed the file. Each matched recipe brings its whole pinned closure, the
/// way EasyBuild's robot installs it. Modules outside every family in
/// `families` are dropped, so an `lfoss` entry does not show up as removed
/// from a `foss` stack unless `lfoss` is one of the families. Each family is a
/// toolchain and the members of its hierarchy; the first names the lock.
///
/// Returns the lock and the entries that matched nothing, as `file` or
/// `file @ commit`.
pub fn baseline_from_easystacks(
    easystacks: &[&Path],
    candidates: &[Candidate],
    commits_repo: Option<&Path>,
    families: &[(Toolchain, Vec<Toolchain>)],
) -> Result<(StackLock, Vec<String>)> {
    let Some((policy_toolchain, _)) = families.first() else {
        bail!("an easystack baseline needs at least one toolchain family");
    };
    let mut entries = Vec::new();
    for path in easystacks {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading easystack {}", path.display()))?;
        entries.extend(
            easystack::parse_easystack_entries(&text)
                .with_context(|| format!("parsing easystack {}", path.display()))?,
        );
    }
    let overlay = match commits_repo {
        Some(repo) => overlay_from_commits(repo, &entries)?,
        None => Vec::new(),
    };
    let filename = |c: &Candidate| {
        c.easyconfig_path
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string()
    };
    let mut universe: Vec<Candidate> = candidates.to_vec();
    let mut unresolved = Vec::new();
    let mut starts = Vec::new();
    for entry in &entries {
        let from_overlay = entry.from_commit.as_ref().and_then(|commit| {
            overlay
                .iter()
                .find(|(c, cand)| c == commit && filename(cand) == entry.file)
                .map(|(_, cand)| cand)
        });
        let found = from_overlay.or_else(|| candidates.iter().find(|c| filename(c) == entry.file));
        match found {
            Some(cand) => {
                let key = ModuleKey::of(cand);
                if from_overlay.is_some() {
                    universe.retain(|c| ModuleKey::of(c) != key);
                    universe.push(cand.clone());
                }
                starts.push(key);
            }
            None => unresolved.push(match &entry.from_commit {
                Some(commit) => format!("{} @ {}", entry.file, &commit[..commit.len().min(10)]),
                None => entry.file.clone(),
            }),
        }
    }
    let graph = build_order::graph_from_keys(&universe, &starts, Choice::Newest)
        .map_err(|e| anyhow::anyhow!("baseline closure: {e}"))?;
    let keys: std::collections::BTreeSet<ModuleKey> = graph.node_weights().cloned().collect();
    let closure: Vec<Candidate> = universe
        .into_iter()
        .filter(|c| keys.contains(&ModuleKey::of(c)))
        .collect();
    let in_family: Vec<Candidate> = closure
        .iter()
        .filter(|c| {
            families.iter().any(|(tc, members)| {
                !filter_toolchain_hierarchy(std::slice::from_ref(*c), tc, members).is_empty()
            })
        })
        .cloned()
        .collect();
    let lock = lock_from_candidates(
        &in_family,
        Some(format!(
            "{}-{}",
            policy_toolchain.name, policy_toolchain.version
        )),
        "eb_parse_easystack",
    );
    Ok((lock, unresolved))
}

/// Parse the recipes that `from-commit` entries name, each from its commit.
///
/// Files are written under a temporary directory one subdirectory per commit
/// and parsed there; the directory is removed before returning.
fn overlay_from_commits(
    repo: &Path,
    entries: &[easystack::EasystackEntry],
) -> Result<Vec<(String, Candidate)>> {
    let git = |args: &[&str]| -> Result<String> {
        let out = git_cmd::git(Some(repo))
            .args(args)
            .output()
            .with_context(|| format!("running git in {}", repo.display()))?;
        if !out.status.success() {
            bail!(
                "git {} in {}: {}",
                args.join(" "),
                repo.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let mut by_commit: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in entries {
        if let Some(commit) = &e.from_commit {
            by_commit.entry(commit).or_default().push(&e.file);
        }
    }
    // A directory named only with the process id is shared by every
    // from-commit read in this process, and it is a name another user can
    // create first in a shared temporary directory. Each read gets a
    // directory `create_dir` made, which fails if the path already exists.
    let dir = private_temp_dir("eb-stack-from-commit")?;
    let mut out = Vec::new();
    let result = (|| -> Result<()> {
        for (commit, files) in &by_commit {
            let listing = git(&[
                "ls-tree",
                "-r",
                "--name-only",
                commit,
                "easybuild/easyconfigs",
            ])?;
            let root = dir.0.join(commit);
            for file in files {
                let Some(path) = listing.lines().find(|p| p.ends_with(&format!("/{file}"))) else {
                    continue;
                };
                let text = git(&[
                    "show",
                    "--no-ext-diff",
                    "--no-textconv",
                    &format!("{commit}:{path}"),
                ])?;
                let dst = root.join(path);
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dst, text)?;
            }
            if root.is_dir() {
                let tree = parse_easyconfig_tree(&root).map_err(|e| anyhow::anyhow!(e))?;
                out.extend(tree.candidates.into_iter().map(|c| (commit.to_string(), c)));
            }
        }
        Ok(())
    })();
    drop(dir);
    result.map(|()| out)
}

/// A directory this call created under the temporary directory, removed on drop.
struct PrivateTempDir(std::path::PathBuf);

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Create a new directory. A path that already exists, including one planted
/// before this call, is not used.
fn private_temp_dir(prefix: &str) -> Result<PrivateTempDir> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let path = base.join(format!(
            "{prefix}-{}-{nanos}-{sequence}",
            std::process::id()
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(PrivateTempDir(path)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).context(format!("create temporary directory {}", path.display()));
            }
        }
    }
    bail!(
        "could not create a private temporary directory under {}",
        base.display()
    );
}

/// What a solve compares its result against.
#[derive(Debug, Clone, Copy)]
pub enum BaselineSource<'a> {
    /// No baseline: the stack diff cannot be written.
    None,
    /// The policy family's previous generation in an easyconfigs tree, chosen
    /// by [`select_baseline_generation`].
    Tree {
        /// Tree to read.
        root: &'a Path,
        /// Generation to take instead of the nearest lower one.
        toolchain_version: Option<&'a str>,
    },
    /// What a set of easystacks installs: every entry and everything its
    /// recipe pins, read from the solve's own trees. This is what a software
    /// layer already ships, so `Unchanged` in the stack diff means "provided".
    Easystacks {
        /// Easystack files, as EESSI keeps them per version.
        files: &'a [&'a Path],
        /// easybuild-easyconfigs checkout to read `from-commit` entries from.
        /// Without it those entries are matched by filename in the trees.
        commits_repo: Option<&'a Path>,
        /// Toolchain families kept in the baseline besides the policy's, such
        /// as `lfoss` beside `foss` for an EESSI version that ships both.
        also_toolchains: &'a [Toolchain],
    },
}

/// Solve, comparing against the baseline `baseline` names.
pub fn solve_with_baseline_source(
    easyconfigs_roots: &[&Path],
    policy_path: &Path,
    baseline_source: BaselineSource<'_>,
    lock_out: &Path,
    sbom_out: Option<&Path>,
    extra: SolveExtraOut<'_>,
) -> Result<StackLock> {
    if easyconfigs_roots.is_empty() {
        bail!("at least one --easyconfigs path is required");
    }
    let policy: Policy = load_json_file(policy_path)?;
    let tree = parse_easyconfig_trees(easyconfigs_roots).map_err(|e| anyhow::anyhow!(e))?;
    if !tree.skipped.is_empty() {
        eprintln!(
            "parse: skipped {} unparseable easyconfig(s) across {} tree(s)",
            tree.skip_count(),
            easyconfigs_roots.len()
        );
        for s in tree.skipped.iter().take(20) {
            eprintln!("  skip {}: {}", s.path, s.error);
        }
        if tree.skipped.len() > 20 {
            eprintln!("  ... and {} more", tree.skipped.len() - 20);
        }
    }
    let mut all = tree.candidates;
    filter_deps(&mut all, extra.filter_deps)?;
    // The universe has to carry the subtoolchains as well as the policy
    // toolchain, or a member's own build dependencies read as missing
    // packages. The hierarchy comes from the tree when no fixture knows the
    // generation, which is what a brand-new one needs.
    let hierarchy_members =
        crate::hierarchy::hierarchy_for_with_tree(&policy.toolchain, None, &all)
            .map(|h| h.members)
            .unwrap_or_default();
    // EasyBuild permits a dependency tuple to name its own toolchain. Such a
    // tuple deliberately reaches outside the policy hierarchy, and the
    // selected recipe's implicit dependencies then use that toolchain's
    // hierarchy. Keep that dependency closure in the universe; the resolver
    // still prevents bare tuples from falling into unrelated generations.
    let expanded_all = crate::provides::expand_extension_provides(&all);
    let universe_cands = crate::resolvo_provider::dependency_candidate_scope(
        &policy,
        &expanded_all,
        &hierarchy_members,
    );
    if universe_cands.is_empty() {
        let roots_disp = easyconfigs_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "no easyconfigs for toolchain {}-{} under [{}]",
            policy.toolchain.name,
            policy.toolchain.version,
            roots_disp
        );
    }
    let hierarchy = crate::hierarchy::ToolchainHierarchy {
        parent: policy.toolchain.clone(),
        members: hierarchy_members.clone(),
    };
    for pin in &policy.pins {
        if let Some(found) = crate::hierarchy::name_outside_hierarchy(
            &pin.name,
            &hierarchy,
            &universe_cands,
            &expanded_all,
        ) {
            bail!("pin {} {}: {found}", pin.name, pin.version_req);
        }
    }
    let universe = Universe {
        toolchain: policy.toolchain.clone(),
        generation_label: Some(format!(
            "{}-{}",
            policy.toolchain.name, policy.toolchain.version
        )),
        candidates: universe_cands.clone(),
    };

    let baseline = if let BaselineSource::Easystacks {
        files,
        commits_repo,
        also_toolchains,
    } = baseline_source
    {
        let mut families = vec![(policy.toolchain.clone(), hierarchy_members.clone())];
        for tc in also_toolchains {
            let members = crate::hierarchy::hierarchy_for_with_tree(tc, None, &all)
                .map(|h| h.members)
                .map_err(|e| anyhow::anyhow!("baseline family {}: {e}", tc.label()))?;
            families.push((tc.clone(), members));
        }
        let (lock, unresolved) = baseline_from_easystacks(files, &all, commits_repo, &families)?;
        if !unresolved.is_empty() {
            eprintln!(
                "baseline: {} easystack entr{} name no easyconfig in the trees",
                unresolved.len(),
                if unresolved.len() == 1 { "y" } else { "ies" }
            );
            for u in &unresolved {
                eprintln!("  {u}");
            }
        }
        Some(lock)
    } else if let BaselineSource::Tree {
        root: base_root,
        toolchain_version: baseline_toolchain_version,
    } = baseline_source
    {
        let base_tree = parse_easyconfig_tree(base_root).map_err(|e| anyhow::anyhow!(e))?;
        let base_all = base_tree.candidates;
        let base_cands =
            filter_baseline_candidates(&base_all, &policy.toolchain, baseline_toolchain_version)?;
        if base_cands.is_empty() {
            bail!(
                "no baseline easyconfigs for toolchain family {} after generation filter under {}",
                policy.toolchain.name,
                base_root.display()
            );
        }
        Some(lock_from_candidates(
            &base_cands,
            // Same shape as the solved lock's label (`foss-2025b`), so the
            // stack diff names the baseline generation rather than an
            // internal id.
            Some(format!(
                "{}-{}",
                base_cands[0].toolchain.name, base_cands[0].toolchain.version
            )),
            "eb_parse_baseline",
        ))
    } else {
        None
    };

    // The solver searched `universe`, the hierarchy-filtered set. `all` is the
    // whole parsed tree, and the difference between them is what it could not
    // see: a dependency absent from the searched levels reads the same to it as
    // one absent from every tree. Only on the failure path, so a solve that
    // succeeds pays nothing for it.
    let lock = select_stack(&universe, &policy, baseline.as_ref()).map_err(|e| {
        let text = e.to_string();
        // A root with no easyconfig on this generation is not a missing
        // dependency of something the solver did search. The appendix that
        // lists those dependencies names SYSTEM toolchains from other
        // generations and hides which GROMACS (or other root) actually exists.
        let missing_root = text
            .split("root package ")
            .nth(1)
            .and_then(|rest| rest.lines().next())
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .and_then(|name| {
                crate::hierarchy::root_missing_from_generation(
                    name,
                    &policy.toolchain,
                    &universe.candidates,
                    &all,
                )
            });
        let constraints = crate::select::policy_constraints_report(&policy, &universe.candidates);
        if let Some(report) = missing_root {
            return anyhow::anyhow!("{report}{constraints}");
        }
        let hint = crate::hierarchy::unsatisfiable_deps_report(&universe.candidates, &all);
        // Two different questions the solver cannot answer: what the searched
        // levels do not provide, and which of the constraints were written by
        // hand rather than read off the tree.
        anyhow::anyhow!("{text}{hint}{constraints}")
    })?;
    validate_lock_deps(&lock, &universe.candidates).map_err(|e| anyhow::anyhow!(e))?;
    if let Some(base) = baseline.as_ref() {
        let (easystack_files, also) = llvm_baseline_inputs(baseline_source)?;
        let added: Vec<(String, String)> = classify_stack_diff(base, &lock)
            .into_iter()
            .filter(|change| change.kind == PackageChangeKind::Added)
            .map(|change| {
                (
                    change.name,
                    change.solved_easyconfig_path.unwrap_or_default(),
                )
            })
            .collect();
        for warning in generation_lint::llvm_site_layer_warnings(
            &policy.toolchain,
            &also,
            &easystack_files,
            &added,
        ) {
            eprintln!("warning: {warning}");
        }
    }
    write_lock_sbom_and_extras(&lock, baseline.as_ref(), lock_out, sbom_out, extra)?;
    Ok(lock)
}

/// Easyconfig filenames a baseline easystack names, and the extra families
/// the solve was asked to keep. A tree baseline has neither.
fn llvm_baseline_inputs(source: BaselineSource<'_>) -> Result<(Vec<String>, Vec<Toolchain>)> {
    let BaselineSource::Easystacks {
        files,
        also_toolchains,
        ..
    } = source
    else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut names = Vec::new();
    for path in files {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let entries =
            parse_easystack_entries(&text).with_context(|| format!("parse {}", path.display()))?;
        names.extend(entries.into_iter().map(|entry| entry.file));
    }
    Ok((names, also_toolchains.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn multi_gen_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/multi_gen_baseline")
    }

    fn two_gen_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/gromacs_2025_to_next")
    }

    #[test]
    fn select_baseline_nearest_lower_not_first_in_sort_order() {
        // BTree / lexicographic first non-target would be 2024b; nearest lower is 2025a.
        let chosen = select_baseline_generation(["2024b", "2025a", "2025b"], "2025b", None)
            .expect("nearest lower");
        assert_eq!(chosen, "2025a");
        assert_ne!(chosen, "2024b");
    }

    #[test]
    fn select_baseline_explicit_override() {
        let chosen =
            select_baseline_generation(["2024b", "2025a", "2025b"], "2025b", Some("2024b"))
                .expect("explicit");
        assert_eq!(chosen, "2024b");
    }

    #[test]
    fn select_baseline_explicit_missing_errors() {
        let err =
            select_baseline_generation(["2025a", "2025b"], "2025b", Some("2024b")).unwrap_err();
        assert!(matches!(err, BaselineGenError::ExplicitNotFound(_)));
    }

    #[test]
    fn select_baseline_no_lower_errors() {
        let err = select_baseline_generation(["2025b", "2026a"], "2025b", None).unwrap_err();
        assert!(matches!(err, BaselineGenError::NoLowerGeneration { .. }));
    }

    #[test]
    fn filter_baseline_candidates_picks_nearest_lower_on_multi_gen_tree() {
        let root = multi_gen_root().join("easyconfigs");
        let all = parse_easyconfig_tree(&root)
            .expect("parse multi-gen")
            .candidates;
        let policy_tc = Toolchain {
            name: "foss".into(),
            version: "2025b".into(),
        };
        let filtered = filter_baseline_candidates(&all, &policy_tc, None).expect("filter");
        assert!(
            !filtered.is_empty(),
            "expected baseline candidates for nearest lower gen"
        );
        assert!(
            filtered
                .iter()
                .all(|c| c.toolchain.name == "foss" && c.toolchain.version == "2025a"),
            "expected only foss-2025a, got {:?}",
            filtered
                .iter()
                .map(|c| format!("{}-{}", c.toolchain.name, c.toolchain.version))
                .collect::<Vec<_>>()
        );
        // Must not be the first-in-sort-order generation (2024b).
        assert!(filtered.iter().all(|c| c.toolchain.version != "2024b"));
    }

    /// Full solve-with-baseline path on a tree with three foss generations.
    ///
    /// Fixture design: `foss-2024b` is first in sort order among non-targets and carries
    /// GROMACS 2025.0 (same as the newest target candidate). Selecting 2024b as baseline
    /// would make `require_upgrade` relative_to_baseline unsatisfiable. Nearest lower
    /// (`2025a`, GROMACS 2024.1) allows the upgrade to 2025.0 — so a successful solve pins
    /// the documented default rule, not first-non-target-in-sort-order.
    #[test]
    fn solve_multi_gen_baseline_uses_nearest_lower_generation() {
        let root = multi_gen_root();
        let easyconfigs = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let lock_out = tmp.path().join("stack.lock.json");

        let lock = solve_from_easyconfigs_with_baseline_version(
            &[easyconfigs.as_path()],
            &policy,
            Some(&easyconfigs),
            None,
            &lock_out,
            None,
        )
        .expect("solve with multi-gen baseline must pick nearest lower (2025a), not 2024b");

        assert_eq!(lock.toolchain.version, "2025b");
        assert_eq!(lock.package("GROMACS").unwrap().version, "2025.0");
        assert_eq!(lock.solver.engine, "resolvo_cdcl_sat");

        // Explicitly re-drive the same generation filter the solve path used and pin it.
        let all = parse_easyconfig_tree(&easyconfigs).unwrap().candidates;
        let filtered = filter_baseline_candidates(
            &all,
            &Toolchain {
                name: "foss".into(),
                version: "2025b".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(
            filtered.first().map(|c| c.toolchain.version.as_str()),
            Some("2025a")
        );
        assert_eq!(
            filtered
                .iter()
                .find(|c| c.name == "GROMACS")
                .map(|c| c.version.as_str()),
            Some("2024.1"),
            "baseline GROMACS must be from 2025a, not 2024b's 2025.0"
        );
    }

    /// Explicit override selects a named generation on the real solve path.
    /// Overriding to 2024b (GROMACS already at 2025.0) must fail require_upgrade.
    #[test]
    fn solve_multi_gen_explicit_baseline_override_to_poisoned_gen_fails() {
        let root = multi_gen_root();
        let easyconfigs = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let err = solve_from_easyconfigs_with_baseline_version(
            &[easyconfigs.as_path()],
            &policy,
            Some(&easyconfigs),
            Some("2024b"),
            &tmp.path().join("lock.json"),
            None,
        )
        .expect_err("baseline 2024b has GROMACS 2025.0; require_upgrade should unsat");
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("unsatisfiable")
                || msg.contains("unsat")
                || msg.contains("no candidate")
                || msg.contains("newer than baseline"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn solve_multi_gen_explicit_baseline_2025a_succeeds() {
        let root = multi_gen_root();
        let easyconfigs = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let lock = solve_from_easyconfigs_with_baseline_version(
            &[easyconfigs.as_path()],
            &policy,
            Some(&easyconfigs),
            Some("2025a"),
            &tmp.path().join("lock.json"),
            None,
        )
        .expect("explicit 2025a baseline");
        assert_eq!(lock.package("GROMACS").unwrap().version, "2025.0");
    }

    /// Two-generation tree (existing fixture) still solves under the nearest-lower rule.
    #[test]
    fn solve_two_gen_baseline_still_works() {
        let root = two_gen_root();
        let easyconfigs = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let lock = solve_from_easyconfigs(
            &[easyconfigs.as_path()],
            &policy,
            Some(&easyconfigs),
            &tmp.path().join("lock.json"),
            None,
        )
        .expect("two-gen tree");
        assert_eq!(lock.package("GROMACS").unwrap().version, "2025.0");
        assert_eq!(lock.package("OpenBLAS").unwrap().version, "0.3.27");
    }

    /// Core solve path without SBOM flag writes lock only (no default .cdx.json).
    #[test]
    fn solve_without_sbom_out_writes_no_sbom_file() {
        let root = two_gen_root();
        let easyconfigs = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let lock_out = tmp.path().join("stack.lock.json");
        let _ = solve_from_easyconfigs(
            &[easyconfigs.as_path()],
            &policy,
            Some(&easyconfigs),
            &lock_out,
            None,
        )
        .expect("solve without SBOM");
        assert!(lock_out.is_file());
        // No default SBOM filename under the work dir.
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !entries
                .iter()
                .any(|n| n.ends_with(".cdx.json") || n.contains("sbom")),
            "unexpected SBOM artifact when sbom_out is None: {entries:?}"
        );
    }

    #[test]
    fn solve_with_sbom_out_writes_sbom_file() {
        let root = two_gen_root();
        let easyconfigs = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let lock_out = tmp.path().join("stack.lock.json");
        let sbom_out = tmp.path().join("stack.cdx.json");
        let _ = solve_from_easyconfigs(
            &[easyconfigs.as_path()],
            &policy,
            Some(&easyconfigs),
            &lock_out,
            Some(&sbom_out),
        )
        .expect("solve with SBOM");
        assert!(lock_out.is_file());
        assert!(
            sbom_out.is_file(),
            "explicit --sbom-out must write the file"
        );
    }

    /// Overlay tree wins on name+version+toolchain; non-overridden upstream remains.
    #[test]
    fn solve_overlay_easyconfigs_precedence() {
        let root = two_gen_root();
        let upstream = root.join("easyconfigs");
        let policy = root.join("policies/prefer_newer.json");
        let tmp = tempfile::tempdir().unwrap();
        let overlay = tmp.path().join("overlay");
        let overlay_gen = overlay.join("foss-2025b");
        std::fs::create_dir_all(&overlay_gen).unwrap();
        // Overlay only replaces GROMACS 2025.0 (same name/version/toolchain) with a
        // path that marks the overlay identity; deps stay exact-pin compatible.
        std::fs::write(
            overlay_gen.join("GROMACS-2025.0-foss-2025b.eb"),
            r#"name = 'GROMACS'
version = '2025.0'
toolchain = {'name': 'foss', 'version': '2025b'}
homepage = 'https://example.invalid/overlay-gromacs'
description = "Overlay wins for GROMACS 2025.0"
dependencies = [
    ('OpenBLAS', '0.3.27'),
    ('OpenMPI', '5.0.3'),
    ('FFTW', '3.3.10'),
    ('Python', '3.12.3'),
]
"#,
        )
        .unwrap();
        // Non-overridden leaf unique to overlay still appears.
        std::fs::write(
            overlay_gen.join("SiteOnly-1.0-foss-2025b.eb"),
            r#"name = 'SiteOnly'
version = '1.0'
toolchain = {'name': 'foss', 'version': '2025b'}
dependencies = []
"#,
        )
        .unwrap();

        let merged = parse_easyconfig_trees(&[upstream.as_path(), overlay.as_path()])
            .expect("merge trees")
            .candidates;
        let g = merged
            .iter()
            .find(|c| {
                c.name == "GROMACS" && c.version == "2025.0" && c.toolchain.version == "2025b"
            })
            .expect("GROMACS 2025.0 present once");
        assert!(
            g.easyconfig_path.contains("overlay"),
            "overlay path must win: {}",
            g.easyconfig_path
        );
        assert!(
            merged
                .iter()
                .any(|c| c.name == "OpenBLAS" && c.version == "0.3.27"),
            "upstream OpenBLAS must remain"
        );
        assert!(
            merged.iter().any(|c| c.name == "SiteOnly"),
            "overlay-only package must appear"
        );
        // Exactly one GROMACS 2025.0-foss-2025b identity.
        let g_count = merged
            .iter()
            .filter(|c| {
                c.name == "GROMACS" && c.version == "2025.0" && c.toolchain.version == "2025b"
            })
            .count();
        assert_eq!(g_count, 1);

        let lock = solve_from_easyconfigs(
            &[upstream.as_path(), overlay.as_path()],
            &policy,
            Some(&upstream),
            &tmp.path().join("lock.json"),
            None,
        )
        .expect("solve with overlay");
        assert_eq!(lock.package("GROMACS").unwrap().version, "2025.0");
        assert!(
            lock.package("GROMACS")
                .unwrap()
                .easyconfig_path
                .contains("overlay"),
            "selected GROMACS must be the overlay recipe"
        );
        // Non-overridden upstream still co-selected.
        assert_eq!(lock.package("OpenBLAS").unwrap().version, "0.3.27");
    }

    #[test]
    fn from_commit_overlay_does_not_remove_a_precreated_pid_directory() {
        let predictable =
            std::env::temp_dir().join(format!("eb-stack-from-commit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&predictable);
        std::fs::create_dir(&predictable).expect("predictable directory");
        std::fs::write(predictable.join("sentinel"), b"keep").expect("sentinel");

        let repo = tempfile::tempdir().expect("repo");
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(repo.path())
                .args(args)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("git");
            assert!(status.success(), "{args:?}");
        };
        git(&["init", "-q"]);
        let recipe = repo.path().join("easybuild/easyconfigs/f/Foo/Foo-1.0.eb");
        std::fs::create_dir_all(recipe.parent().expect("recipe parent")).expect("dirs");
        std::fs::write(
            &recipe,
            "name = 'Foo'\nversion = '1.0'\ntoolchain = SYSTEM\n",
        )
        .expect("recipe");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "foo"]);
        let sha = std::process::Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("rev-parse")
            .stdout;
        let sha = String::from_utf8(sha).expect("sha").trim().to_string();
        let stack_dir = tempfile::tempdir().expect("stack");
        let stack = stack_dir.path().join("stack.yml");
        std::fs::write(
            &stack,
            format!("easyconfigs:\n  - Foo-1.0.eb:\n      options:\n        from-commit: {sha}\n"),
        )
        .expect("easystack");
        let family = (
            crate::domain::Toolchain {
                name: "foss".into(),
                version: "2026.1".into(),
            },
            Vec::new(),
        );
        let solved = baseline_from_easystacks(&[&stack], &[], Some(repo.path()), &[family]);
        assert!(
            solved.is_ok(),
            "from-commit read failed: {}",
            solved.unwrap_err()
        );
        assert!(
            predictable.join("sentinel").is_file(),
            "from-commit read reused {}",
            predictable.display()
        );
        let _ = std::fs::remove_dir_all(&predictable);
    }
}
