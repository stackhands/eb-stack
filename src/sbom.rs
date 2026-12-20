//! Planned CycloneDX 1.5 SBOM from a stack lock (pre-install inventory).
//!
//! The EasyBuild mapping lives here. Components, dependencies, hashes,
//! purls, the timestamp and the serial number come from the `sbom_det`
//! module. The timestamp is the lock's when it is RFC 3339, and the serial
//! is derived from the document. Declared dependency edges stay in lock
//! order. This is a pre-install inventory, not a post-build scan.

use crate::domain::{StackLock, Universe};
use crate::sbom_det::{
    ComponentKind, ComponentSpec, DependencyEdge, Document, ExternalKind, ExternalRef,
    LifecyclePhase, ToolSpec,
};
use cyclonedx_bom::models::bom::BomReference;
use cyclonedx_bom::models::composition::{AggregateType, Composition, Compositions};
use cyclonedx_bom::models::dependency::Dependency;
use cyclonedx_bom::models::formulation::workflow::input::{Input, RequiredInputField};
use cyclonedx_bom::models::formulation::workflow::output::{
    Output, RequiredOutputField, Type as OutputType,
};
use cyclonedx_bom::models::formulation::workflow::resource_reference::ResourceReference;
use cyclonedx_bom::models::formulation::workflow::step::{Command, Step};
use cyclonedx_bom::models::formulation::workflow::{Task, TaskType, Workflow};
use cyclonedx_bom::models::formulation::Formula;
use cyclonedx_bom::models::property::{Properties, Property};
use cyclonedx_bom::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

fn bom_ref(
    name: &str,
    version: &str,
    versionsuffix: Option<&str>,
    toolchain_label: &str,
) -> String {
    let enc_name = crate::sbom_det::encode_purl_qualifier(name);
    let enc_version = crate::sbom_det::encode_purl_qualifier(version);
    let enc_tc = crate::sbom_det::encode_purl_qualifier(toolchain_label);
    match versionsuffix.filter(|s| !s.is_empty()) {
        Some(suffix) => format!(
            "pkg:generic/{enc_name}@{enc_version}?toolchain={enc_tc}&versionsuffix={}",
            crate::sbom_det::encode_purl_qualifier(suffix)
        ),
        None => format!("pkg:generic/{enc_name}@{enc_version}?toolchain={enc_tc}"),
    }
}

/// Separates the four lock-identity fields. Names, versions and suffixes do
/// not contain it, so a key cannot be read as a different package.
const IDENTITY_SEP: char = '\u{1f}';

/// Lock identity: name, version, versionsuffix, toolchain.
///
/// A generation installs more than one version of one name. Keying a
/// component, its checksum or its dependency entry by the name alone writes
/// one version's bytes onto the other and repeats a single `bom-ref`.
fn lock_identity(name: &str, version: &str, versionsuffix: &str, toolchain_label: &str) -> String {
    format!(
        "{name}{IDENTITY_SEP}{version}{IDENTITY_SEP}{versionsuffix}{IDENTITY_SEP}{toolchain_label}"
    )
}

pub(crate) fn package_identity(package: &crate::domain::LockPackage) -> String {
    lock_identity(
        &package.name,
        &package.version,
        package.versionsuffix.as_deref().unwrap_or(""),
        &package.toolchain.label(),
    )
}

fn identity_name(key: &str) -> &str {
    key.split(IDENTITY_SEP).next().unwrap_or(key)
}

/// The component `token` names.
///
/// `token` is a lock identity, or a bare package name from a caller that
/// still keys a single-version map by name. A bare name is used only when
/// the lock carries one component of that name; two versions must not share
/// an edge.
fn component_ref(refs: &HashMap<String, String>, token: &str) -> Option<String> {
    if let Some(found) = refs.get(token) {
        return Some(found.clone());
    }
    let mut matched = refs.iter().filter(|(key, _)| identity_name(key) == token);
    let (_, first) = matched.next()?;
    if matched.next().is_some() {
        None
    } else {
        Some(first.clone())
    }
}

fn mapped<'a, T>(
    map: &'a HashMap<String, T>,
    package: &crate::domain::LockPackage,
    refs: &HashMap<String, String>,
) -> Option<&'a T> {
    if let Some(found) = map.get(&package_identity(package)) {
        return Some(found);
    }
    let unique = refs
        .keys()
        .filter(|key| identity_name(key) == package.name)
        .take(2)
        .count()
        == 1;
    if unique {
        map.get(&package.name)
    } else {
        None
    }
}

/// What an easyconfig states about the artifact one component builds from.
///
/// A lock records a selection, not an artifact. These are the fields that make
/// the difference between an inventory and a document someone can verify:
/// which bytes were expected, and where they were fetched from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArtifactFacts {
    /// Checksums the easyconfig states, in the order it states them. Only
    /// 64-character hex values are emitted as SHA-256; anything else is
    /// carried as a property rather than asserted as a hash of the wrong kind.
    pub checksums: Vec<String>,
    /// Source URLs the easyconfig downloads from.
    pub source_urls: Vec<String>,
    /// Patch filenames applied on top of the source.
    pub patches: Vec<String>,
}

/// Everything a caller can tell the SBOM builder beyond the lock itself.
///
/// Grouped into one struct so the builder keeps a single entry point as more
/// of the spec is filled in, rather than growing another positional argument
/// per field.
#[derive(Debug, Default, Clone, Copy)]
pub struct SbomFacts<'a> {
    /// Runtime edges, which become the `dependencies` graph. Keyed by lock
    /// identity. A map keyed by package name still works when that name occurs
    /// once in the lock.
    pub runtime_dep_map: Option<&'a HashMap<String, Vec<String>>>,
    /// Build edges, kept as a property because CycloneDX `dependencies` does
    /// not distinguish build from runtime in 1.5. Same key as
    /// [`Self::runtime_dep_map`].
    pub build_dep_map: Option<&'a HashMap<String, Vec<String>>>,
    /// Per-package artifact facts. Keyed by lock identity, or by package name
    /// when the lock carries one version of that name.
    pub artifacts: Option<&'a HashMap<String, ArtifactFacts>>,
    /// Requirements the plan could not resolve. Their presence is what makes
    /// the document's `compositions` say `incomplete` rather than `complete`.
    pub unresolved: Option<&'a [String]>,
    /// Input hash per package name, from [`crate::input_hash`]. Used as the
    /// `uid` of the task that builds it, which is what CycloneDX means by a
    /// unique identifier for a resource instance: two plans producing the same
    /// hash describe the same build.
    pub input_hashes: Option<&'a HashMap<String, String>>,
    /// The build environment the plan targets: optimisation flags, compute
    /// capabilities, the EasyBuild version. A build is reproducible only
    /// against a stated environment, since the same recipe compiled with
    /// different flags is a different binary, and an SBOM that omits it
    /// describes something nobody can reproduce (doi:10.1109/ms.2021.3073045).
    pub build_environment: Option<&'a BTreeMap<String, String>>,
    /// Recipe paths whose parsed name, version, versionsuffix, or toolchain
    /// did not match the lock row. Recorded so a checksum from that file is
    /// not attested under the locked purl.
    pub identity_mismatches: Option<&'a [String]>,
}

/// Build-environment metadata from the current host for SBOM/test qualification.
pub fn host_build_environment() -> BTreeMap<String, String> {
    let optarch = std::env::var("EASYBUILD_OPTARCH")
        .ok()
        .or_else(|| std::env::var("EB_OPTARCH").ok())
        .unwrap_or_else(|| "native (EasyBuild default)".into());
    let arch = std::env::consts::ARCH.to_string();
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim() == "model name" {
                    Some(value.trim().to_string())
                } else {
                    None
                }
            })
        })
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".into());
    BTreeMap::from([
        ("easybuild:optarch".into(), optarch),
        ("easybuild:cpu_model".into(), cpu_model),
        ("easybuild:arch".into(), arch),
    ])
}

/// Build a CycloneDX JSON document from a lock only (no dependency map).
///
/// Without declared edges each component gets an empty `dependsOn` list —
/// never all-to-all co-stack edges (those create invalid cyclic BOMs).
pub fn lock_to_cyclonedx(lock: &StackLock) -> Value {
    lock_to_cyclonedx_with_deps(lock, None)
}

/// Preferred: when the selected candidates (or full universe selection map) are known,
/// emit dependsOn from each package's *declared* EasyBuild-style dependency list
/// intersected with co-selected lock members. When `selected_dep_map` is `None`,
/// each package's `dependsOn` is empty (unknown), not all-to-all.
pub fn lock_to_cyclonedx_with_deps(
    lock: &StackLock,
    selected_dep_map: Option<&HashMap<String, Vec<String>>>,
) -> Value {
    lock_to_cyclonedx_with_runtime_and_build(lock, selected_dep_map, None)
}

/// Like [`lock_to_cyclonedx_with_deps`], also records build-time edges as a
/// component property (`eb_stack:buildDependsOn`) while runtime edges fill
/// the CycloneDX `dependencies` graph.
pub fn lock_to_cyclonedx_with_runtime_and_build(
    lock: &StackLock,
    runtime_dep_map: Option<&HashMap<String, Vec<String>>>,
    build_dep_map: Option<&HashMap<String, Vec<String>>>,
) -> Value {
    let bom = lock_to_bom(lock, runtime_dep_map, build_dep_map);
    bom_to_json_value(bom)
}

/// Typed CycloneDX BOM (1.5 models) — preferred when callers want validation.
pub fn lock_to_bom(
    lock: &StackLock,
    runtime_dep_map: Option<&HashMap<String, Vec<String>>>,
    build_dep_map: Option<&HashMap<String, Vec<String>>>,
) -> Bom {
    lock_to_bom_with_facts(
        lock,
        SbomFacts {
            runtime_dep_map,
            build_dep_map,
            ..SbomFacts::default()
        },
    )
}

/// Build the BOM from a lock plus whatever else the caller knows.
///
/// Everything beyond the lock is optional, and what is absent is left absent
/// rather than guessed: a component with no stated checksum carries no
/// `hashes`, and a plan with nothing unresolved is the only one that claims
/// `complete`.
pub fn lock_to_bom_with_facts(lock: &StackLock, facts: SbomFacts<'_>) -> Bom {
    let SbomFacts {
        runtime_dep_map,
        build_dep_map,
        artifacts,
        unresolved,
        input_hashes,
        build_environment,
        identity_mismatches,
    } = facts;
    let toolchain_label = lock.toolchain.label();
    let mut package_refs: HashMap<String, String> = HashMap::new();
    for p in &lock.packages {
        // Each module is built with its own toolchain (GCCcore, gompi, system,
        // ...), not the stack's policy toolchain; its identity says which.
        let r = bom_ref(
            &p.name,
            &p.version,
            p.versionsuffix.as_deref(),
            &p.toolchain.label(),
        );
        package_refs.insert(package_identity(p), r);
    }
    let mut components = Vec::new();

    for p in &lock.packages {
        let package_toolchain = p.toolchain.label();
        let Some(r) = package_refs.get(&package_identity(p)).cloned() else {
            continue;
        };

        let mut properties = vec![
            ("easybuild:toolchain".to_string(), package_toolchain),
            (
                "easybuild:easyconfig_path".to_string(),
                p.easyconfig_path.clone(),
            ),
            (
                "eb_stack:lifecycle".to_string(),
                "pre-install-plan".to_string(),
            ),
        ];
        if let Some(vs) = p.versionsuffix.as_deref() {
            if !vs.is_empty() {
                properties.push(("easybuild:versionsuffix".to_string(), vs.to_string()));
            }
        }
        if let Some(bmap) = build_dep_map {
            if let Some(bdeps) = mapped(bmap, p, &package_refs) {
                if !bdeps.is_empty() {
                    let joined = bdeps
                        .iter()
                        .filter_map(|token| component_ref(&package_refs, token))
                        .collect::<Vec<_>>()
                        .join(",");
                    properties.push(("eb_stack:buildDependsOn".to_string(), joined));
                }
            }
        }

        let mut sha256 = Vec::new();
        let mut external_references = Vec::new();
        if let Some(facts) = artifacts.and_then(|m| mapped(m, p, &package_refs)) {
            // A checksum the spec cannot express as a hash is still evidence,
            // and dropping it silently would hide that the recipe states one.
            for stated in &facts.checksums {
                if crate::sbom_det::sha256_hash(stated).is_some() {
                    sha256.push(stated.clone());
                } else if !stated.trim().is_empty() {
                    properties.push(("easybuild:checksum_unmapped".to_string(), stated.clone()));
                }
            }
            for url in &facts.source_urls {
                external_references.push(ExternalRef {
                    kind: ExternalKind::Distribution,
                    url: url.clone(),
                    comment: Some("source_urls entry of the easyconfig".to_string()),
                });
            }
            // Patches are named, not carried: CycloneDX pedigree wants the diff
            // itself, and an easyconfig states only a filename in its own tree.
            for patch in &facts.patches {
                properties.push(("easybuild:patch".to_string(), patch.clone()));
            }
        }

        components.push(ComponentSpec {
            kind: ComponentKind::Library,
            name: p.name.clone(),
            version: p.version.clone(),
            bom_ref: r.clone(),
            purl: Some(r),
            description: None,
            sha256,
            properties,
            external_references,
        });
    }

    let mut dependencies = Vec::new();
    for p in &lock.packages {
        let Some(r) = package_refs.get(&package_identity(p)).cloned() else {
            continue;
        };
        let mut depends_on = Vec::new();
        if let Some(map) = runtime_dep_map {
            for token in mapped(map, p, &package_refs).into_iter().flatten() {
                if let Some(dep_ref) = component_ref(&package_refs, token) {
                    // A recipe that names one dependency twice would repeat
                    // the ref. CycloneDX 1.5 requires the items to be unique.
                    if !depends_on.contains(&dep_ref) {
                        depends_on.push(dep_ref);
                    }
                }
            }
        }
        dependencies.push(DependencyEdge {
            bom_ref: r,
            depends_on,
        });
    }

    let stack_name = format!("easybuild-stack-{}", toolchain_label);
    let stack_ver = lock
        .generation_label
        .clone()
        .unwrap_or_else(|| toolchain_label.clone());
    let stack_ref = format!("pkg:generic/{stack_name}@{stack_ver}");
    // `assemble` keeps lock order and drops a repeated component or edge.
    // Sorting the edges would rewrite the dependsOn list a recipe declared.
    // The serial is applied after the formulation, which is EasyBuild-specific,
    // is attached.
    let mut metadata_properties = vec![
        (
            "eb_stack:document_kind".to_string(),
            "planned-sbom-from-lock".to_string(),
        ),
        (
            "eb_stack:solver_engine".to_string(),
            lock.solver.engine.clone(),
        ),
        ("eb_stack:toolchain".to_string(), toolchain_label),
    ];
    if let Some(missing) = unresolved {
        for req in missing {
            metadata_properties.push(("eb_stack:unresolved_requirement".to_string(), req.clone()));
        }
    }
    if let Some(paths) = identity_mismatches {
        for path in paths {
            metadata_properties.push((
                "eb_stack:recipe_identity_mismatch".to_string(),
                path.clone(),
            ));
        }
    }
    let mut bom = Document {
        version: 1,
        timestamp: Some(lock.solver.timestamp.clone()),
        tools: vec![ToolSpec {
            vendor: "stackhands".to_string(),
            name: "eb-stack".to_string(),
            version: lock.solver.engine_version.clone(),
        }],
        metadata_component: ComponentSpec {
            kind: ComponentKind::Application,
            name: stack_name,
            version: stack_ver,
            bom_ref: stack_ref.clone(),
            purl: None,
            description: Some(
                "Planned EasyBuild stack inventory from eb-stack lock (pre-install; not a post-build compliance scan)"
                    .to_string(),
            ),
            sha256: Vec::new(),
            properties: Vec::new(),
            external_references: Vec::new(),
        },
        metadata_properties,
        lifecycle: Some(LifecyclePhase::PreBuild),
        components,
        dependencies,
    }
    .assemble();
    bom.formulation = Some(vec![build_formula(
        &stack_ref,
        lock,
        &package_refs,
        runtime_dep_map,
        build_dep_map,
        input_hashes,
        build_environment,
    )]);
    bom.compositions = Some(Compositions(vec![compositions_statement(
        &stack_ref, unresolved,
    )]));
    crate::sbom_det::seal(&mut bom);
    bom
}

/// How this stack is built, as CycloneDX formulation.
///
/// The document already says what a stack contains. This says how it is made,
/// and it is the only place two things eb-stack knows can live: the build
/// order, because the top-level `dependencies` array is a runtime relation and
/// validated against component references, and the identity of each build,
/// which is the input hash.
///
/// One workflow for the stack, one task per module, and `taskDependencies` for
/// the edges. Nothing is timed and no trigger is claimed: the lifecycle is
/// pre-build, nothing has run, and a fabricated timestamp would be the one
/// untrue thing in the document.
fn build_formula(
    stack_ref: &str,
    lock: &StackLock,
    package_refs: &HashMap<String, String>,
    runtime_dep_map: Option<&HashMap<String, Vec<String>>>,
    build_dep_map: Option<&HashMap<String, Vec<String>>>,
    input_hashes: Option<&HashMap<String, String>>,
    build_environment: Option<&BTreeMap<String, String>>,
) -> Formula {
    let task_ref = |package_ref: &str| format!("{package_ref}#task");
    let mut tasks: Vec<Task> = Vec::new();
    let mut task_edges: Vec<Dependency> = Vec::new();

    for package in &lock.packages {
        let Some(package_ref) = package_refs.get(&package_identity(package)) else {
            continue;
        };
        let uid = input_hashes
            .and_then(|m| mapped(m, package, package_refs).cloned())
            .unwrap_or_else(|| package_ref.clone());

        let mut input_refs: Vec<String> = Vec::new();
        let mut edges: Vec<String> = Vec::new();
        for map in [runtime_dep_map, build_dep_map].into_iter().flatten() {
            for dep_name in mapped(map, package, package_refs).into_iter().flatten() {
                if let Some(dep_ref) = component_ref(package_refs, dep_name) {
                    input_refs.push(dep_ref.clone());
                    edges.push(task_ref(&dep_ref));
                }
            }
        }
        // A dependency named twice (a runtime and a build role, or a repeated
        // line) is one input; the schema wants the inputs unique.
        input_refs.sort();
        input_refs.dedup();
        edges.sort();
        edges.dedup();
        // A task consumes the component its dependency produced, which is
        // what ties the how back to the what.
        let inputs: Vec<Input> = input_refs
            .into_iter()
            .map(|dep_ref| Input {
                required: RequiredInputField::Resource(ResourceReference::Ref(dep_ref)),
                source: None,
                target: None,
                properties: None,
            })
            .collect();

        let task = Task {
            bom_ref: BomReference::new(task_ref(package_ref)),
            uid,
            name: Some(format!("{}/{}", package.name, package.version)),
            description: Some(format!(
                "EasyBuild install from {}",
                package.easyconfig_path
            )),
            resource_references: None,
            task_types: vec![TaskType::Build],
            trigger: None,
            // One invocation. EasyBuild runs configure, build, install and the
            // sanity check inside it, and splitting them here would claim a
            // decomposition the plan does not control.
            steps: Some(vec![Step {
                name: Some("easybuild".into()),
                description: None,
                commands: Some(vec![Command {
                    // Not a Property: those normalize whitespace, and a command
                    // is worth keeping verbatim.
                    executed: Some(format!("eb {} --robot", package.easyconfig_path)),
                    properties: None,
                }]),
                properties: None,
            }]),
            inputs: if inputs.is_empty() {
                None
            } else {
                Some(inputs)
            },
            outputs: Some(vec![Output {
                required: RequiredOutputField::Resource(ResourceReference::Ref(
                    package_ref.clone(),
                )),
                r#type: Some(OutputType::Artifact),
                source: None,
                target: None,
                properties: None,
            }]),
            time_start: None,
            time_end: None,
            workspaces: None,
            runtime_topology: None,
            properties: Some(Properties(vec![Property::new(
                "easybuild:easyconfig_path",
                &package.easyconfig_path,
            )])),
        };
        // A repeated package identity is one task. The schema's uniqueItems
        // rejects a second copy of the same task or the same edge.
        if !tasks.contains(&task) {
            tasks.push(task);
        }

        let edge = Dependency {
            dependency_ref: task_ref(package_ref),
            dependencies: edges,
            provides: Vec::new(),
        };
        if !task_edges.contains(&edge) {
            task_edges.push(edge);
        }
    }

    Formula {
        bom_ref: Some(BomReference::new(format!("{stack_ref}#formula"))),
        components: None,
        services: None,
        workflows: Some(vec![Workflow {
            bom_ref: BomReference::new(format!("{stack_ref}#workflow")),
            uid: lock
                .generation_label
                .clone()
                .unwrap_or_else(|| lock.toolchain.label()),
            name: Some(format!("{stack_ref} build")),
            description: Some("EasyBuild module builds in dependency order".into()),
            resource_references: None,
            tasks: Some(tasks),
            // The build order. Deliberately not the top-level dependencies
            // array, which describes a runtime relation between components.
            task_dependencies: Some(task_edges),
            task_types: vec![TaskType::Build],
            trigger: None,
            steps: None,
            inputs: None,
            outputs: None,
            time_start: None,
            time_end: None,
            workspaces: None,
            runtime_topology: None,
            properties: None,
        }]),
        // The environment every task in this workflow is built against, stated
        // once rather than repeated per task.
        properties: build_environment.map(|env| {
            Properties(
                env.iter()
                    .map(|(name, value)| Property::new(name, value))
                    .collect(),
            )
        }),
    }
}

/// State whether this document accounts for everything the plan needed.
///
/// A planned SBOM is worth as much as its completeness claim, and CycloneDX
/// gives that claim a field rather than leaving it to prose. A plan that left
/// requirements unresolved describes an `incomplete` composition, and each
/// unresolved requirement is named as a property so the gap is readable
/// without going back to the residuals report.
fn compositions_statement(stack_ref: &str, unresolved: Option<&[String]>) -> Composition {
    let missing = unresolved.unwrap_or(&[]);
    Composition {
        bom_ref: None,
        aggregate: if missing.is_empty() {
            AggregateType::Complete
        } else {
            AggregateType::Incomplete
        },
        assemblies: Some(vec![BomReference::new(stack_ref)]),
        dependencies: None,
        vulnerabilities: None,
        signature: None,
    }
}

/// Read the easyconfigs a lock names, for the facts only they carry.
///
/// This is the one place the module touches the filesystem, and it earns it: a
/// lock records which easyconfig was selected, and the checksums and source
/// URLs that make the document verifiable live in that file rather than in the
/// lock. A path that cannot be read or parsed contributes nothing rather than
/// failing the document, since an SBOM missing one component's hashes is worth
/// more than no SBOM, and the count of what was read is reported to the caller.
pub fn artifact_facts_for_lock(lock: &StackLock) -> HashMap<String, ArtifactFacts> {
    read_lock_recipes(lock, std::path::Path::new(".")).artifacts
}

/// Runtime and build-time dependency maps read from the easyconfigs a lock
/// names, keeping only dependencies that are themselves in the lock.
///
/// A lock records what was chosen, not why; the edges live in the recipes. A
/// solve has them in memory, but an SBOM written later from the lock alone
/// would otherwise carry no `dependsOn` at all. Unreadable paths contribute
/// no edges, as in [`artifact_facts_for_lock`].
pub fn dep_maps_for_lock(
    lock: &StackLock,
) -> (HashMap<String, Vec<String>>, HashMap<String, Vec<String>>) {
    let read = read_lock_recipes(lock, std::path::Path::new("."));
    (read.runtime, read.build)
}

/// Runtime and build edges for every locked module, keyed by lock identity.
///
/// Each tuple is resolved with [`resolve_locked_dep`], the same walk the
/// SBOM uses, so a build list ordered on this map puts every dependency
/// before the module that needs it and keeps two versions of one name. A
/// bare tuple still contributes: the walk inherits the parent toolchain, so
/// the list waits for the selected module rather than every package that
/// shares the name. An unreadable recipe contributes no edges. `lock_file`
/// is the path the lock was written to; relative recipe paths resolve the
/// way [`lock_to_cyclonedx_from_recipes`] resolves them.
///
/// This is what `stack solve` uses for `--build-list-out` and
/// `--jenkins-build-list-out`. [`dep_map_from_universe`] stays for a caller
/// that already holds the universe and has not written the recipes.
pub fn closure_edges_for_lock(lock: &StackLock, lock_file: &Path) -> HashMap<String, Vec<String>> {
    let read = read_lock_recipes(lock, lock_directory(lock_file));
    let mut edges = read.runtime;
    for (key, deps) in read.build {
        let slot = edges.entry(key).or_default();
        for dep in deps {
            if !slot.contains(&dep) {
                slot.push(dep);
            }
        }
    }
    edges
}

/// Graphviz DOT for the dependency DAG of a solved lock.
///
/// A node is `name/version` plus the toolchain, and the versionsuffix when
/// the selected recipe has one. An edge points from a package to a
/// dependency it selected. The label is the requirement as the solver read
/// it, plus a versionsuffix or an explicit toolchain when the tuple carries
/// one. A builddependency that is not also a runtime dependency is dashed.
///
/// Edges come from the easyconfigs the lock names, the same walk as
/// [`closure_edges_for_lock`]. A dependency the lock did not select is left
/// out. Node order is the lock's package order made deterministic by name,
/// version, versionsuffix, and toolchain.
pub fn solved_dependency_dot(lock: &StackLock, lock_file: &Path) -> String {
    let lock_dir = lock_directory(lock_file);
    let mut nodes: Vec<&crate::domain::LockPackage> = lock.packages.iter().collect();
    nodes.sort_by(|a, b| {
        (
            &a.name,
            &a.version,
            a.versionsuffix.as_deref().unwrap_or(""),
            toolchain_text(&a.toolchain),
        )
            .cmp(&(
                &b.name,
                &b.version,
                b.versionsuffix.as_deref().unwrap_or(""),
                toolchain_text(&b.toolchain),
            ))
    });
    let mut id_of: HashMap<String, String> = HashMap::new();
    for (index, package) in nodes.iter().enumerate() {
        id_of.insert(package_identity(package), format!("n{index}"));
    }

    let mut edges: BTreeMap<(String, String), (String, bool)> = BTreeMap::new();
    for package in &lock.packages {
        let Some(resolved) = (!package.easyconfig_path.is_empty())
            .then(|| {
                crate::eb_parse::resolve_easyconfig_file(&resolve_lock_easyconfig(
                    lock_dir,
                    &package.easyconfig_path,
                ))
                .ok()
            })
            .flatten()
        else {
            continue;
        };
        let candidate = resolved.to_candidate();
        let from = package_identity(package);
        for (dep, runtime) in candidate
            .dependencies
            .iter()
            .map(|dep| (dep, true))
            .chain(candidate.builddependencies.iter().map(|dep| (dep, false)))
        {
            let Some(target) = resolve_locked_dep(lock, package, dep) else {
                continue;
            };
            let key = (from.clone(), package_identity(target));
            let label = dependency_edge_label(dep);
            if let Some(drawn) = edges.get_mut(&key) {
                if runtime {
                    *drawn = (label, true);
                }
            } else {
                edges.insert(key, (label, runtime));
            }
        }
    }

    let mut out = String::from("digraph solved {\n");
    out.push_str("    rankdir=TB;\n");
    out.push_str("    graph [fontname=\"Helvetica\"];\n");
    out.push_str("    node [shape=box, fontname=\"Helvetica\", fontsize=11];\n");
    out.push_str("    edge [fontname=\"Helvetica\", fontsize=9];\n");
    for package in &nodes {
        let id = &id_of[&package_identity(package)];
        let version = format!(
            "{}{}",
            package.version,
            package.versionsuffix.as_deref().unwrap_or("")
        );
        // Graphviz `\n`, written as two characters so a node stays one source line.
        let label = format!(
            "{}\\n{}",
            dot_escape(&format!("{}/{}", package.name, version)),
            dot_escape(&toolchain_text(&package.toolchain))
        );
        out.push_str(&format!("    {id} [label=\"{label}\"];\n"));
    }
    for ((from, to), (label, runtime)) in &edges {
        let Some(from_id) = id_of.get(from) else {
            continue;
        };
        let Some(to_id) = id_of.get(to) else {
            continue;
        };
        let style = if *runtime { "" } else { ", style=dashed" };
        out.push_str(&format!(
            "    {from_id} -> {to_id} [label=\"{}\", color=\"#004D40\"{style}];\n",
            dot_escape(label)
        ));
    }
    out.push_str("}\n");
    out
}

/// Write the solved dependency DAG.
///
/// `.svg` and `.png` are rendered with the Graphviz `dot` program. Any other
/// suffix, including `.dot`, is the DOT source.
pub fn write_solved_dependency_graph(
    lock: &StackLock,
    lock_file: &Path,
    out: &Path,
) -> Result<(), String> {
    let dot = solved_dependency_dot(lock, lock_file);
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create {}: {error}", parent.display()))?;
        }
    }
    let kind = out
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if kind == "svg" || kind == "png" {
        let mut child = std::process::Command::new("dot")
            .arg(format!("-T{kind}"))
            .arg("-o")
            .arg(out)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|error| {
                format!(
                    "rendering {} needs the graphviz dot program: {error}",
                    out.display()
                )
            })?;
        let stdin = child.stdin.as_mut().ok_or("dot stdin")?;
        std::io::Write::write_all(stdin, dot.as_bytes())
            .map_err(|error| format!("write dot source: {error}"))?;
        // Drop stdin before waiting so dot sees EOF.
        child.stdin.take();
        let status = child
            .wait()
            .map_err(|error| format!("wait for dot: {error}"))?;
        if !status.success() {
            return Err(format!("dot exited {status}"));
        }
        return Ok(());
    }
    std::fs::write(out, dot).map_err(|error| format!("write {}: {error}", out.display()))?;
    Ok(())
}

fn toolchain_text(toolchain: &crate::domain::Toolchain) -> String {
    if crate::hierarchy::is_system_toolchain(toolchain) {
        "system".to_string()
    } else {
        format!("{}-{}", toolchain.name, toolchain.version)
    }
}

fn dependency_edge_label(dep: &crate::domain::DepReq) -> String {
    let mut label = dep.version_req.clone();
    if let Some(suffix) = dep.versionsuffix.as_deref() {
        if !suffix.is_empty() {
            label.push_str(" suffix ");
            label.push_str(suffix);
        }
    }
    if let Some(toolchain) = &dep.toolchain {
        label.push_str(" toolchain ");
        if crate::hierarchy::is_system_toolchain(toolchain) {
            label.push_str("system");
        } else {
            label.push_str(&toolchain.name);
            label.push('/');
            label.push_str(&toolchain.version);
        }
    }
    label
}

fn dot_escape(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

/// How many recipes a lock SBOM could read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SbomReadStats {
    /// Easyconfigs that parsed.
    pub recipes_read: usize,
    /// Paths that were missing, empty, or not an easyconfig.
    pub recipes_unreadable: usize,
    /// Parsed recipes that stated a checksum or a source URL.
    pub with_artifact_facts: usize,
}

/// Where a lock's `easyconfig_path` is on disk.
///
/// An absolute path is used as written. A relative path resolves next to
/// the lock when that file exists; otherwise against the process working
/// directory when that file exists (so `stack solve --easyconfigs rel/...
/// --lock-out /tmp/stack.lock.json` followed by `stack sbom --lock
/// /tmp/stack.lock.json` still resolves the same tree, with
/// `recipe_matches_lock` verifying package identity and MCP `confine_read`
/// confining every path). When absent in both places, the path beside the
/// lock is returned so missing-recipe diagnostics stay anchored to the lock.
pub fn resolve_lock_easyconfig(lock_dir: &Path, easyconfig_path: &str) -> PathBuf {
    let path = std::path::Path::new(easyconfig_path);
    if easyconfig_path.is_empty() || path.is_absolute() {
        return path.to_path_buf();
    }
    let beside_lock = lock_dir.join(path);
    if beside_lock.is_file() {
        beside_lock
    } else if path.is_file() {
        path.to_path_buf()
    } else {
        beside_lock
    }
}

/// CycloneDX for a lock, reading edges and checksums from its easyconfigs.
///
/// `lock_file` is the path the lock was read from. Relative recipe paths
/// resolve through [`resolve_lock_easyconfig`]. The host optarch, CPU model,
/// and architecture are recorded on the formulation so a generic-optarch
/// document is not mistaken for a native one.
pub fn lock_to_cyclonedx_from_recipes(
    lock: &StackLock,
    lock_file: &Path,
) -> (Value, SbomReadStats) {
    let read = read_lock_recipes(lock, lock_directory(lock_file));
    let build_environment = host_build_environment();
    let document = lock_to_cyclonedx_with_facts(
        lock,
        SbomFacts {
            runtime_dep_map: Some(&read.runtime),
            build_dep_map: Some(&read.build),
            artifacts: Some(&read.artifacts),
            build_environment: Some(&build_environment),
            unresolved: Some(&read.unresolved),
            identity_mismatches: Some(&read.identity_mismatches),
            ..SbomFacts::default()
        },
    );
    (document, read.stats)
}

struct LockRecipeRead {
    artifacts: HashMap<String, ArtifactFacts>,
    runtime: HashMap<String, Vec<String>>,
    build: HashMap<String, Vec<String>>,
    unresolved: Vec<String>,
    identity_mismatches: Vec<String>,
    stats: SbomReadStats,
}

fn recipe_matches_lock(
    package: &crate::domain::LockPackage,
    resolved: &crate::eb_parse::ResolvedEasyconfig,
) -> bool {
    resolved.name == package.name
        && resolved.version == package.version
        && resolved.versionsuffix.as_deref().unwrap_or("")
            == package.versionsuffix.as_deref().unwrap_or("")
        && crate::hierarchy::toolchains_match(&resolved.toolchain, &package.toolchain)
}

fn lock_directory(lock_file: &Path) -> &Path {
    match lock_file.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    }
}

/// The locked package a dependency tuple names.
///
/// Version and versionsuffix come from the tuple. An explicit toolchain pin
/// selects that level. A bare tuple inherits the parent and then walks the
/// hierarchy parent-first, leaving SYSTEM out unless the parent is SYSTEM.
/// That is the same rule `stack solve` uses, so the edge names the version
/// the recipe wrote down rather than whichever package shared the name.
fn resolve_locked_dep<'a>(
    lock: &'a StackLock,
    parent: &crate::domain::LockPackage,
    dep: &crate::domain::DepReq,
) -> Option<&'a crate::domain::LockPackage> {
    let matches: Vec<&crate::domain::LockPackage> = lock
        .packages
        .iter()
        .filter(|package| {
            package.name == dep.name
                && crate::version::matches_req(&package.version, &dep.version_req)
                && package.versionsuffix.as_deref().unwrap_or("")
                    == dep.versionsuffix.as_deref().unwrap_or("")
        })
        .collect();
    if let Some(toolchain) = dep.toolchain.as_ref() {
        return matches
            .into_iter()
            .find(|package| crate::hierarchy::toolchains_match(&package.toolchain, toolchain));
    }
    if crate::hierarchy::is_system_toolchain(&parent.toolchain) {
        return matches
            .into_iter()
            .find(|package| crate::hierarchy::is_system_toolchain(&package.toolchain));
    }
    let non_system: Vec<&crate::domain::LockPackage> = matches
        .into_iter()
        .filter(|package| !crate::hierarchy::is_system_toolchain(&package.toolchain))
        .collect();
    for level in search_levels(lock, parent) {
        if let Some(found) = non_system
            .iter()
            .copied()
            .find(|package| crate::hierarchy::toolchains_match(&package.toolchain, &level))
        {
            return Some(found);
        }
    }
    None
}

/// Levels a bare dependency of `parent` may come from, parent first.
///
/// The stack hierarchy is what a foss solve actually searches: a gompi
/// recipe is a member, and its bare dependency may sit at GCCcore. SYSTEM
/// is dropped. `add_system_to_minimal_toolchains` defaults to false.
fn search_levels(
    lock: &StackLock,
    parent: &crate::domain::LockPackage,
) -> Vec<crate::domain::Toolchain> {
    let below =
        |hierarchy: crate::hierarchy::ToolchainHierarchy| -> Option<Vec<crate::domain::Toolchain>> {
            let at = hierarchy
                .members
                .iter()
                .position(|level| crate::hierarchy::toolchains_match(level, &parent.toolchain))?;
            Some(
                hierarchy.members[..=at]
                    .iter()
                    .rev()
                    .filter(|level| !crate::hierarchy::is_system_toolchain(level))
                    .cloned()
                    .collect(),
            )
        };
    for toolchain in [&lock.toolchain, &parent.toolchain] {
        if let Ok(hierarchy) = crate::hierarchy::hierarchy_for(toolchain, None) {
            if let Some(levels) = below(hierarchy) {
                if !levels.is_empty() {
                    return levels;
                }
            }
        }
    }
    vec![parent.toolchain.clone()]
}

fn locked_dep_identities(
    lock: &StackLock,
    parent: &crate::domain::LockPackage,
    deps: &[crate::domain::DepReq],
) -> Vec<String> {
    deps.iter()
        .filter_map(|dep| resolve_locked_dep(lock, parent, dep).map(package_identity))
        .collect()
}

fn read_lock_recipes(lock: &StackLock, lock_dir: &Path) -> LockRecipeRead {
    let mut artifacts = HashMap::new();
    let mut runtime = HashMap::new();
    let mut build = HashMap::new();
    let mut unresolved = Vec::new();
    let mut identity_mismatches = Vec::new();
    let mut stats = SbomReadStats::default();
    for package in &lock.packages {
        let key = package_identity(package);
        let path = resolve_lock_easyconfig(lock_dir, &package.easyconfig_path);
        let Some(resolved) = (!package.easyconfig_path.is_empty())
            .then(|| crate::eb_parse::resolve_easyconfig_file(&path).ok())
            .flatten()
        else {
            stats.recipes_unreadable += 1;
            // Absent means unknown. An empty vector would mean the recipe
            // declared no dependencies and the composition could say complete.
            unresolved.push(if package.easyconfig_path.is_empty() {
                format!("{key}: missing easyconfig")
            } else {
                path.display().to_string()
            });
            continue;
        };
        if !recipe_matches_lock(package, &resolved) {
            stats.recipes_unreadable += 1;
            let shown = path.display().to_string();
            identity_mismatches.push(shown.clone());
            unresolved.push(format!("recipe_identity_mismatch:{shown}"));
            continue;
        }
        stats.recipes_read += 1;
        if !resolved.checksums.is_empty() || !resolved.source_urls.is_empty() {
            stats.with_artifact_facts += 1;
            artifacts.insert(
                key.clone(),
                ArtifactFacts {
                    checksums: resolved.checksums.clone(),
                    source_urls: resolved.source_urls.clone(),
                    patches: Vec::new(),
                },
            );
        }
        let candidate = resolved.to_candidate();
        runtime.insert(
            key.clone(),
            locked_dep_identities(lock, package, &candidate.dependencies),
        );
        build.insert(
            key,
            locked_dep_identities(lock, package, &candidate.builddependencies),
        );
    }
    LockRecipeRead {
        artifacts,
        runtime,
        build,
        unresolved,
        identity_mismatches,
        stats,
    }
}

/// JSON document from a lock plus caller-supplied facts.
pub fn lock_to_cyclonedx_with_facts(lock: &StackLock, facts: SbomFacts<'_>) -> Value {
    bom_to_json_value(lock_to_bom_with_facts(lock, facts))
}

fn bom_to_json_value(bom: Bom) -> Value {
    crate::sbom_det::to_json_value(bom)
}

/// Build dep map name -> **runtime** dependency names from universe candidates
/// matching the lock. Build-time deps are intentionally omitted here so SBOM
/// `dependsOn` edges stay role-specific; use [`build_dep_map_from_universe`] for
/// the build-time list (same shape, separate map).
///
/// The solve path does not call this. Its build list reads
/// [`closure_edges_for_lock`] from the recipes the lock names. This function
/// stays for a caller that holds the universe in memory and has no recipe
/// files to read, which is how the JSON fixture tests build a name map.
pub fn dep_map_from_universe(
    lock: &StackLock,
    universe: &Universe,
) -> HashMap<String, Vec<String>> {
    dep_names_map_from_universe(lock, universe, false)
}

/// Build dep map name -> **build-time** dependency names (`builddependencies`)
/// from universe candidates matching the lock.
pub fn build_dep_map_from_universe(
    lock: &StackLock,
    universe: &Universe,
) -> HashMap<String, Vec<String>> {
    dep_names_map_from_universe(lock, universe, true)
}

fn dep_names_map_from_universe(
    lock: &StackLock,
    universe: &Universe,
    build_time: bool,
) -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    for p in &lock.packages {
        if let Some(c) = universe.candidates.iter().find(|c| {
            c.name == p.name
                && c.version == p.version
                && c.toolchain.name == p.toolchain.name
                && c.toolchain.version == p.toolchain.version
        }) {
            let names: Vec<String> = if build_time {
                c.builddependencies.iter().map(|d| d.name.clone()).collect()
            } else {
                c.dependencies.iter().map(|d| d.name.clone()).collect()
            };
            map.insert(p.name.clone(), names);
        } else {
            map.insert(p.name.clone(), Vec::new());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::*;
    use crate::select::select_stack;
    use std::path::PathBuf;

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/gromacs_2025_to_next")
    }

    fn load_json<T: serde::de::DeserializeOwned>(name: &str) -> T {
        let p = fixture_dir().join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// cyclonedx-bom skips serializing empty `dependsOn` arrays.
    fn depends_on_list(dep: &Value) -> Vec<String> {
        dep.get("dependsOn")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn sbom_uses_declared_deps_not_gromacs_only_hardcode() {
        let baseline: StackLock = load_json("baseline.lock.json");
        let universe: Universe = load_json("universe_next.json");
        let policy: Policy = load_json("policy_prefer_newer.json");
        let lock = select_stack(&universe, &policy, Some(&baseline)).unwrap();
        let map = dep_map_from_universe(&lock, &universe);
        let sbom = lock_to_cyclonedx_with_deps(&lock, Some(&map));
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.5");
        assert!(
            sbom["serialNumber"]
                .as_str()
                .unwrap_or("")
                .starts_with("urn:uuid:"),
            "serialNumber: {:?}",
            sbom["serialNumber"]
        );
        let deps = sbom["dependencies"].as_array().expect("dependencies array");
        // GROMACS declares real co-deps (Python + stack libs), not empty/hardcoded.
        let g_ref = deps
            .iter()
            .find(|d| {
                d.get("ref")
                    .and_then(|r| r.as_str())
                    .is_some_and(|s| s.contains("GROMACS"))
            })
            .unwrap_or_else(|| panic!("GROMACS dep entry missing in {deps:?}"));
        let g_on = depends_on_list(g_ref);
        assert!(
            g_on.iter().any(|x| x.contains("OpenBLAS")),
            "GROMACS must list OpenBLAS dep: {g_on:?}"
        );
        assert!(
            g_on.iter().any(|x| x.contains("Python")),
            "GROMACS must list Python dep: {g_on:?}"
        );
        assert!(g_on.len() >= 3, "GROMACS dependsOn co-deps: {g_on:?}");
        // Leaf FFTW has no runtime deps in the realistic fixture.
        let fftw_ref = deps
            .iter()
            .find(|d| {
                d.get("ref")
                    .and_then(|r| r.as_str())
                    .is_some_and(|s| s.contains("FFTW"))
            })
            .expect("FFTW dep entry");
        let fftw_on = depends_on_list(fftw_ref);
        assert!(
            fftw_on.is_empty(),
            "FFTW leaf should have empty dependsOn: {fftw_on:?}"
        );
        // Lock-only path: no all-to-all co-stack edges (empty when map unknown).
        // cyclonedx-bom omits empty dependsOn (skip_serializing_if empty).
        let co = lock_to_cyclonedx(&lock);
        for d in co["dependencies"].as_array().unwrap() {
            let on = depends_on_list(d);
            assert!(
                on.is_empty(),
                "lock-only SBOM must not invent all-to-all dependsOn: {on:?}"
            );
        }
        // And never every-other-package.
        let others = lock.packages.len().saturating_sub(1);
        if others > 0 {
            for d in co["dependencies"].as_array().unwrap() {
                let on = depends_on_list(d);
                assert_ne!(on.len(), others, "dependsOn must not be all other packages");
            }
        }
        // Typed BOM validates under cyclonedx-bom.
        let bom = lock_to_bom(&lock, Some(&map), None);
        let vr = bom.validate();
        assert!(vr.passed(), "cyclonedx-bom Validate failed: {vr:?}");
    }

    #[test]
    fn lock_only_sbom_depends_on_is_empty_not_all_to_all() {
        let lock: StackLock = load_json("expected_prefer_newer.lock.json");
        assert!(
            lock.packages.len() >= 3,
            "fixture must have several packages so all-to-all would be visible"
        );
        let sbom = lock_to_cyclonedx(&lock);
        let deps = sbom["dependencies"].as_array().expect("dependencies array");
        assert_eq!(deps.len(), lock.packages.len());
        for d in deps {
            let on = depends_on_list(d);
            assert!(
                on.is_empty(),
                "without a dep map dependsOn must be empty, got {on:?} for {:?}",
                d.get("ref")
            );
        }
        // Real declared-map path still has non-empty edges for GROMACS.
        let universe: Universe = load_json("universe_next.json");
        let map = dep_map_from_universe(&lock, &universe);
        let with_map = lock_to_cyclonedx_with_deps(&lock, Some(&map));
        let g = with_map["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| {
                d.get("ref")
                    .and_then(|r| r.as_str())
                    .is_some_and(|s| s.contains("GROMACS"))
            })
            .expect("GROMACS entry");
        assert!(
            !depends_on_list(g).is_empty(),
            "declared map must still emit real edges"
        );
    }

    #[test]
    fn dep_maps_keep_build_and_runtime_distinct() {
        let tc = Toolchain {
            name: "foss".into(),
            version: "2025b".into(),
        };
        let app = Candidate {
            easyblock: None,
            name: "App".into(),
            version: "1.0".into(),
            toolchain: tc.clone(),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: "App.eb".into(),
            dependencies: vec![DepReq {
                name: "Lib".into(),
                version_req: "==1.0".into(),
                versionsuffix: None,
                toolchain: None,
            }],
            builddependencies: vec![DepReq {
                name: "Tool".into(),
                version_req: "==1.0".into(),
                versionsuffix: None,
                toolchain: None,
            }],
            exts_list: vec![],
            moduleclass: None,
        };
        let lib = Candidate {
            easyblock: None,
            name: "Lib".into(),
            version: "1.0".into(),
            toolchain: tc.clone(),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: "Lib.eb".into(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            moduleclass: None,
        };
        let tool = Candidate {
            easyblock: None,
            name: "Tool".into(),
            version: "1.0".into(),
            toolchain: tc.clone(),
            versionsuffix: None,
            versionprefix: None,
            easyconfig_path: "Tool.eb".into(),
            dependencies: vec![],
            builddependencies: vec![],
            exts_list: vec![],
            moduleclass: None,
        };
        let universe = Universe {
            toolchain: tc.clone(),
            generation_label: None,
            candidates: vec![app, lib, tool],
        };
        let policy = Policy {
            prefer_installed: false,
            toolchain: tc,
            roots: vec!["App".into()],
            root_priority: None,
            pins: vec![],
            forbid: vec![],
            objective: "prefer_newer".into(),
            require_upgrade: vec![],
            criteria: Vec::new(),
        };
        let lock = select_stack(&universe, &policy, None).unwrap();
        let runtime = dep_map_from_universe(&lock, &universe);
        let build = build_dep_map_from_universe(&lock, &universe);
        assert_eq!(runtime.get("App").unwrap(), &vec!["Lib".to_string()]);
        assert_eq!(build.get("App").unwrap(), &vec!["Tool".to_string()]);
        assert!(
            !runtime.get("App").unwrap().contains(&"Tool".to_string()),
            "runtime map must not include build-only deps"
        );
        assert!(
            !build.get("App").unwrap().contains(&"Lib".to_string()),
            "build map must not include runtime-only deps"
        );
        // Serialized candidate still carries both roles separately.
        let app_c = universe
            .candidates
            .iter()
            .find(|c| c.name == "App")
            .unwrap();
        let json = serde_json::to_value(app_c).unwrap();
        assert_eq!(json["dependencies"][0]["name"], "Lib");
        assert_eq!(json["builddependencies"][0]["name"], "Tool");

        // Build edges land on property, not runtime dependsOn.
        let sbom = lock_to_cyclonedx_with_runtime_and_build(&lock, Some(&runtime), Some(&build));
        let comps = sbom["components"].as_array().unwrap();
        let app_c = comps
            .iter()
            .find(|c| c["name"].as_str() == Some("App"))
            .unwrap();
        let props = app_c["properties"].as_array().unwrap();
        assert!(
            props.iter().any(|p| {
                p["name"].as_str() == Some("eb_stack:buildDependsOn")
                    && p["value"].as_str().unwrap_or("").contains("Tool")
            }),
            "buildDependsOn property missing: {props:?}"
        );
    }

    #[test]
    fn universe_json_without_builddependencies_deserializes() {
        let universe: Universe = load_json("universe_next.json");
        for c in &universe.candidates {
            assert!(
                c.builddependencies.is_empty(),
                "legacy universe JSON should default builddependencies to empty for {}",
                c.name
            );
        }
    }
}

#[cfg(test)]
mod artifact_facts_tests {
    use super::*;
    use crate::domain::*;

    pub(super) fn one_package_lock() -> StackLock {
        StackLock {
            schema_version: 1,
            toolchain: Toolchain {
                name: "foss".into(),
                version: "2025a".into(),
            },
            generation_label: Some("2025a".into()),
            packages: vec![LockPackage {
                name: "Example".into(),
                version: "1.2.3".into(),
                toolchain: Toolchain {
                    name: "foss".into(),
                    version: "2025a".into(),
                },
                versionsuffix: None,
                easyconfig_path: "e/Example/Example-1.2.3-foss-2025a.eb".into(),
            }],
            solver: SolverMeta {
                engine: "resolvo".into(),
                engine_version: "0.0.0".into(),
                timestamp: "2026-08-12T00:00:00Z".into(),
                criteria: Vec::new(),
            },
        }
    }

    fn facts_map(facts: ArtifactFacts) -> HashMap<String, ArtifactFacts> {
        HashMap::from([("Example".to_string(), facts)])
    }

    fn component(sbom: &Value) -> Value {
        sbom.get("components").unwrap().as_array().unwrap()[0].clone()
    }

    /// A GCCcore module in a foss stack is a GCCcore module: two stacks that
    /// share it must name the same component.
    #[test]
    fn a_component_carries_its_own_toolchain_not_the_stacks() {
        let mut lock = one_package_lock();
        lock.packages[0].toolchain = Toolchain {
            name: "GCCcore".into(),
            version: "14.2.0".into(),
        };
        let c = component(&bom_to_json_value(lock_to_bom_with_facts(
            &lock,
            SbomFacts::default(),
        )));
        assert_eq!(
            c["purl"],
            "pkg:generic/Example@1.2.3?toolchain=GCCcore-14.2.0"
        );
        let props = c["properties"].as_array().unwrap();
        let toolchain = props
            .iter()
            .find(|p| p["name"] == "easybuild:toolchain")
            .unwrap();
        assert_eq!(toolchain["value"], "GCCcore-14.2.0");
    }

    #[test]
    fn a_stated_sha256_becomes_a_hash_the_spec_can_verify() {
        let sha = "e".repeat(64);
        let map = facts_map(ArtifactFacts {
            checksums: vec![sha.clone()],
            ..Default::default()
        });
        let bom = lock_to_bom_with_facts(
            &one_package_lock(),
            SbomFacts {
                artifacts: Some(&map),
                ..SbomFacts::default()
            },
        );
        let c = component(&bom_to_json_value(bom));
        let hashes = c.get("hashes").unwrap().as_array().unwrap();
        assert_eq!(hashes[0]["alg"], "SHA-256");
        assert_eq!(hashes[0]["content"], sha);
    }

    /// EasyBuild also carries md5 values and dict-per-source forms. Calling one
    /// of those SHA-256 would put a false assertion in the document.
    #[test]
    fn a_checksum_of_another_kind_is_recorded_but_not_asserted_as_sha256() {
        let map = facts_map(ArtifactFacts {
            checksums: vec!["d41d8cd98f00b204e9800998ecf8427e".into()],
            ..Default::default()
        });
        let bom = lock_to_bom_with_facts(
            &one_package_lock(),
            SbomFacts {
                artifacts: Some(&map),
                ..SbomFacts::default()
            },
        );
        let c = component(&bom_to_json_value(bom));
        assert!(c.get("hashes").is_none(), "{c}");
        let props = c.get("properties").unwrap().as_array().unwrap().clone();
        assert!(
            props
                .iter()
                .any(|p| p["name"] == "easybuild:checksum_unmapped"),
            "{props:?}"
        );
    }

    #[test]
    fn source_urls_become_distribution_references_and_patches_are_named() {
        let map = facts_map(ArtifactFacts {
            checksums: vec![],
            source_urls: vec!["https://example.org/src/Example-1.2.3.tar.gz".into()],
            patches: vec!["Example-1.2.3_fix-build.patch".into()],
        });
        let bom = lock_to_bom_with_facts(
            &one_package_lock(),
            SbomFacts {
                artifacts: Some(&map),
                ..SbomFacts::default()
            },
        );
        let c = component(&bom_to_json_value(bom));
        let refs = c.get("externalReferences").unwrap().as_array().unwrap();
        assert_eq!(refs[0]["type"], "distribution");
        assert_eq!(
            refs[0]["url"],
            "https://example.org/src/Example-1.2.3.tar.gz"
        );
        let props = c.get("properties").unwrap().as_array().unwrap();
        assert!(
            props
                .iter()
                .any(|p| p["name"] == "easybuild:patch"
                    && p["value"] == "Example-1.2.3_fix-build.patch"),
            "{props:?}"
        );
    }

    #[test]
    fn a_plan_that_resolved_everything_says_complete() {
        let bom = lock_to_bom_with_facts(&one_package_lock(), SbomFacts::default());
        let json = bom_to_json_value(bom);
        let comps = json.get("compositions").unwrap().as_array().unwrap();
        assert_eq!(comps[0]["aggregate"], "complete");
    }

    /// The claim that matters: a plan with residuals must not describe itself
    /// as a complete inventory.
    #[test]
    fn a_plan_with_residuals_says_incomplete() {
        let missing = ["libfoo >= 2".to_string()];
        let bom = lock_to_bom_with_facts(
            &one_package_lock(),
            SbomFacts {
                unresolved: Some(&missing),
                ..SbomFacts::default()
            },
        );
        let json = bom_to_json_value(bom);
        let comps = json.get("compositions").unwrap().as_array().unwrap();
        assert_eq!(comps[0]["aggregate"], "incomplete");
        let assemblies = comps[0]["assemblies"].as_array().unwrap();
        assert!(
            assemblies[0].as_str().unwrap().contains("easybuild-stack"),
            "{assemblies:?}"
        );
    }

    #[test]
    fn a_lock_with_no_facts_carries_no_hashes_or_references() {
        let bom = lock_to_bom_with_facts(&one_package_lock(), SbomFacts::default());
        let c = component(&bom_to_json_value(bom));
        assert!(c.get("hashes").is_none(), "{c}");
        assert!(c.get("externalReferences").is_none(), "{c}");
    }
}

#[cfg(test)]
mod formulation_tests {
    use super::*;
    use crate::domain::*;

    fn lock() -> StackLock {
        let toolchain = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        StackLock {
            schema_version: 1,
            toolchain: toolchain.clone(),
            generation_label: Some("2026.1".into()),
            packages: vec![
                LockPackage {
                    name: "App".into(),
                    version: "1.0".into(),
                    toolchain: toolchain.clone(),
                    versionsuffix: None,
                    easyconfig_path: "a/App/App-1.0-foss-2026.1.eb".into(),
                },
                LockPackage {
                    name: "Lib".into(),
                    version: "2.0".into(),
                    toolchain,
                    versionsuffix: None,
                    easyconfig_path: "l/Lib/Lib-2.0-foss-2026.1.eb".into(),
                },
            ],
            solver: SolverMeta {
                engine: "resolvo".into(),
                engine_version: "0".into(),
                timestamp: "2026-08-14T00:00:00Z".into(),
                criteria: Vec::new(),
            },
        }
    }

    fn document() -> Value {
        let deps = HashMap::from([("App".to_string(), vec!["Lib".to_string()])]);
        let hashes = HashMap::from([
            ("App".to_string(), "aaaa".to_string()),
            ("Lib".to_string(), "bbbb".to_string()),
        ]);
        lock_to_cyclonedx_with_facts(
            &lock(),
            SbomFacts {
                runtime_dep_map: Some(&deps),
                input_hashes: Some(&hashes),
                ..SbomFacts::default()
            },
        )
    }

    #[test]
    fn the_build_order_has_a_home_in_formulation() {
        let json = document();
        let workflow = &json["formulation"][0]["workflows"][0];
        let tasks = workflow["tasks"].as_array().expect("tasks");
        assert_eq!(tasks.len(), 2, "{workflow}");
        let edges = workflow["taskDependencies"].as_array().expect("edges");
        // The task that builds App waits on the task that builds Lib.
        let app_edge = edges
            .iter()
            .find(|e| e["ref"].as_str().unwrap_or("").contains("App"))
            .expect("an edge for App");
        assert!(
            app_edge["dependsOn"][0]
                .as_str()
                .unwrap_or("")
                .contains("Lib"),
            "{app_edge}"
        );
    }

    /// The identity of a build, which a version number cannot express.
    #[test]
    fn a_task_is_identified_by_its_input_hash() {
        let json = document();
        let tasks = json["formulation"][0]["workflows"][0]["tasks"]
            .as_array()
            .unwrap()
            .clone();
        let app = tasks
            .iter()
            .find(|t| t["name"].as_str() == Some("App/1.0"))
            .expect("the App task");
        assert_eq!(app["uid"], "aaaa");
        assert_eq!(app["taskTypes"][0], "build");
        assert!(
            app["steps"][0]["commands"][0]["executed"]
                .as_str()
                .unwrap_or("")
                .starts_with("eb a/App/App-1.0"),
            "{app}"
        );
    }

    /// Task references belong to the workflow alone. The top-level graph is a
    /// runtime relation between components and is validated against component
    /// references, so a task reference there fails an external validator even
    /// though the crate's own validate() would not notice.
    #[test]
    fn task_references_stay_out_of_the_component_graph() {
        let json = document();
        let component_graph = serde_json::to_string(&json["dependencies"]).unwrap();
        assert!(!component_graph.contains("#task"), "{component_graph}");
        let compositions = serde_json::to_string(&json["compositions"]).unwrap();
        assert!(!compositions.contains("#task"), "{compositions}");
    }

    #[test]
    fn nothing_is_timed_because_nothing_has_run() {
        let json = document();
        let workflow = &json["formulation"][0]["workflows"][0];
        assert!(workflow.get("timeStart").is_none(), "{workflow}");
        assert!(workflow.get("timeEnd").is_none(), "{workflow}");
        assert_eq!(json["metadata"]["lifecycles"][0]["phase"], "pre-build");
    }
}

#[cfg(test)]
mod build_environment_tests {
    use super::*;
    use crate::domain::*;

    /// The same recipe compiled with different flags is a different binary, so
    /// an SBOM that omits the environment describes something nobody can
    /// reproduce.
    #[test]
    fn the_environment_a_stack_is_built_against_is_recorded_once() {
        let toolchain = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let lock = StackLock {
            schema_version: 1,
            toolchain: toolchain.clone(),
            generation_label: Some("2026.1".into()),
            packages: vec![LockPackage {
                name: "App".into(),
                version: "1.0".into(),
                toolchain,
                versionsuffix: None,
                easyconfig_path: "a/App/App-1.0-foss-2026.1.eb".into(),
            }],
            solver: SolverMeta {
                engine: "resolvo".into(),
                engine_version: "0".into(),
                timestamp: "2026-08-14T00:00:00Z".into(),
                criteria: Vec::new(),
            },
        };
        let env = BTreeMap::from([
            (
                "easybuild:optarch".to_string(),
                "GCC:-O3 -march=znver4".to_string(),
            ),
            (
                "easybuild:cuda_compute_capabilities".to_string(),
                "9.0".to_string(),
            ),
        ]);
        let json = lock_to_cyclonedx_with_facts(
            &lock,
            SbomFacts {
                build_environment: Some(&env),
                ..SbomFacts::default()
            },
        );
        let props = json["formulation"][0]["properties"]
            .as_array()
            .expect("props");
        let optarch = props
            .iter()
            .find(|p| p["name"] == "easybuild:optarch")
            .expect("the optimisation flags");
        assert_eq!(optarch["value"], "GCC:-O3 -march=znver4");
        assert!(
            props
                .iter()
                .any(|p| p["name"] == "easybuild:cuda_compute_capabilities"),
            "{props:?}"
        );
    }

    #[test]
    fn an_unstated_environment_is_left_absent_rather_than_invented() {
        let toolchain = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let lock = StackLock {
            schema_version: 1,
            toolchain: toolchain.clone(),
            generation_label: None,
            packages: vec![LockPackage {
                name: "App".into(),
                version: "1.0".into(),
                toolchain,
                versionsuffix: None,
                easyconfig_path: "a/App/App-1.0.eb".into(),
            }],
            solver: SolverMeta {
                engine: "resolvo".into(),
                engine_version: "0".into(),
                timestamp: "2026-08-14T00:00:00Z".into(),
                criteria: Vec::new(),
            },
        };
        let json = lock_to_cyclonedx_with_facts(&lock, SbomFacts::default());
        assert!(
            json["formulation"][0].get("properties").is_none(),
            "{}",
            json["formulation"][0]
        );
    }

    #[test]
    fn host_environment_metadata_carries_optarch_cpu_model_and_arch() {
        let env = host_build_environment();
        for key in ["easybuild:optarch", "easybuild:cpu_model", "easybuild:arch"] {
            let value = env.get(key).cloned().unwrap_or_default();
            assert!(
                !value.is_empty(),
                "host build environment should set {key}, got {:?}",
                env
            );
        }
    }

    #[test]
    fn stack_sbom_from_recipes_records_the_host_environment() {
        let toolchain = Toolchain {
            name: "foss".into(),
            version: "2026.1".into(),
        };
        let lock = StackLock {
            schema_version: 1,
            toolchain: toolchain.clone(),
            generation_label: Some("2026.1".into()),
            packages: vec![LockPackage {
                name: "App".into(),
                version: "1.0".into(),
                toolchain,
                versionsuffix: None,
                easyconfig_path: String::new(),
            }],
            solver: SolverMeta {
                engine: "resolvo".into(),
                engine_version: "0".into(),
                timestamp: "2026-08-14T00:00:00Z".into(),
                criteria: Vec::new(),
            },
        };
        let (json, stats) =
            lock_to_cyclonedx_from_recipes(&lock, std::path::Path::new("missing.lock.json"));
        assert_eq!(stats.recipes_unreadable, 1);
        let props = json["formulation"][0]["properties"]
            .as_array()
            .expect("formulation properties");
        let host = host_build_environment();
        for key in ["easybuild:optarch", "easybuild:cpu_model", "easybuild:arch"] {
            let found = props
                .iter()
                .find(|property| property["name"] == key)
                .unwrap_or_else(|| panic!("{key} missing from {props:?}"));
            assert_eq!(found["value"], host[key]);
        }
    }

    #[test]
    fn resolve_lock_easyconfig_stays_beside_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let resolved = resolve_lock_easyconfig(dir.path(), "recipes/zlib-1.2.13.eb");
        assert_eq!(resolved, dir.path().join("recipes/zlib-1.2.13.eb"));
    }

    #[test]
    fn a_missing_recipe_is_not_a_complete_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let (json, stats) = lock_to_cyclonedx_from_recipes(
            &artifact_facts_tests::one_package_lock(),
            &dir.path().join("stack.lock.json"),
        );
        assert_eq!(stats.recipes_unreadable, 1);
        assert_eq!(json["compositions"][0]["aggregate"], "incomplete");
        let text = json.to_string();
        assert!(text.contains("eb_stack:unresolved_requirement"), "{text}");
        assert!(!text.contains("\"aggregate\":\"complete\""));
    }

    #[test]
    fn a_recipe_identity_mismatch_is_not_attested() {
        let dir = tempfile::tempdir().unwrap();
        let recipe = dir.path().join("e/Example/Example-1.2.3-foss-2025a.eb");
        std::fs::create_dir_all(recipe.parent().unwrap()).unwrap();
        std::fs::write(
            &recipe,
            "easyblock = 'ConfigureMake'\n\
             name = 'Example'\n\
             version = '9.9.9'\n\
             homepage = 'https://example.invalid/example'\n\
             description = 'Example'\n\
             toolchain = {'name': 'foss', 'version': '2025a'}\n",
        )
        .unwrap();
        let (json, stats) = lock_to_cyclonedx_from_recipes(
            &artifact_facts_tests::one_package_lock(),
            &dir.path().join("stack.lock.json"),
        );
        assert_eq!(stats.recipes_unreadable, 1);
        assert_eq!(stats.recipes_read, 0);
        assert_eq!(json["compositions"][0]["aggregate"], "incomplete");
        let text = json.to_string();
        assert!(
            text.contains("eb_stack:recipe_identity_mismatch")
                || text.contains("recipe_identity_mismatch"),
            "{text}"
        );
    }
}
