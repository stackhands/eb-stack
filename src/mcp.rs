//! MCP stdio surface. Each CLI workflow is a tool here, and so are the
//! sandboxed recipe and easyblock tools.

use crate::campaign::{
    claim_finding, resolve_finding, run_campaign_with_verification_programs, CampaignError,
    CampaignRequest, CampaignStatus, FindingResolution,
};
use crate::dep_versions::dep_versions;
use crate::domain::Toolchain;
use crate::eb_easyblock::{encode_class_name, index_easyblocks, EASYBLOCK_CLASS_PREFIX};
use crate::eb_parse::{
    check_recipe_deps, packaging_gate, parse_easyconfig_trees, resolve_easyconfig_file,
    resolve_easyconfig_file_reporting,
};
use crate::eb_run::{
    build_test_description, builds_allowed, commands_in, config_log_failure, dry_run_environment,
    dry_run_guard, dry_run_next, error_lines, failed_dry_run_text, failure_kind, find_config_log,
    last_step_in_file, lmod_error, parse_dry_run, read_tail, recipe_toolchain_options, resolve_eb,
    run_eb_build, run_eb_with, split_steps, split_warnings, step_text, tail, threaded_findings,
    threaded_findings_text, threaded_note, threaded_pairs, EbInvocation, EbRun, ALLOW_BUILD_ENV,
};
use crate::eb_style::{
    format_style, format_style_file, hunks, is_formatting_code, lint_recipe_files_local,
    lint_recipe_files_scoped, lint_style, python_syntax_error, review_item_findings,
    review_item_status, valid_easyconfig_parameters, RecipeScope, ReviewItem, ReviewItemStatus,
    Severity,
};
use crate::foreign::ForeignFormat;
use crate::package::{StackPolicy, STACK_POLICY_SCHEMA_VERSION};
use crate::package_catalog::{resolve_package_catalog_layers, PackageCatalogLayer};
use crate::package_closure::{plan_package_closure_with_options, write_package_closure};
use crate::package_config::PackageConfigLayer;
use crate::package_sources::{PackageSourceRoots, SourceRootKind};
use crate::package_workflow::{
    inspect_new_package, plan_new_package_with, plan_package_bump_with, write_package_bundle,
    BumpPackageRequest, NewPackageRequest, PackageBundle, PackageEmitOptions,
};
use crate::recipe_review;
use crate::target::{doctor_target, resolve_target_layers, BuildTarget, TargetConfigLayer};
use crate::workspace_fs::{
    apply_suggestion_workspace, edit_workspace_checked, grep_workspace, list_workspace,
    read_workspace, resolve_inside, resolves_inside, write_workspace,
};
use crate::{
    load_json_file, lock_to_cyclonedx_from_recipes, solve_with_baseline_source, write_json_pretty,
    BaselineSource, SolveExtraOut, StackLock,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Environment variable that lists the target configuration files of a
/// server, separated the way `PATH` is (`:` on Unix). `eb-stack mcp --config`
/// sets it before serving.
pub const TARGET_CONFIGS_ENV: &str = "EB_STACK_MCP_TARGET_CONFIGS";

/// Environment variable that lists directories a tool call may read besides
/// the workspace, separated the way `PATH` is (`:` on Unix). `eb-stack mcp
/// --read-root` adds to it before serving.
pub const READ_ROOTS_ENV: &str = "EB_STACK_MCP_READ_ROOTS";

/// What the operator who started a server lets its tool calls use.
///
/// The client that sends tool calls is not the operator, so nothing here is
/// read from a tool call. `eb-stack mcp` fills it from its flags and
/// environment once, before the first message; an embedding program passes
/// one to [`handle_message_scoped`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerScope {
    /// Workspace root: the one directory a tool call writes in, and the root
    /// of the recipe file tools. `None` is `EB_STACK_WORKSPACE`, else the
    /// current directory.
    pub workspace: Option<PathBuf>,
    /// Directories a tool call may read besides the workspace.
    pub read_roots: Vec<PathBuf>,
    /// Target configuration files, in layer order. `eb_target_list`,
    /// `eb_target_doctor` and `eb_campaign_run` read these and no other.
    pub target_configs: Vec<PathBuf>,
}

impl ServerScope {
    /// The scope the environment of this process states.
    pub fn from_env() -> Self {
        Self {
            workspace: None,
            read_roots: env_paths(READ_ROOTS_ENV),
            target_configs: env_paths(TARGET_CONFIGS_ENV),
        }
    }
}

/// The non-empty entries of a `PATH`-style environment variable.
fn env_paths(name: &str) -> Vec<PathBuf> {
    std::env::var_os(name)
        .map(|value| {
            std::env::split_paths(&value)
                .filter(|path| !path.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default()
}

thread_local! {
    /// The scope of the message this thread is answering, when the caller
    /// passed one to [`handle_message_scoped`].
    static ACTIVE_SCOPE: std::cell::RefCell<Option<ServerScope>> =
        const { std::cell::RefCell::new(None) };
}

/// The scope of the current tool call: the one passed to
/// [`handle_message_scoped`], else the environment's.
fn server_scope() -> ServerScope {
    ACTIVE_SCOPE
        .with(|active| active.borrow().clone())
        .unwrap_or_else(ServerScope::from_env)
}

/// The workspace root of the current tool call.
fn configured_workspace_root() -> Result<PathBuf, String> {
    let scoped = ACTIVE_SCOPE.with(|active| {
        active
            .borrow()
            .as_ref()
            .and_then(|scope| scope.workspace.clone())
    });
    match scoped {
        Some(root) => Ok(root),
        None => crate::workspace_fs::configured_workspace_root(),
    }
}

/// How a tool uses a path argument, which decides where the path may lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    /// Read: inside the workspace root or a read root.
    Read,
    /// Created, written, locked or deleted: inside the workspace root.
    Write,
    /// Read the way the recipe tools find a file: as given when it exists,
    /// else under the workspace root.
    RecipeRead,
    /// `KEY=PATH`, or a bare path: the path is read.
    KeyedRead,
    /// A file to read when the value names one, else a registry name, a
    /// remote or a file name that no file is opened for.
    NamedRead,
}

const R: Access = Access::Read;
const W: Access = Access::Write;
const C: Access = Access::RecipeRead;
const K: Access = Access::KeyedRead;
const N: Access = Access::NamedRead;

/// Every path argument of every tool that [`confine_arguments`] checks
/// before the tool runs, with how the tool uses it.
///
/// Not listed, because the tool resolves them inside the workspace root
/// itself: `path` of the recipe file tools and `eb_build_log`, `out` of
/// `eb_recipe_format`, `recipe`, `easyblocks` and `robot` of
/// `eb_easyblock_dry_run` and `eb_build_test`, and `bundle` and `state` of
/// `eb_campaign_run`. `configs` of the target tools is matched against the
/// start-time list in `load_targets`. A tool checks a path it writes only on
/// some calls with [`confine_write`] at that point, and takes a default output
/// path from [`output_path`].
const PATH_ARGUMENTS: &[(&str, &[(&str, Access)])] = &[
    (
        "eb_package_inspect",
        &[("source", N), ("package_configs", R), ("out_dir", W)],
    ),
    (
        "eb_package_plan",
        &[
            ("source", N),
            ("easyconfigs", R),
            ("stack_policy", R),
            ("policy", R),
            ("package_configs", R),
            ("package_index", R),
            ("package_catalogs", R),
            ("package_sources", R),
            ("easybuild_sources", R),
            ("conda_sources", R),
            ("spack_sources", R),
            ("cargo_sources", R),
            ("out_dir", W),
        ],
    ),
    (
        "eb_package_bump",
        &[
            ("source", R),
            ("easyconfigs", R),
            ("stack_policy", R),
            ("policy", R),
            ("package_configs", R),
            ("hierarchy_fixture", R),
            ("foreign", R),
            ("overrides", R),
            ("out_dir", W),
        ],
    ),
    ("eb_package_latest", &[("source", N), ("overrides", R)]),
    ("eb_recipe_diff", &[("recipes", C), ("recipe", C)]),
    (
        "eb_recipe_check",
        &[
            ("recipe", R),
            ("easyconfigs", R),
            ("source_tree", R),
            ("easyblocks", R),
        ],
    ),
    (
        "eb_recipe_lint",
        &[("recipes", C), ("recipe", C), ("base", R)],
    ),
    ("eb_dep_versions", &[("easyconfigs", R)]),
    ("eb_recipe_format", &[("recipe", R)]),
    ("eb_module_lint", &[("modules", C), ("base", R)]),
    (
        "eb_stack_solve",
        &[
            ("easyconfigs", R),
            ("stack_policy", R),
            ("policy", R),
            ("roots_from_build_list", R),
            ("baseline_easyconfigs", R),
            ("baseline_easystack", R),
            ("baseline_commits_from", R),
            ("jenkins_flags_from", R),
            ("lock_out", W),
            ("sbom_out", W),
            ("build_list_out", W),
            ("jenkins_build_list_out", W),
            ("stack_diff_out", W),
            ("dot_out", W),
        ],
    ),
    (
        "eb_stack_sbom",
        &[
            ("lock", R),
            ("osv_cache", R),
            ("reachability", R),
            ("out", W),
            ("backport_list", W),
        ],
    ),
    (
        "eb_stack_order",
        &[
            ("easyconfigs", R),
            ("installed", R),
            ("out", W),
            ("easystack_out", W),
            ("build_list_out", W),
            ("hashes_out", W),
        ],
    ),
    (
        "eb_stack_easystack",
        &[
            ("lock", R),
            ("build_list", R),
            ("licensed_file", R),
            ("out", W),
            ("out_dir", W),
        ],
    ),
    ("eb_stack_sections", &[("list", R), ("from", R), ("out", W)]),
    (
        "eb_stack_from_commit",
        &[
            ("easystack", R),
            ("easyconfigs_repo", R),
            ("easyblocks_repo", R),
        ],
    ),
    (
        "eb_stack_gap",
        &[
            ("installed", R),
            ("site", R),
            ("older", R),
            ("easyconfigs", R),
            ("exclude_file", R),
            ("open_layer", R),
            ("open_easyconfigs", R),
            ("out_dir", W),
        ],
    ),
    (
        "eb_stack_provided",
        &[
            ("build_list", R),
            ("installed", R),
            ("baseline_lock", R),
            ("family_lock", R),
            ("licensed_file", R),
            ("ledger", R),
        ],
    ),
    ("eb_stack_buildenv", &[("build_list", R), ("installed", R)]),
    ("eb_stack_shadow", &[("easyconfigs", R), ("base", R)]),
    (
        "eb_stack_batch",
        &[
            ("roots_file", R),
            ("easyconfigs", R),
            ("commit_tree", K),
            ("installed", R),
            ("installed_modulerc", R),
            ("open_prs", R),
            ("easyconfigs_repo", R),
            ("unsupported", R),
            ("known_failures", R),
            ("oom_profile", R),
            ("oom_resources", R),
            ("out_dir", W),
        ],
    ),
    (
        "eb_stack_shard",
        &[
            ("build_list", R),
            ("easyconfigs", R),
            ("commit_tree", K),
            ("pr_tree", K),
            ("installed", R),
            ("installed_modules_dir", R),
            ("weights", R),
            ("inode_footprints", R),
            ("easyconfigs_repo", R),
            ("storage_policy", R),
            ("commit_cache", W),
            ("out_dir", W),
        ],
    ),
    ("eb_stack_capacity", &[("snapshot", R)]),
    (
        "eb_stack_footprints",
        &[("ledger", R), ("table", R), ("out", W)],
    ),
    ("eb_stack_schedule", &[("plan_dir", R), ("profiles", R)]),
    ("eb_stack_next", &[("plan_dir", W)]),
    ("eb_stack_fill", &[("plan_dir", W), ("profiles", R)]),
    ("eb_stack_progress", &[("plan_dir", R)]),
    (
        "eb_stack_admit",
        &[("quota_json", R), ("lock", W), ("reservations", W)],
    ),
    (
        "eb_stack_arch",
        &[
            ("easystack", R),
            ("easyconfigs", R),
            ("installed", K),
            ("additional_arch", K),
            ("unsupported", R),
        ],
    ),
    (
        "eb_stack_files",
        &[
            ("easystack", R),
            ("easyconfigs", R),
            ("commit_tree", K),
            ("easyconfigs_repo", R),
            ("sourcepath", R),
            ("path_map", K),
        ],
    ),
    (
        "eb_stack_generation",
        &[
            ("easystack", R),
            ("pr", R),
            ("deployed", R),
            ("generations", R),
        ],
    ),
    (
        "eb_stack_cuda_cc",
        &[
            ("easystack", R),
            ("easyconfigs", R),
            ("cuda_table", R),
            ("accelerator_targets", R),
            ("easyblock_map", R),
        ],
    ),
    (
        "eb_stack_known_failures",
        &[
            ("easystack", R),
            ("easyconfigs", R),
            ("installed", R),
            ("known_failures", R),
        ],
    ),
    (
        "eb_stack_oom",
        &[
            ("easystack", R),
            ("easyconfigs", R),
            ("installed", R),
            ("profile", R),
            ("resources", R),
            ("job_memory", R),
            ("hooks", R),
        ],
    ),
    ("eb_stack_bot_classify", &[("files", R)]),
    ("eb_campaign_status", &[("state", R)]),
    ("eb_campaign_finding_claim", &[("state", W)]),
    ("eb_campaign_finding_resolve", &[("state", W)]),
    (
        "eb_pr_overlap",
        &[
            ("pr", R),
            ("easyconfigs", R),
            ("commit_tree", K),
            ("installed", R),
            ("installed_modulerc", R),
            ("easyblocks", R),
            ("arch_installed", K),
            ("out_dir", W),
        ],
    ),
    (
        "eb_rebuild_set",
        &[
            ("changed", N),
            ("easystack", R),
            ("findings", R),
            ("reachability", R),
            ("easyconfigs", R),
            ("commit_tree", K),
            ("installed", R),
            ("installed_modulerc", R),
            ("easyblocks", R),
            ("prefix", R),
            ("bindings", R),
            ("out_dir", W),
        ],
    ),
    (
        "eb_component_reach",
        &[
            ("easyconfigs", R),
            ("installed", R),
            ("easystack", R),
            ("compat_layer", R),
            ("bindings", R),
            ("osv_cache", R),
            ("out_dir", W),
        ],
    ),
    (
        "eb_where",
        &[("inventory_dir", R), ("public_key", R), ("targets_map", R)],
    ),
    (
        "eb_stack_inventory",
        &[
            ("modules_dir", R),
            ("only_list", R),
            ("key", R),
            ("out_dir", W),
        ],
    ),
    (
        "eb_easyblock_reach",
        &[
            ("easyblocks", R),
            ("framework", R),
            ("easyconfigs", R),
            ("file", R),
            ("remote", N),
            ("repo", R),
            ("installed", R),
            ("out_dir", W),
        ],
    ),
    ("eb_repro_summary", &[("scores", R), ("ratchet", R)]),
    (
        "eb_ledger_append",
        &[
            ("log", W),
            ("tiles", W),
            ("head_out", W),
            ("record", R),
            ("expect_head", R),
            ("key", R),
        ],
    ),
    (
        "eb_ledger_head",
        &[("log", W), ("tiles", W), ("out", W), ("key", R)],
    ),
    ("eb_ledger_tiles", &[("log", W), ("tiles", W)]),
    (
        "eb_ledger_find",
        &[("log", W), ("tiles", W), ("public_key", R)],
    ),
    ("eb_ledger_show", &[("log", W)]),
    #[cfg(unix)]
    (
        "eb_ledger_sign_evidence",
        &[
            ("receipt", R),
            ("head", R),
            ("log", R),
            ("ledger_key", R),
            ("public_key", R),
            ("key", R),
            ("signature", W),
        ],
    ),
    #[cfg(unix)]
    (
        "eb_ledger_verify_evidence",
        &[
            ("receipt", R),
            ("head", R),
            ("log", R),
            ("ledger_key", R),
            ("public_key", R),
            ("signature", R),
        ],
    ),
    (
        "eb_ledger_verify",
        &[
            ("log", W),
            ("tiles", W),
            ("public_key", R),
            ("head", R),
            ("from", R),
            ("to", R),
        ],
    ),
    (
        "eb_ledger_prove",
        &[("log", W), ("out", W), ("head", R), ("public_key", R)],
    ),
    (
        "eb_ledger_backfill",
        &[
            ("log", W),
            ("head", W),
            ("key", R),
            ("public_key", R),
            ("manifest", R),
        ],
    ),
    (
        "eb_ledger_anchor",
        &[("log", W), ("anchors", W), ("key", R), ("public_key", R)],
    ),
    (
        "eb_ledger_verify_anchors",
        &[("log", W), ("anchors", R), ("public_key", R)],
    ),
    (
        "eb_ledger_project",
        &[("log", W), ("out", W), ("head", R), ("public_key", R)],
    ),
    (
        "eb_ledger_ingest_bot",
        &[
            ("log", W),
            ("tiles", W),
            ("head_out", W),
            ("tarball", R),
            ("meta", R),
            ("expect_head", R),
            ("key", R),
        ],
    ),
    (
        "eb_ledger_ingest_closure",
        &[
            ("log", W),
            ("tiles", W),
            ("head_out", W),
            ("proof_out", W),
            ("export", R),
            ("expect_head", R),
            ("key", R),
            ("public_key", R),
        ],
    ),
    (
        "eb_ledger_move",
        &[
            ("log", W),
            ("tiles", W),
            ("head_out", W),
            ("expect_head", R),
            ("key", R),
        ],
    ),
];

/// Check every path argument [`PATH_ARGUMENTS`] lists for `tool`.
///
/// A value of another JSON type than a string or an array of strings is
/// left to the tool, which reports it. An empty string names no path.
fn confine_arguments(tool: &str, arguments: &Value) -> Result<(), String> {
    let Some((_, entries)) = PATH_ARGUMENTS.iter().find(|(name, _)| *name == tool) else {
        return Ok(());
    };
    for (name, access) in entries.iter() {
        let values: Vec<&str> = match arguments.get(*name) {
            Some(Value::String(value)) => vec![value.as_str()],
            Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
            _ => continue,
        };
        for value in values {
            confine_value(name, *access, value)?;
        }
    }
    Ok(())
}

fn confine_value(name: &str, access: Access, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    let path = Path::new(value);
    match access {
        Access::Read => confine_read(name, path),
        Access::Write => confine_write(name, path),
        Access::RecipeRead => confine_read(name, &resolve_recipe_path(path)),
        Access::KeyedRead => {
            // Whichever way the tool splits the value, what it opens is
            // checked: the part after the first `=`, and the whole value
            // when that names a file.
            let keyed = value.split_once('=').map(|(_, keyed)| keyed);
            match keyed {
                Some(keyed) => {
                    if !keyed.is_empty() {
                        confine_read(name, Path::new(keyed))?;
                    }
                    if path.symlink_metadata().is_ok() {
                        confine_read(name, path)?;
                    }
                    Ok(())
                }
                None => confine_read(name, path),
            }
        }
        Access::NamedRead => {
            if path.symlink_metadata().is_ok() {
                confine_read(name, path)
            } else {
                Ok(())
            }
        }
    }
}

/// Refuse `path` unless it resolves, symlinks included, inside the
/// workspace root or a read root of this server. A relative path starts at
/// the server's current directory, where the tools open it.
fn confine_read(name: &str, path: &Path) -> Result<(), String> {
    let mut roots = vec![configured_workspace_root()?];
    roots.extend(server_scope().read_roots);
    for root in &roots {
        if resolves_inside(root, path).map_err(|error| format!("argument {name}: {error}"))? {
            return Ok(());
        }
    }
    Err(format!(
        "argument {name}: path is outside the workspace root and the read roots of this server: {}. The operator adds a read root with `eb-stack mcp --read-root DIR` or {READ_ROOTS_ENV}; a tool call cannot",
        path.display()
    ))
}

/// Refuse `path` unless it resolves, symlinks included, inside the
/// workspace root. A path that does not exist yet is judged by its deepest
/// existing ancestor.
fn confine_write(name: &str, path: &Path) -> Result<(), String> {
    let root = configured_workspace_root()?;
    if resolves_inside(&root, path).map_err(|error| format!("argument {name}: {error}"))? {
        return Ok(());
    }
    Err(format!(
        "argument {name}: path escapes the workspace root: {}. A tool call writes only inside the workspace root ({})",
        path.display(),
        root.display()
    ))
}

/// Refuse a lock whose `easyconfig_path` of any package resolves outside the
/// workspace root and the read roots. The SBOM opens each of those recipes,
/// and whoever wrote the lock chose the paths, so they get the check a path
/// argument gets, on the path [`crate::sbom::resolve_lock_easyconfig`] opens.
fn confine_lock_recipes(lock: &StackLock, lock_path: &Path) -> Result<(), String> {
    let lock_dir = match lock_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    for package in &lock.packages {
        if package.easyconfig_path.is_empty() {
            continue;
        }
        let recipe = crate::sbom::resolve_lock_easyconfig(lock_dir, &package.easyconfig_path);
        confine_read("lock", &recipe).map_err(|error| {
            format!(
                "{error} (easyconfig_path of {}/{} in the lock)",
                package.name, package.version
            )
        })?;
    }
    Ok(())
}

/// The output path argument `name`, or `default` under the workspace root
/// when the call leaves it out, so a default output never lands outside the
/// workspace, whatever the server's current directory is.
fn output_path(arguments: &Value, name: &str, default: &str) -> Result<PathBuf, String> {
    match optional_path(arguments, name) {
        Some(path) => Ok(path),
        None => Ok(configured_workspace_root()?.join(default)),
    }
}

/// Answer one JSON-RPC message under `scope` instead of the scope the
/// environment states. Several threads can each serve their own scope.
pub fn handle_message_scoped(scope: &ServerScope, message: &Value) -> Option<Value> {
    struct Restore(Option<ServerScope>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            ACTIVE_SCOPE.with(|active| *active.borrow_mut() = previous);
        }
    }
    let _restore = Restore(ACTIVE_SCOPE.with(|active| active.borrow_mut().replace(scope.clone())));
    handle_message(message)
}

/// Serve MCP over a line-delimited JSON-RPC stream until the reader ends.
pub fn run_server<R: BufRead, W: Write>(reader: R, mut writer: W) -> std::io::Result<()> {
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(message) => handle_message(&message),
            Err(error) => Some(json_rpc_error(
                Value::Null,
                -32700,
                format!("parse error: {error}"),
            )),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut writer, &response)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Answer one JSON-RPC message. `None` for a notification, which takes no reply.
pub fn handle_message(message: &Value) -> Option<Value> {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "notifications/initialized" | "notifications/cancelled" => None,
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "eb-stack", "version": env!("CARGO_PKG_VERSION")}
            }
        })),
        "ping" => Some(json!({"jsonrpc": "2.0", "id": id, "result": {}})),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {"tools": tool_catalog()}
        })),
        "tools/call" => {
            let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = call_tool_inside_roots(name, &arguments);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": match result {
                    Ok(value) => tool_success(value),
                    Err(error) => tool_error(error),
                }
            }))
        }
        _ if message.get("id").is_none() => None,
        _ => Some(json_rpc_error(
            id,
            -32601,
            format!("method not found: {method}"),
        )),
    }
}

fn tool_catalog() -> Vec<Value> {
    let mut tools = vec![
        tool_with_optional(
            "eb_package_inspect",
            "Parse a conda-forge, Spack, PyPI, CRAN, Cargo, LuaRocks, or Raku recipe into a canonical build manifest and planned CycloneDX SBOM.",
            &[("source", "string"), ("out_dir", "string")],
            &[
                ("format", "string"),
                ("toolchain", "string"),
                ("package_configs", "array"),
            ],
        ),
        tool_with_optional(
            "eb_package_plan",
            "Resolve package profiles with Resolvo and emit manifest, SBOM, profile locks, and EasyBuild recipes.",
            &[
                ("source", "string"),
                ("easyconfigs", "array"),
                ("stack_policy", "string"),
                ("out_dir", "string"),
            ],
            &[
                ("format", "string"),
                ("toolchain", "string"),
                ("package_configs", "array"),
                ("source_checksums", "array"),
                ("package_index", "string"),
                ("package_catalogs", "array"),
                ("package_sources", "array"),
                ("easybuild_sources", "array"),
                ("conda_sources", "array"),
                ("spack_sources", "array"),
                ("cargo_sources", "array"),
                ("emit_easyblock", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_package_bump",
            "Retarget an EasyBuild recipe and emit its canonical SBOM, Resolvo lock, and recipe bundle.",
            &[
                ("source", "string"),
                ("easyconfigs", "array"),
                ("out_dir", "string"),
            ],
            &[
                ("toolchain", "string"),
                ("version", "string"),
                ("source_checksum", "string"),
                ("latest", "boolean"),
                ("overrides", "array"),
                ("dependencies", "object"),
                ("hierarchy_fixture", "string"),
                ("stack_policy", "string"),
                ("package_configs", "array"),
                ("foreign", "array"),
                ("emit_easyblock", "boolean"),
                ("fetch_checksums", "boolean"),
                ("strict_patches", "boolean"),
                ("latest_secondary", "boolean"),
                ("drop_patch", "object"),
                ("no_companions", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_recipe_read",
            "Read one UTF-8 file inside the workspace root (EB_STACK_WORKSPACE, the directory given to eb-stack mcp --workspace, or the server's current directory). Rejects .., absolute paths outside that root, and symlinks whose target leaves the root.",
            &[("path", "string")],
            &[],
        ),
        tool_with_optional(
            "eb_recipe_list",
            "List one directory inside the workspace root without following symlinks. A symlink whose target leaves the root is reported with escapes set and is not opened.",
            &[("path", "string")],
            &[],
        ),
        tool_with_optional(
            "eb_recipe_edit",
            "Replace an exact literal string in a workspace file. old must be non-empty and different from new. When old matches more than once the file is left unchanged and the error lists the line and the list entry (component, extension or dependency name) of every match. within names one ('name', ...) entry so only matches inside it change; when two entries share the name, occurrence (1-based) picks one. Without within, occurrence picks the n-th match. Use replace_all only when the review asks for the change at every occurrence; the result's note says when one call changed several different entries. model_guard runs a post-edit gate for deterministic-then-model bump flows: deterministic fields are immutable and newly added top-level names must be valid EasyBuild parameters for the recipe easyblock.",
            &[("path", "string"), ("old", "string"), ("new", "string")],
            &[
                ("replace_all", "boolean"),
                ("within", "string"),
                ("occurrence", "integer"),
                ("model_guard", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_recipe_apply_suggestion",
            "Apply a review comment's code suggestion to the lines the comment is anchored on, the way GitHub's 'Commit suggestion' does: lines line_start..line_end (1-based; line_end defaults to line_start) are replaced by suggestion, and an empty or missing suggestion deletes them. Pass expect with the anchored lines as the review showed them: when earlier edits moved them, the unique place where they now are is used, and when they are not found nothing is written. line_start and line_end are the review's numbering: without expect, once the file has changed, the lines it had there when first seen are looked up instead. A suggestion that would leave the file invalid Python is not written. Use it for every suggestion block, including empty ones, before any other edit to those lines; then check the result against the rules (R1a) with eb_recipe_lint. model_guard runs a post-edit gate for deterministic-then-model bump flows: deterministic fields are immutable and newly added top-level names must be valid EasyBuild parameters for the recipe easyblock.",
            &[("path", "string"), ("line_start", "integer")],
            &[
                ("line_end", "integer"),
                ("suggestion", "string"),
                ("expect", "string"),
                ("model_guard", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_recipe_diff",
            "Show what changed in each recipe since this server first saw it (rebaseline does not reset this), hunk by hunk with the top-level parameters each hunk touches and whether it only changes comments. Call it last, before the final answer, and describe exactly these hunks: a change you describe must have a hunk, and a hunk you cannot justify from the review must be reverted. With review_items (as for eb_recipe_lint) each review comment is reported as answered or open: a comment with no matching hunk is either still to do or needs a reason in the final answer (no_change_needed).",
            &[("recipes", "array")],
            &[("review_items", "array_review_items"), ("no_change_needed", "array")],
        ),
        tool_with_optional(
            "eb_recipe_write",
            "Create or overwrite a UTF-8 file inside the workspace root. Parent directories must already exist. Rejects path and symlink escapes, and does not follow a symlink that leaves the workspace.",
            &[("path", "string"), ("content", "string")],
            &[],
        ),
        tool_with_optional(
            "eb_recipe_grep",
            "Search UTF-8 files inside the workspace root for a literal string (or a regular expression when regex is true). path is a file or directory inside the workspace (default the root). Returns path, line, and text per match. Use it to find every occurrence of a pattern a reviewer pointed at before editing.",
            &[("pattern", "string")],
            &[("path", "string"), ("regex", "boolean"), ("max_matches", "integer")],
        ),
        tool_with_optional(
            "eb_recipe_easyblock",
            "Print the easyblock class name EasyBuild derives for a software name, or the encoding table when charmap is true. Same result as `recipe easyblock`.",
            &[],
            &[("name", "string"), ("charmap", "boolean")],
        ),
        tool_with_optional(
            "eb_recipe_templates",
            "Emit template constants and derived-key rules, or the values name and version resolve. Same result as `recipe templates`.",
            &[],
            &[
                ("name", "string"),
                ("version", "string"),
                ("export", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_recipe_hierarchy",
            "Emit the known toolchain hierarchies as JSON. Same table as `recipe hierarchy`.",
            &[],
            &[("export", "boolean")],
        ),
        tool_with_optional(
            "eb_recipe_check",
            "Check a recipe the way `recipe check` does: strict parse, sources, maintainer, easyblock, packaging, and robot dependencies. A recipe that is not valid Python fails. easyconfigs must contain at least one path: a robot directory such as easybuild/easyconfigs. A .eb file there is accepted and stands for the easyconfigs directory it sits in.",
            &[("recipe", "string"), ("easyconfigs", "array_min1")],
            &[
                ("require_configopts", "array"),
                ("easyblocks", "array"),
                ("metadata_only", "boolean"),
                ("verify_sources", "boolean"),
                ("seeded_from", "string"),
                ("seeded_source_url", "string"),
                ("seeded_git", "string"),
                ("source_tree", "string"),
                ("strict", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_recipe_lint",
            "Report what upstream checks on an easyconfig, without rewriting it: E999 (not valid Python), the easyconfigs CI lint (F541, W605, W291), the eb --check-contrib pycodestyle codes (E501, E2xx), the easyconfigs test-suite checks, and review conventions (EB_FMT_PERCENT for '...' % x, EB_FMT_CONCAT for '...' + SHLIB_EXT, EB_SHLIB_HARDCODED, ...). clean is false while any error or any in-scope EB_FMT_* finding remains; a review fix is not done while clean is false. f'lib/%(name)s.{SHLIB_EXT}' is correct and not flagged. Scope: a finding with info: true is outside the review scope and does not count. review_lines (1-based lines the review comment is anchored to) are always in scope, and EB_SHLIB_HARDCODED on them counts too; with several recipes pass review_lines_by_recipe ({recipe: [lines]}) instead. EB_SHLIB_HARDCODED also counts on every line under review_scope \"file\" and on any line you edited. With base (the file before your edit) lines unchanged from base are out of scope unless review_scope is \"file\"; pass review_scope \"file\" when a PR-level comment asks for a style everywhere (\"use f-strings\"). Without base, only untouched '%%(...)s' % X entries are out of scope. Diff-mode errors (EB_SANITY_ENTRY_REMOVED, EB_EASYBLOCK_CHANGED, EB_FMT_TEMPLATE_REMOVED) compare against base, or else against the file as this server first saw it; rebaseline true resets that only when no diff-mode error is outstanding off the review lines. An error the file already had before your edits, on a line the review does not cover, is reported as info (pre-existing) and does not block clean. With review lines, EB_DIFF_OUTSIDE_REVIEW warns about a change far from every review line that is not the reviewed change repeated, and EB_DIFF_SOURCES_CHANGED (blocks clean) about sources, crates, patches or checksums changed when no comment is about them. EB_DEP_EMPTY_VERSION is an error: look the version up with eb_dep_versions. When eb is on PATH and the server was started with EB_STACK_ALLOW_BUILD=1, eb --check-contrib findings are merged. review_items lists every review comment ({id, recipe, line_start, line_end, suggestion, comment}; lines as the review showed them; suggestion null for a prose comment and \"\" for an empty suggestion): each one is reported as answered (a change touches its lines, its suggestion is in the file, or its lines are deleted) or open, and EB_REVIEW_ITEM_OPEN blocks clean while any is open. Put an id in no_change_needed when that comment needs no change (a question already answered, or the file already does it) and say why in the final answer.",
            &[("recipes", "array")],
            &[("base", "string"), ("review_lines", "array_int"), ("review_lines_by_recipe", "object_int_arrays"), ("review_scope", "string"), ("rebaseline", "boolean"), ("review_items", "array_review_items"), ("no_change_needed", "array")],
        ),
        tool_with_optional(
            "eb_recipe_review",
            "Show an easyconfig the way a maintainer's eb --review-pr does, before the pull request is opened. The framework selects the easyconfigs already in the repository for the same software (find_related_easyconfigs order: exact, major.minor, major, then any software version; within each, same versionsuffix and toolchain, then toolchain name, then no requirement) and diffs the file against them. This returns the unified diff against the closest sibling, the others it considered, and every differing line classed as expected (version, versionsuffix, toolchain version, checksums, source URLs embedding the version, dependency version bumps), structural (a parameter or dependency added or removed, changed configopts) or gratuitous (parameter order, whitespace or quoting, reworded description or homepage, comment-only changes). gratuitous lists each difference with the sibling's form to copy; minimal is true when none remain. No sibling is the normal result for a new package. Same result as `recipe review --json`; eb is not run. Pass easyconfigs_repo (a checkout) and/or easyconfigs (robot directories).",
            &[("recipes", "array")],
            &[("easyconfigs_repo", "string"), ("easyconfigs", "array")],
        ),
        tool_with_optional(
            "eb_dep_versions",
            "List the versions of a dependency that have an easyconfig in a local easyconfigs tree, for a toolchain (for example GCCcore-13.3.0, or system) and for other toolchains. easyconfigs are robot directories or .eb files to search (default: the workspace root). Use it instead of guessing a dependency version; if the tree has no easyconfig of it, the result says so, and the version should not be invented.",
            &[("name", "string")],
            &[("toolchain", "string"), ("easyconfigs", "array")],
        ),
        tool_with_optional(
            "eb_recipe_format",
            "Mechanically wrap EasyBuild E501 lines and report any residual lines. Without out, the recipe is rewritten in place. With dry_run true nothing is written and the formatted text is returned. out writes a copy instead: it must be a .eb path inside the workspace whose directory exists; in a review fix, leave out unset so no extra files appear.",
            &[("recipe", "string")],
            &[("out", "string"), ("dry_run", "boolean")],
        ),
        tool_with_optional(
            "eb_module_lint",
            "Check Python modules that ship with recipes, such as easyblocks (easybuild/easyblocks/<letter>/<name>.py), the way the easyblocks CI does: E999 (not valid Python), E501 at the max-line-length of the nearest [flake8] section (setup.cfg, tox.ini or .flake8; easyblocks use 120), W291/W293 trailing whitespace, W292/W391 end of file, EBM_RUN_CMD (run_cmd/run_cmd_qa, removed in EasyBuild 5), the EBM_OLD_SUPER warning, and two warnings on easyconfig values: EBM_CFG_OVERRIDE (self.cfg['key'] set to a fixed value without checking it is unset, which overwrites the easyconfig's value) and EBM_TEST_STEP_OWN_CMD (a test_step with its own command that ignores runtest). Warnings do not block clean; read them before calling a change done. When flake8 is on PATH its findings (F401 unused import, F821 undefined name, C4 comprehensions, ...) are merged. Do not use eb_recipe_lint on .py files: its rules are for easyconfigs. base is the module before your edits (default: the module as this server first saw it); an error already there on an unchanged line is info and does not block clean. clean true is necessary but not enough: an easyblock change is done only when eb_easyblock_dry_run shows the commands you intended.",
            &[("modules", "array_min1")],
            &[("base", "string"), ("flake8", "boolean")],
        ),
        tool_with_optional(
            "eb_easyblock_dry_run",
            "Runs only on a server started with EB_STACK_ALLOW_BUILD=1, because EasyBuild evaluates the recipe and imports the easyblock modules to print their commands; without the switch the call is refused. Run eb -x (extended dry run: nothing is downloaded or compiled) on a recipe with your easyblock modules passed through --include-easyblocks, and return the commands the easyblock generates, grouped by step (configure, build, test, install, ...), with the error lines. Use it after every easyblock edit to see the configure options, make targets and test command your code produces for each recipe and toolchain you were asked about; a recipe with toolchainopts such as openmp is a separate call. environment lists the build environment the dry run reports (what the toolchain and dependencies define, in the form the easyblock reads it); env_filter keeps only names containing that text. toolchain_options is the recipe's toolchainopts as written, and threaded_pairs lists the variables that have a threaded variant (an MT part in the name) with a different value; notes says when the recipe turns a threaded option on, since the plain and threaded variables are both defined either way. recipe and easyblocks are workspace paths; robot adds easyconfig directories searched before the robot paths EasyBuild is configured with (EASYBUILD_ROBOT_PATHS, a configuration file, or its built-in default, as eb --show-config reports them); try_amend takes name=value easyconfig overrides, except the parameters EasyBuild runs as commands or writes into the module file (preconfigopts, configopts, prebuildopts, buildopts, preinstallopts, installopts, postinstallcmds, pretestopts, testopts, runtest, sanity_check_commands, modluafooter, modtclfooter, exts_list, components), which are set in the recipe file. The full output is saved under .eb-stack/dry-run/ for eb_build_log. When the run fails, failure_kind is setup (EasyBuild never started because a module failed to load; errors has the module system's message), environment (the recipe's toolchain or dependencies cannot be set up here; no easyblock code ran) or easyblock (a Python error in a module), and warnings holds the WARNING lines EasyBuild printed about errors it ignored. next says what to do after a dry run on this server: build with eb_build_test when builds are on, since a dry run never links or runs the tests.",
            &[("recipe", "string"), ("easyblocks", "array_min1")],
            &[("robot", "array"), ("try_amend", "array"), ("timeout_s", "integer"), ("env_filter", "string")],
        ),
        tool_with_optional(
            "eb_build_log",
            "Read an EasyBuild log or eb output file in the workspace (for example the log an eb_easyblock_dry_run or eb_build_test call returned) by step. Returns the step list with line counts, the last tail lines (default 120) of the whole log or of one step (step: configure, build, test, install, sanitycheck, ...), optionally only lines containing grep, plus the commands and error lines in that part and the per-command output files EasyBuild named. Use it to read why a test or build step failed before changing code again.",
            &[("path", "string")],
            &[("step", "string"), ("grep", "string"), ("tail", "integer"), ("max_bytes", "integer")],
        ),
        tool_with_optional(
            "eb_build_test",
            &build_test_description(builds_allowed()),
            &[("recipe", "string"), ("easyblocks", "array_min1")],
            &[("robot", "array"), ("try_amend", "array"), ("timeout_s", "integer")],
        ),
        tool_with_optional(
            "eb_stack_solve",
            "Solve a jointly consistent EasyBuild stack lock with the same inputs as `stack solve`.",
            &[("easyconfigs", "array")],
            &[
                ("stack_policy", "string"),
                ("toolchain", "string"),
                ("root", "array"),
                ("roots_from_build_list", "array"),
                ("baseline_easyconfigs", "string"),
                ("baseline_toolchain_version", "string"),
                ("baseline_easystack", "array"),
                ("baseline_commits_from", "string"),
                ("filter_deps", "array"),
                ("baseline_also_toolchain", "array"),
                ("lock_out", "string"),
                ("sbom_out", "string"),
                ("build_list_out", "string"),
                ("build_list_excludes_baseline", "boolean"),
                ("jenkins_build_list_out", "string"),
                ("jenkins_flags_from", "array"),
                ("jenkins_gpu_systems", "array"),
                ("jenkins_roots_only", "boolean"),
                ("stack_diff_out", "string"),
                ("dot_out", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_sbom",
            "Emit CycloneDX from an existing stack lock, reading dependency edges and source checksums from the easyconfigs the lock names. With backport_list, also write the modules whose reach class justifies a backport.",
            &[("lock", "string")],
            &[
                ("out", "string"),
                ("backport_list", "string"),
                ("cve", "array"),
                ("osv_cache", "string"),
                ("reachability", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_order",
            "Order every pinned build a set of roots needs, and write the same order, easystack, build-list, and hash files as `stack order`. filter_deps drops dependencies the way --filter-deps does. installed is a module list or an Lmod tree; a module it names is left out of the order, and so are the dependencies that were installed with it.",
            &[("easyconfigs", "array"), ("root", "array")],
            &[
                ("out", "string"),
                ("oldest", "boolean"),
                ("easystack_out", "string"),
                ("build_list_out", "string"),
                ("hashes_out", "string"),
                ("filter_deps", "array"),
                ("installed", "array"),
            ],
        ),
        tool_with_optional(
            "eb_stack_easystack",
            "Write a stack lock or annotated Jenkins build list as the YAML `eb --easystack` reads, with the same per-file options and repository layout as `stack easystack`.",
            &[],
            &[
                ("lock", "string"),
                ("build_list", "array"),
                ("out", "string"),
                ("option", "array"),
                ("route", "string"),
                ("exclude_site_only", "boolean"),
                ("licensed", "array"),
                ("licensed_file", "string"),
                ("eessi_version", "string"),
                ("easybuild_version", "string"),
                ("generation", "string"),
                ("repository", "string"),
                ("out_dir", "string"),
            ],
        ),
        tool_with_optional(
            "eb_package_latest",
            "Report the newest stable upstream release of EasyBuild recipes, as `package latest` does: the backend comes from each recipe's source_urls, and every listed version is kept or dropped with its reason.",
            &[("source", "array")],
            &[("overrides", "array"), ("json", "boolean")],
        ),
        tool_with_optional(
            "eb_stack_gap",
            "Classify every package in site and older module trees against a target stack, as `stack gap` does: in-stack, excluded (site-only), filtered, open-layer, recipe, open-easyconfigs, or no-recipe (a bump). A path may be an Lmod directory or module -t avail / module spider -t text. installed repeats for a CPU tree and an accelerator tree. eessi_version keeps open software-layer easystacks of that version. Writes gap.tsv, one TSV per route, roots.txt, bump-sources.txt, and version-change.tsv (old versions moved to EESSI, gone, or site-only) under out_dir.",
            &[
                ("installed", "array"),
                ("easyconfigs", "array"),
                ("generation", "string"),
                ("out_dir", "string"),
            ],
            &[
                ("site", "array"),
                ("older", "array"),
                ("exclude_file", "string"),
                ("filter_deps", "string"),
                ("open_layer", "array"),
                ("open_easyconfigs", "array"),
                ("eessi_version", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_provided",
            "Fail when a build list names software a baseline already provides, as `stack provided` does. The comparison is the package name, ignoring version and toolchain. allow or `# keep: <ticket> <reason>` keeps a second version. A line also fails when its toolchain is not the foss-2026.1 hierarchy or GCCcore-15.2.0 below it, when it sets --hooks or --hook, when its name is only in family_lock, when a migration directive is malformed, when ledger is set and `# moved:` cites an unknown record id, or when require_route is true and an active non-licensed non-noarch non-kept line lacks `# blocker:`. licensed and licensed_file warn about group-restricted names. format is text, github, or json.",
            &[("build_list", "array_min1")],
            &[
                ("installed", "array"),
                ("baseline_lock", "string"),
                ("allow", "array"),
                ("family_lock", "array"),
                ("licensed", "array"),
                ("licensed_file", "string"),
                ("ledger", "string"),
                ("generation", "string"),
                ("require_route", "boolean"),
                ("json", "boolean"),
                ("format", "string"),
                ("strict", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_buildenv",
            "Name the toolchains of a build list that have no buildenv module, as `stack buildenv` does. Each toolchain a line builds with is installed (an installed listing has buildenv/default-<toolchain>), listed (a line builds it) or missing, with the easyconfig that adds it. strict fails while one is missing.",
            &[("build_list", "array_min1")],
            &[
                ("installed", "array"),
                ("json", "boolean"),
                ("strict", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_shadow",
            "Report site-layer recipes that shadow a module the EESSI base stack already provides, as `stack shadow` does. base is an Lmod tree or a module listing, loaded the same way `stack gap` loads installed. A recipe whose software version is already in that inventory is same; another version of a base name is different; a base name with no recorded version is unversioned. A name the base does not have is not reported. A shadow, or a recipe that does not parse, is a tool error.",
            &[("easyconfigs", "array_min1"), ("base", "array_min1")],
            &[("json", "boolean")],
        ),
        tool_with_optional(
            "eb_stack_batch",
            "Plan software-layer pull requests whose builds do not overlap, as `stack batch` does. Each batch directory gets the EESSI easystacks, a lock, a CycloneDX SBOM, reproduce.sh, batch.json and a pull-request body.",
            &[
                ("easyconfigs", "array"),
                ("installed", "string"),
                ("eessi_version", "string"),
                ("easybuild_version", "string"),
                ("generation", "string"),
                ("out_dir", "string"),
            ],
            &[
                ("root", "array"),
                ("roots_file", "string"),
                ("commit_tree", "array"),
                ("installed_modulerc", "array"),
                ("open_prs", "array"),
                ("open_repo", "string"),
                ("filter_deps", "string"),
                ("allow_versions", "array"),
                ("size", "integer"),
                ("easyconfigs_repo", "string"),
                ("generated_at", "string"),
                ("arch", "array"),
                ("unsupported", "string"),
                ("known_failures", "string"),
                ("oom_profile", "string"),
                ("oom_resources", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_capacity",
            "Report timestamped advisory scheduler capacity from a normalized snapshot, as stack capacity does. Partition, physical host target and literal AND features stay exact. Reports per-node resource fits without node names, queue-wait predictions, placement guarantees or admission changes. Missing partition/pending observations remain unknown.",
            &[("snapshot","string"),("partition","string"),("target","string"),("cpus","integer"),("memory_mib","integer")],
            &[("feature","array"),("gpus","integer"),("gpu_type","string"),("generated_at","string"),("max_age_seconds","integer"),("exclusive_node","boolean"),("max_slots_per_node","integer")],
        ),
        tool_with_optional(
            "eb_stack_shard",
            "Split one Jenkins build list into shards that can build at the same time, as `stack shard` does. Each line's closure is computed over easyconfigs minus the modules in installed lists and installed_modules_dir Lmod trees. Lines whose own easyconfig another line needs share a shard; any other module two or more shards need goes to prelude.list. Groups are packed into at most shards shards by weight (weights TSV, else default_weight). Writes prelude.list, shard-NN.list (input lines verbatim), plan.json, and schedule.json to out_dir. A line with --from-commit or --from-pr takes the easyconfig it names from that tree, and its dependencies from easyconfigs first and that tree second, as EasyBuild appends the fetched files to its robot path. Trees come from commit_tree (COMMIT=DIR), easyconfigs_repo (a git repository whose objects hold the commits, read in place), pr_tree (N=DIR), or commit_cache, a directory a missing tree is downloaded into from GitHub; a prelude module only such a tree provides keeps the line's source options. With materialize, also writes sources/v1/<commit>/ (the files the plan reads from each commit, with a SHA-256 manifest) and prelude.local.list and shard-NN.local.list, whose --from-commit lines read that directory through --robot-paths set to build_robot_path (the build host's robot paths, in EasyBuild's order) and then the directory; a line that cannot run that way is copied unchanged. A fetched line that still cannot be resolved, or an easyconfig that does not parse, is planned on its own and listed under warnings. Any other line that cannot be resolved is a tool error and nothing is written.",
            &[
                ("build_list", "string"),
                ("easyconfigs", "array_min1"),
                ("shards", "integer"),
                ("out_dir", "string"),
            ],
            &[
                ("commit_tree", "array"),
                ("pr_tree", "array"),
                ("commit_cache", "string"),
                ("easyconfigs_repo", "string"),
                ("materialize", "boolean"),
                ("build_robot_path", "array"),
                ("installed", "array"),
                ("installed_modules_dir", "array"),
                ("weights", "string"),
                ("default_weight", "integer"),
                ("filter_deps", "string"),
                ("generated_at", "string"),
                ("inode_quota", "integer"),
                ("inode_footprints", "string"),
                ("storage_policy", "string"),
                ("inode_margin", "integer"),
                ("inode_line_overhead", "integer"),
                ("lift_cpu_prerequisites", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_footprints",
            "Write footprints.json, the peak build-tree inode count per software name, as `stack footprints` does: the peak of build.inodes_peak over the records of each ledger, then each table line (Name<TAB>inodes; the larger when both name a package), then the built-in class table over a default of 60000. `stack shard` reads it through inode_footprints and `stack admit` takes a shard's inode_footprint from plan.json.",
            &[("out", "string")],
            &[
                ("ledger", "array"),
                ("table", "array"),
                ("generated_at", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_schedule",
            "Compare the fixed shards of a plan with workers that pull tasks, as `stack schedule` does. Reads plan.json and schedule.json from plan_dir, the directory `stack shard` wrote. static_makespan is the time of the fixed plan in the plan's weight unit: the CPU prerequisites and the prelude wave by wave, then the shards, at most max_concurrent_shards at once. pulled_makespan is the time when workers workers take tasks from the graph as they come free, under the plan's inode budget. lower_bound is the time no schedule on that many workers beats. The result also carries tasks, module_tasks, inodes_peak, inode_budget, milp_choices, solver, and slots: every task with its worker, start and end. text is the line the command prints (tasks= modules= workers= static= pulled= bound= milp_choices= solver=, with inodes_peak= and inode_budget= when the plan has a budget), or the report as one JSON line with json. cores adds filled: the run in which every worker is a node of that many cores that `stack fill` answers, with makespan_s in seconds, busy_core_seconds given to builds, held_core_seconds the nodes were held for, built, widest and starts; text then ends with cores= filled_s= built= busy_core_s= held_core_s= widest=. mem_mb is the memory of each node in MiB and profiles the file of scaling profiles `stack fill` reads; both need cores. With the default profiles a one-core build takes its weight in seconds, so filled_s compares with pulled_makespan. Writes nothing.",
            &[("plan_dir", "string"), ("workers", "integer")],
            &[
                ("json", "boolean"),
                ("cores", "integer"),
                ("mem_mb", "integer"),
                ("profiles", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_next",
            "Hand one worker its next task from a plan's task graph, as `stack next` does. plan_dir holds schedule.json from `stack shard`; the state is schedule-state.json in that directory, changed under schedule-state.lock. worker is 1 to 64 of letters, digits, '.', '_' and '-', starting with a letter or digit; workers is how many may hold a task at once. A worker calls this in a loop: the first call takes a task, each later call reports the task it ended with done (and seconds, the time the build took) or failed, and takes the next. done and failed do not go together, and seconds needs done. retry is a list of failed tasks to return to the ready set; a retry of a task that is done, held, open, or unknown is refused. stop reports and takes no task. status is start, wait, complete, stuck or stopped, and each is a result, not a tool error: start carries task (id, text with the eb arguments, modules, weight, inodes, needs), method (priority or milp), resumed when the worker already held the task, and line, `<id><TAB><eb arguments>`; wait means nothing can start yet, so ask again; complete means every task built; stuck means the tasks left all wait on a failed task, named in blocked. exit_code is the status the command exits with: 0, 75 for wait, 76 for complete, 77 for stuck. done, failed, running and tasks count the run. The task is the ready one with the heaviest chain of work behind it; when the plan's inode budget cannot hold the heaviest ready tasks together, a mixed-integer program picks the set that fits. lock_kind is auto (default), flock or posix: auto takes what every node sees, a flock and on GPFS a record lock as well; lock_wait is the seconds to wait for the lock (60; 0 waits without limit). now is the RFC 3339 hand-out time, absent for the clock. text is the status line the command writes to standard error, or the answer as one JSON line with json.",
            &[
                ("plan_dir", "string"),
                ("worker", "string"),
                ("workers", "integer"),
            ],
            &[
                ("done", "string"),
                ("seconds", "integer"),
                ("failed", "string"),
                ("retry", "array"),
                ("stop", "boolean"),
                ("lock_kind", "string"),
                ("lock_wait", "integer"),
                ("now", "string"),
                ("json", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_fill",
            "Fill one node with tasks from a plan's task graph, each at a core count, as `stack fill` does. plan_dir holds schedule.json from `stack shard`; the state is the schedule-state.json that `eb_stack_next` uses, changed under schedule-state.lock. worker is the node's name: 1 to 64 of letters, digits, '.', '_' and '-', starting with a letter or digit. cores is the core count of the node's allocation and is at least 1; mem_mb is its memory in MiB and seconds_left the time it has left, each absent for no limit. A node agent calls this in a loop: each call reports the tasks that ended since the last one and takes the tasks that fit what is free. done is a list of tasks the node built, each `ID` or `ID=SECONDS` with the time the build took; failed is a list of tasks it failed to build. retry is a list of failed tasks to return to the ready set; a retry of a task that is done, held, open, or unknown is refused. stop reports, renews the lease and takes no task. lease is the seconds from now after which the node's tasks count as lost and are handed out again; each call renews it, and absent is never. profiles is a JSON file of scaling profiles: reference_cores (1), seconds_per_weight (1.0), default, and software, a map from software name to a profile; a profile has parallel_fraction (0.8), min_cores (1), max_cores (0, no cap), mem_base_mb (2048) and mem_per_core_mb (1024). Absent, every task uses the default profile. A ready task is offered at the powers of two from min_cores up to the free cores; the profile gives the build time and the peak memory at each count, and a mixed-integer program picks at most one count per task so that the free cores, the free memory and the plan's inode budget hold. The tasks the node already holds keep their cores and memory. A task expected to take longer than seconds_left is not started. status is start, wait, complete, stuck or stopped, and each is a result, not a tool error: start carries start, a list of tasks with id, cores, mem_mb, seconds (the expected build time), text with the eb arguments, and cpu when set, with method (priority or milp) and lines, one `<id><TAB><cores><TAB><mem_mb><TAB><eb arguments>` per task; wait means nothing more fits now, so ask again; complete means every task built; stuck means no task runs and no task left can start, named in blocked; when the node is too small for every ready task, required gives the allocation that would do: a node of the size least (id, cores, mem_mb, seconds) starts that task, and one of the size most (cores, mem_mb, seconds) builds every task left that waits for no failed one. expired names the tasks whose lease ended and that are handed out again. exit_code is the status the command exits with: 0, 75 for wait, 76 for complete, 77 for stuck. done, failed, running and tasks count the run. lock_kind is auto (default), flock or posix: auto takes what every node sees, a flock and on GPFS a record lock as well; lock_wait is the seconds to wait for the lock (60; 0 waits without limit). now is the RFC 3339 time of the call, absent for the clock. text is the status line the command writes to standard error, or the answer as one JSON line with json.",
            &[
                ("plan_dir", "string"),
                ("worker", "string"),
                ("cores", "integer"),
            ],
            &[
                ("mem_mb", "integer"),
                ("seconds_left", "integer"),
                ("profiles", "string"),
                ("done", "array"),
                ("failed", "array"),
                ("retry", "array"),
                ("stop", "boolean"),
                ("lease", "integer"),
                ("lock_kind", "string"),
                ("lock_wait", "integer"),
                ("now", "string"),
                ("json", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_progress",
            "Report where each task of a plan's task graph stands, as `stack progress` does. Reads schedule.json and schedule-state.json from plan_dir, the directory `stack shard` wrote. tasks lists every task in graph order with id, status, worker, retries and seconds. status is done, running, failed, ready, waiting or blocked. ready is the readiness `stack next` uses, and blocked marks a task that needs a failed task, directly or through others. counts holds the number of tasks of each status, and total is the number of tasks. lines are the tab-separated task lines the command prints. text is the count line the command writes to standard error, or the report as one JSON line with json. A state file of another schedule.json is a tool error. Takes no task and writes nothing.",
            &[("plan_dir", "string")],
            &[("json", "boolean")],
        ),
        tool_with_optional(
            "eb_stack_admit",
            "Decide whether one build job fits under the scratch inode quota, as `stack admit` does. quota_json is required and is a file with inodes_available, or inodes_soft and inodes_used; `-` is not read as standard input. The job is admitted when the available inodes minus the reservations of the jobs in live_jobs cover footprint plus margin (100000); on admit its reservation <job>.json is written under reservations. A reservation of a job not in live_jobs is not counted, and its file is removed only with drop_stale; the job's own earlier reservation is never counted. The reservations directory must belong to the account that runs the tool and be writable by no one else, unless shared_reservations is true; a reservation that is a symbolic link is an error. A lock that stays held for lock_timeout_s seconds (300; 0 waits without limit) refuses the job. A refusal is a result with admitted false, not a tool error. The tool runs no program: quota_gpfs, quota_user, and mmlsquota (the CLI's mmlsquota read), live_jobs_user, live_jobs_skip, and squeue (the CLI's squeue read), and the removed quota_cmd and live_jobs_cmd are each a tool error: pass quota_json and live_jobs.",
            &[
                ("footprint", "integer"),
                ("job", "string"),
                ("reservations", "string"),
            ],
            &[
                ("quota_json", "string"),
                ("quota_gpfs", "string"),
                ("quota_user", "string"),
                ("mmlsquota", "string"),
                ("quota_cmd", "string"),
                ("lock", "string"),
                ("lock_kind", "string"),
                ("lock_timeout_s", "integer"),
                ("unknown_reserve", "integer"),
                ("drop_stale", "boolean"),
                ("shared_reservations", "boolean"),
                ("margin", "integer"),
                ("live_jobs", "array"),
                ("live_jobs_user", "string"),
                ("live_jobs_skip", "array"),
                ("squeue", "string"),
                ("live_jobs_cmd", "string"),
                ("ts", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_arch",
            "Refuse a plan an architecture cannot build, as `stack arch` does. Every easyconfig named in the plan is parsed per architecture, so an ARCH-conditional parse failure is reported before a build. An entry in the unsupported list fails the plan when the easystack names it or a dependency closes over it. With installed, an entry that architecture has never installed, and that is not in additional_arch, is flagged. With probe_sources, source_urls and sources are resolved on each arch family (x86_64, aarch64, and riscv64 when arch is absent) and probed by HEAD with ranged GET fallback. A source no probed family can fetch is unreachable; one another probed family can fetch is arch-missing. Two arch values compare only that pair.",
            &[("easystack", "array_min1")],
            &[
                ("arch", "array"),
                ("easyconfigs", "array"),
                ("installed", "array"),
                ("additional_arch", "array"),
                ("unsupported", "string"),
                ("probe_sources", "boolean"),
                ("probe_retries", "integer"),
                ("probe_timeout_s", "integer"),
            ],
        ),
        tool_with_optional(
            "eb_stack_files",
            "Find the patch and source files an easystack's easyconfigs need, as `stack files` does. Patches of the recipe, its extensions and its components, sources no URL downloads, and patches named only in checksums are looked up beside the easyconfig and under <letter>/<name>/ on the robot path; a from-commit pin's tree comes from commit_tree or easyconfigs_repo. A patch or easyconfig found nowhere fails the call with one line per file; a source with no download URL is returned under no_url.",
            &[("easystack", "array_min1")],
            &[
                ("easyconfigs", "array"),
                ("commit_tree", "array"),
                ("easyconfigs_repo", "string"),
                ("sourcepath", "array"),
                ("path_map", "array"),
            ],
        ),
        tool_with_optional(
            "eb_stack_generation",
            "Refuse easystack entries outside their EESSI version's toolchain generations, easystacks for two EESSI versions in one pull request, and a second version of a software in one generation, as `stack generation` does. Pass easystack files or pr JSON in the pr-overlap shape; with pr only the added lines are checked. deployed easystacks count as already in the stack. allow_versions takes NAME or NAME@GENERATION. Any finding is a tool error.",
            &[],
            &[
                ("easystack", "array"),
                ("pr", "array"),
                ("eessi_version", "string"),
                ("deployed", "array"),
                ("allow_versions", "array"),
                ("generations", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_cuda_cc",
            "Validate CUDA compute-capability requests in CUDA-dependent easyconfigs of an easystack closure, as `stack cuda-cc` does: compare cuda_compute_capabilities against CUDA support, EESSI accelerator targets, and known easyblock map limits.",
            &[("easystack", "array_min1"), ("easyconfigs", "array_min1")],
            &[
                ("target", "array"),
                ("cuda_table", "string"),
                ("accelerator_targets", "string"),
                ("easyblock_map", "string"),
            ],
        ),
        tool_with_optional(
            "eb_stack_known_failures",
            "Warn about known per-architecture failures a plan includes or depends on, as `stack known-failures` does. Each warning names the easyconfig, the architectures, the symptom, the established easyconfig remedy as text, and the EESSI hook that applies it. A pin or easyconfig that already carries the fix is reported as remedied. Warnings are not a tool error, except with strict: true, when a remaining warning returns a tool error whose text lists the warnings.",
            &[("easystack", "array_min1")],
            &[
                ("arch", "array"),
                ("easyconfigs", "array"),
                ("installed", "string"),
                ("known_failures", "string"),
                ("eessi_version", "string"),
                ("easybuild_version", "string"),
                ("strict", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_oom",
            "Warn about plan entries likely to run out of memory in an EESSI bot job, as `stack oom` does. Each build's peak comes from the build memory table at the parallel level the job gives it, after the EESSI PARALLELISM_LIMITS and the easyconfig's maxparallel. An estimate that reaches the job's memory is a warning with remedies as text. A divide_by_factor that is not an integer is also a warning: Python's // returns a float (16 // 2.5 is 6.0). hooks is an eb_hooks.py whose PARALLELISM_LIMITS replace the table's hook rows; a statement such as msg+ \"...\" that drops its sum is returned in hook_warnings. node is CORES:MEMORY_MIB or CORES:MEMORY_MIB:TARGET and prints the hook parallelism beside limit_by_memory; for a package with an mib_per_job in job_memory (the CLI's --job-memory or --mib-per-job) it also prints the memory cap min(current, memory // mib_per_job), where 0 means not one job fits. parallel and max_parallel are EasyBuild's --parallel and --max-parallel for the job; the hook applies its op to the node's cores, not to either, and keeps the result only when it is lower. Pass easystack, node, or hooks. A warning is not an error.",
            &[],
            &[
                ("easystack", "array"),
                ("arch", "array"),
                ("easyconfigs", "array"),
                ("installed", "string"),
                ("profile", "string"),
                ("resources", "string"),
                ("node", "array"),
                ("job_memory", "string"),
                ("hooks", "string"),
                ("parallel", "integer"),
                ("max_parallel", "integer"),
            ],
        ),
        tool_with_optional(
            "eb_stack_bot_classify",
            "Say what each EESSI bot job's FAILURE was, as `stack bot-classify` does: real-failure (a build or check failed; the sub_class is the campaign build-finding class from the job output, unknown without it), error-only (ERROR: lines, but No missing installations and a tarball with contents), empty-tarball (nothing was built), infra (bot config, merge, scheduler, container, network, missing job output), success, or unclassified for a human. files are saved bot comments, _bot_job<id>.result files, or slurm-<id>.out job output; files naming the same job id are one job.",
            &[("files", "array_min1")],
            &[],
        ),
        tool_with_optional(
            "eb_stack_sections",
            "Regroup a Jenkins build list under the section headers of a previous list, as `stack sections` does.",
            &[("list", "string"), ("from", "string"), ("out", "string")],
            &[("unfiled", "string")],
        ),
        tool_with_optional(
            "eb_stack_from_commit",
            "Report from-commit and include-easyblocks-from-commit pins already contained in an EasyBuild release, as `stack from-commit` does. easybuild_version overrides eb-X.Y.Z in the easystack file name. A released pin sets blob to same or differs. rewrite drops the released pins whose file is the same, in place, and keeps the ones that differ.",
            &[("easystack", "array")],
            &[
                ("easyconfigs_repo", "string"),
                ("easyblocks_repo", "string"),
                ("easybuild_version", "string"),
                ("json", "boolean"),
                ("rewrite", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_stack_inventory",
            "Scan installed Lmod modulefiles for one build shard and write a canonical, world-readable (0644), optionally Ed25519-signed shard inventory under `<out_dir>/shards/<target>/<shard>.json`, matching `eb-stack stack inventory` and the static Zig `eb-where emit` binary byte-for-byte.",
            &[
                ("target", "string"),
                ("shard", "string"),
                ("modules_dir", "array_min1"),
                ("out_dir", "string"),
            ],
            &[
                ("scope", "string"),
                ("tree", "string"),
                ("only_list", "string"),
                ("key", "string"),
                ("generated_at", "string"),
                ("producer", "string"),
                ("json", "boolean"),
                ("no_zig", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_where",
            "Answer which build targets and node types have a module installed by reading signed shard inventories from a shared world-readable inventory directory (`inventory_dir`), as `eb-stack where` does. Supports module queries (`MODULE` or `MODULE/VERSION`, `.modulerc.lua` aliases, glob wildcards, `noarch` expansion), target listing (`targets: true`), and cryptographic Ed25519 verification (`verify: true`).",
            &[("inventory_dir", "string")],
            &[
                ("query", "string"),
                ("public_key", "string"),
                ("require_signature", "boolean"),
                ("target", "array"),
                ("targets_map", "string"),
                ("exact", "boolean"),
                ("contains", "boolean"),
                ("verbose", "boolean"),
                ("max_age_hours", "integer"),
                ("verify", "boolean"),
                ("targets", "boolean"),
                ("json", "boolean"),
                ("tsv", "boolean"),
                ("no_zig", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_component_reach",
            "List every easyconfig in one toolchain generation that carries a component, directly or as a bundle component, extension, Cargo crate, or Python wheel, and return the reverse-dependency closure. Pass component plus version, a purl, or a cve id resolved through OSV. easystack_url entries must be https. bindings are eb-local consumers --json files; each adds observed, action, and action_reason to the closure rows of its module, plus action_counts and observed_only. The result is the same document component-reach writes.",
            &[("generation", "string"), ("easyconfigs", "array_min1")],
            &[
                ("component", "string"),
                ("version", "string"),
                ("purl", "string"),
                ("cve", "string"),
                ("installed", "string"),
                ("easystack", "array"),
                ("easystack_url", "array"),
                ("compat_layer", "string"),
                ("filter_deps", "array"),
                ("bindings", "array"),
                ("generated_at", "string"),
                ("out_dir", "string"),
                ("osv_cache", "string"),
            ],
        ),
        tool_with_optional(
            "eb_target_list",
            "Resolve and list the build targets of the target configuration files this server was started with (eb-stack mcp --config FILE, or EB_STACK_MCP_TARGET_CONFIGS). Omit configs; a path in it that is not one of those files is an error.",
            &[],
            &[("configs", "array")],
        ),
        tool_with_optional(
            "eb_target_doctor",
            "Check target transport, executor, runtime, and EasyBuild command layers of one target from the target configuration files this server was started with. Omit configs; a path in it that is not one of those files is an error.",
            &[("target", "string")],
            &[("configs", "array")],
        ),
        tool_with_optional(
            "eb_campaign_run",
            "Start or resume a persisted build campaign on a named target of the target configuration files this server was started with (omit configs; a path in it that is not one of those files is an error). Runs only on a server started with EB_STACK_ALLOW_BUILD=1; without it the call is refused before anything is read or written. bundle and state are paths inside the workspace root. A bundle whose package.plan.json has a verification command is refused before anything builds unless the command's program is a bare name that the operator listed in EB_STACK_MCP_VERIFY_PROGRAMS (comma-separated) when starting the server; with that variable unset no verification program runs.",
            &[
                ("bundle", "string"),
                ("target", "string"),
                ("state", "string"),
            ],
            &[("configs", "array")],
        ),
        tool(
            "eb_campaign_status",
            "Read persisted campaign findings and claim ladder.",
            &[("state", "string")],
        ),
        tool(
            "eb_campaign_finding_claim",
            "Claim one open campaign finding for a worker.",
            &[("state", "string"), ("id", "string"), ("owner", "string")],
        ),
        tool_with_optional(
            "eb_campaign_finding_resolve",
            "Resolve an owned campaign finding with durable action and evidence.",
            &[
                ("state", "string"),
                ("id", "string"),
                ("owner", "string"),
                ("action", "string"),
                ("evidence", "string"),
            ],
            &[("changes", "array")],
        ),
        tool_with_optional(
            "eb_pr_overlap",
            "Close open pull requests and report shared modules, using the same writer as `eb-stack pr-overlap`. kind software-layer reads easystack additions against an installed list. kind easyconfigs reads changed .eb files and closes them over the base tree, including modules shared with other open pull requests. merge_order writes a merge order. impact names, for each given pull request, the others whose build set shrinks or whose depends-on edge from it resolves. open reads open easyconfigs pull requests from owner/name over HTTPS and needs kind easyconfigs. base_ref is the git ref for their base text. bot_build_set closes every head entry of each changed easystack. arch_installed is ARCH=FILE, repeatable, and implies bot_build_set.",
            &[("easyconfigs", "array")],
            &[
                ("pr", "array"),
                ("kind", "string"),
                ("commit_tree", "array"),
                ("installed", "string"),
                ("eessi_version", "string"),
                ("installed_label", "string"),
                ("exclude_path", "array"),
                ("include_path", "array"),
                ("filter_deps", "array"),
                ("installed_modulerc", "array"),
                ("easyblocks", "array"),
                ("easyblocks_commit", "array"),
                ("generated_at", "string"),
                ("merge_order", "boolean"),
                ("merged", "array_int"),
                ("impact", "array_int"),
                ("repo_url", "string"),
                ("out_dir", "string"),
                ("open", "string"),
                ("base_ref", "string"),
                ("bot_build_set", "boolean"),
                ("arch_installed", "array"),
            ],
        ),
        tool_with_optional(
            "eb_rebuild_set",
            "Classify the installed reverse dependents of easyconfigs patched in place. With findings, also write a backport list and fix-cost.json, fix-cost.tsv, and fix-cost.md: per finding, the cost of a version bump and of an in-place patch, a recommended route, and the fraction of the stack each strategy rebuilds. reachability is a site file of name-to-class lines and requires findings. bindings are eb-local consumers --json files; each adds observed, action, and action_reason to the rows of its module, plus action_counts and observed_only, and the result carries action_counts and the observed_only count.",
            &[
                ("changed", "array"),
                ("easystack", "array"),
                ("easyconfigs", "array"),
                ("installed", "string"),
            ],
            &[
                ("commit_tree", "array"),
                ("findings", "string"),
                ("reachability", "string"),
                ("installed_label", "string"),
                ("filter_deps", "array"),
                ("installed_modulerc", "array"),
                ("easyblocks", "array"),
                ("easyblocks_commit", "array"),
                ("generated_at", "string"),
                ("prefix", "string"),
                ("check_static", "boolean"),
                ("bindings", "array"),
                ("out_dir", "string"),
            ],
        ),
        tool_with_optional(
            "eb_easyblock_reach",
            "Report easyconfigs and installed modules reached by an easyblock or framework change.",
            &[("easyconfigs", "array")],
            &[
                ("easyblocks", "array"),
                ("framework", "array"),
                ("file", "array"),
                ("range", "string"),
                ("pr", "integer"),
                ("remote", "string"),
                ("base", "string"),
                ("repo", "string"),
                ("installed", "string"),
                ("reverse", "boolean"),
                ("generated_at", "string"),
                ("out_dir", "string"),
            ],
        ),
        tool_with_optional(
            "eb_repro_summary",
            "Summarize reproduction case scores and, with ratchet, check them against the committed allowance counts. Same scoreboard as `repro summary`.",
            &[("scores", "string")],
            &[("ratchet", "string"), ("json", "boolean")],
        ),
        tool_with_optional(
            "eb_ledger_append",
            "Append one record to a per-stack ledger as a canonical JSON line and to its tile log, and, with key and head_out, sign the new head and the tile log's checkpoint. Same writer as `ledger append`.",
            &[("log", "string"), ("record", "string")],
            &[
                ("expect_head", "string"),
                ("key", "string"),
                ("head_out", "string"),
                ("tiles", "string"),
                ("origin", "string"),
            ],
        ),
        tool_with_optional(
            "eb_ledger_head",
            "Sign a ledger's current head and its tile log's C2SP checkpoint with an Ed25519 key kept outside the log's directory. Same as `ledger head`.",
            &[("log", "string"), ("key", "string"), ("out", "string")],
            &[("ts", "string"), ("tiles", "string"), ("origin", "string")],
        ),
        tool_with_optional(
            "eb_ledger_tiles",
            "Write the tile log beside a ledger or bring it up to date; a tile log that disagrees with the ledger is moved aside and rebuilt. Same as `ledger tiles`.",
            &[("log", "string")],
            &[("tiles", "string")],
        ),
        tool_with_optional(
            "eb_ledger_find",
            "Find ledger records carrying every field=value key through the tile log's sidecars, each proven in the signed checkpoint. Same as `ledger find`.",
            &[("log", "string"), ("public_key", "string"), ("keys", "array_min1")],
            &[("tiles", "string"), ("origin", "string"), ("json", "boolean")],
        ),
        tool_with_optional(
            "eb_ledger_show",
            "List ledger records newest first, optionally for one module or software name. With provider (a full module name), return instead the chain of records that decide where that module is up to the time at, on target, and the provider the chain ends in. Same output as `ledger show`.",
            &[("log", "string")],
            &[
                ("package", "string"),
                ("provider", "string"),
                ("target", "string"),
                ("at", "string"),
                ("json", "boolean"),
            ],
        ),
        #[cfg(unix)]
        tool_with_optional(
            "eb_ledger_sign_evidence",
            "Sign a test receipt or a complete signed head with a disposable workspace key. Requires operator opt-in. Same checks as `ledger sign-evidence`.",
            &[
                ("origin", "string"),
                ("tree", "string"),
                ("public_key", "string"),
                ("signature", "string"),
                ("key", "string"),
            ],
            &[
                ("receipt", "string"),
                ("head", "string"),
                ("log", "string"),
                ("ledger_key", "string"),
                ("openssl", "string"),
            ],
        ),
        #[cfg(unix)]
        tool_with_optional(
            "eb_ledger_verify_evidence",
            "Verify detached ML-DSA-65 evidence for a receipt or a complete signed head against a site, tree and public key. Same checks as `ledger verify-evidence`.",
            &[
                ("origin", "string"),
                ("tree", "string"),
                ("public_key", "string"),
                ("signature", "string"),
            ],
            &[
                ("receipt", "string"),
                ("head", "string"),
                ("log", "string"),
                ("ledger_key", "string"),
                ("openssl", "string"),
            ],
        ),
        tool_with_optional(
            "eb_ledger_verify",
            "Check that a ledger record is in a signed head (record and head), or that one signed head extends another (from and to), and that the tile log extends the head with the same lines. With links, fail when a link does not name an earlier record of the same module and target. Same checks as `ledger verify`.",
            &[("log", "string"), ("public_key", "string")],
            &[
                ("record", "integer"),
                ("head", "string"),
                ("from", "string"),
                ("to", "string"),
                ("tiles", "string"),
                ("origin", "string"),
                ("links", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_ledger_prove",
            "Export a standalone RFC 9162 inclusion proof packet for one ledger record against a signed head. Same packet as `ledger prove`.",
            &[("log", "string"), ("record", "integer"), ("head", "string")],
            &[("public_key", "string"), ("out", "string")],
        ),
        tool_with_optional(
            "eb_ledger_backfill",
            "Append one finding record per observation of an observed-history manifest pinned by its SHA-256, each at most once, and prove each is in the signed head. Every path is absolute. Same as `ledger backfill`.",
            &[
                ("log", "string"),
                ("key", "string"),
                ("head", "string"),
                ("public_key", "string"),
                ("manifest", "string"),
                ("manifest_sha256", "string"),
            ],
            &[("origin","string")],
        ),
        tool_with_optional(
            "eb_ledger_anchor",
            "Sign today's ledger head and publish it once as <anchors>/<YYYY-MM-DD>.head.json after proving it binds to the log and extends the latest anchor; an existing anchor is never replaced. Same as `ledger anchor`.",
            &[
                ("log", "string"),
                ("key", "string"),
                ("public_key", "string"),
                ("anchors", "string"),
            ],
            &[("origin","string")],
        ),
        tool(
            "eb_ledger_verify_anchors",
            "Prove that every daily anchor extends the one before it and that the latest binds to the ledger. Same as `ledger verify-anchors`.",
            &[
                ("log", "string"),
                ("public_key", "string"),
                ("anchors", "string"),
            ],
        ),
        tool(
            "eb_ledger_project",
            "Write index.json, index.md and per-package JSON and Markdown history from a ledger whose signed head covers every record. Same as `ledger project`.",
            &[
                ("log", "string"),
                ("head", "string"),
                ("public_key", "string"),
                ("out", "string"),
            ],
        ),
        tool_with_optional(
            "eb_ledger_ingest_bot",
            "Ingest an EESSI bot build tarball or unpacked directory into the software ledger, appending one canonical `install` record per module. Same as `ledger ingest-bot`.",
            &[
                ("log", "string"),
                ("tarball", "string"),
                ("stack", "string"),
            ],
            &[
                ("meta", "string"),
                ("target", "string"),
                ("actor", "string"),
                ("prefix", "string"),
                ("route", "string"),
                ("reason", "string"),
                ("ts", "string"),
                ("expect_head", "string"),
                ("key", "string"),
                ("head_out", "string"),
                ("tiles", "string"),
                ("origin", "string"),
                ("json", "boolean"),
            ],
        ),
        tool_with_optional(
            "eb_ledger_ingest_closure",
            "Record a closure archive in the software ledger from the receipt `eb-local closure export --json` printed, sign the new head, and write the record's inclusion proof beside the archive. Same as `ledger ingest-closure`.",
            &[
                ("log", "string"),
                ("export", "string"),
                ("module", "string"),
                ("stack", "string"),
                ("target", "string"),
                ("actor", "string"),
                ("location", "string"),
                ("key", "string"),
                ("head_out", "string"),
            ],
            &[
                ("expect_head", "string"),
                ("public_key", "string"),
                ("proof_out", "string"),
                ("tiles", "string"),
                ("origin", "string"),
            ],
        ),
        tool_with_optional(
            "eb_ledger_move",
            "Record a module migration from a site GPFS tree to a CVMFS repository, verifying referenced record ids and optionally appending the source `retire` record first. Same as `ledger move`.",
            &[
                ("log", "string"),
                ("stack", "string"),
                ("target", "string"),
                ("module", "string"),
                ("actor", "string"),
                ("location", "string"),
            ],
            &[
                ("from_location", "string"),
                ("moved_from", "string"),
                ("moved_to", "string"),
                ("reason", "string"),
                ("route", "string"),
                ("ts", "string"),
                ("expect_head", "string"),
                ("key", "string"),
                ("head_out", "string"),
                ("tiles", "string"),
                ("origin", "string"),
                ("json", "boolean"),
            ],
        ),
    ];
    if let Some(easystack) = tools
        .iter_mut()
        .find(|tool| tool["name"] == "eb_stack_easystack")
    {
        easystack["inputSchema"]["anyOf"] = json!([
            {"required": ["lock"]},
            {"required": ["build_list"]}
        ]);
    }
    if let Some(lint) = tools
        .iter_mut()
        .find(|tool| tool["name"] == "eb_recipe_lint")
    {
        // The handler accepts `recipes` or a single `recipe`. A flat required
        // list cannot say that, and marking only `recipes` required rejects a
        // call the handler runs.
        lint["inputSchema"]["properties"]["recipe"] = json!({"type": "string"});
        lint["inputSchema"]["required"] = json!([]);
        lint["inputSchema"]["anyOf"] = json!([
            {"required": ["recipes"]},
            {"required": ["recipe"]}
        ]);
    }
    // Every package tool needs a toolchain. `toolchain` is the spelling the
    // schema lists; the retired split fields still satisfy the handler, so a
    // flat required list would reject a call it runs.
    for (name, split) in [
        ("eb_package_inspect", json!(["toolchain_version"])),
        ("eb_package_plan", json!(["toolchain_version"])),
        (
            "eb_package_bump",
            json!(["toolchain_name", "toolchain_version"]),
        ),
    ] {
        if let Some(tool) = tools.iter_mut().find(|tool| tool["name"] == name) {
            tool["inputSchema"]["anyOf"] = json!([
                {"required": ["toolchain"]},
                {"required": split}
            ]);
        }
    }
    tools
}

fn tool(name: &str, description: &str, required: &[(&str, &str)]) -> Value {
    tool_with_optional(name, description, required, &[])
}

fn tool_with_optional(
    name: &str,
    description: &str,
    required: &[(&str, &str)],
    optional: &[(&str, &str)],
) -> Value {
    let properties = required
        .iter()
        .chain(optional.iter())
        .map(|(name, kind)| {
            let schema = match *kind {
                "array" => json!({"type": "array", "items": {"type": "string"}}),
                "array_min1" => {
                    json!({"type": "array", "items": {"type": "string"}, "minItems": 1})
                }
                "array_int" => json!({"type": "array", "items": {"type": "integer", "minimum": 1}}),
                "object" => json!({"type": "object", "additionalProperties": {"type": "string"}}),
                "object_int_arrays" => json!({"type": "object", "additionalProperties": {"type": "array", "items": {"type": "integer", "minimum": 1}}}),
                "array_review_items" => json!({"type": "array", "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "recipe": {"type": "string"},
                        "line_start": {"type": "integer", "minimum": 1},
                        "line_end": {"type": "integer", "minimum": 1},
                        "suggestion": {"type": ["string", "null"]},
                        "comment": {"type": "string"}
                    },
                    "required": ["line_start"]
                }}),
                other => json!({"type": other}),
            };
            ((*name).to_string(), schema)
        })
        .collect::<serde_json::Map<_, _>>();
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            "additionalProperties": true
        }
    })
}

/// Result key that lists the symbolic links a tool call did not follow.
const LINKS_NOT_FOLLOWED: &str = "links_not_followed";

/// Run a tool with the tree walks of this thread held to the workspace root
/// and the read roots. A path argument is checked before the tool runs; a
/// symbolic link below a directory argument is checked when a walk meets it
/// ([`crate::workspace_fs::link_stays_in_roots`]). A link that leaves the
/// roots is not followed, and the result says so: `links_not_followed` in a
/// result, the same lines after the message of an error.
fn call_tool_inside_roots(name: &str, arguments: &Value) -> Result<Value, String> {
    let mut roots: Vec<PathBuf> = configured_workspace_root().into_iter().collect();
    roots.extend(server_scope().read_roots);
    let guard = crate::workspace_fs::TreeLinkGuard::enter(&roots);
    let result = call_tool(name, arguments);
    let refused = guard.refused();
    if refused.is_empty() {
        return result;
    }
    match result {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                object.insert(LINKS_NOT_FOLLOWED.to_string(), json!(refused));
            }
            Ok(value)
        }
        Err(error) => Err(format!(
            "{error}\nnot followed: {}",
            refused.join("\nnot followed: ")
        )),
    }
}

fn call_tool(name: &str, arguments: &Value) -> Result<Value, String> {
    // Required toolchain fields are schema, not a path. A call that names
    // `/nope.yaml` still reports a missing or conflicting toolchain before
    // the path check, and the path is still refused once the schema holds.
    match name {
        "eb_package_inspect" | "eb_package_plan" => {
            toolchain(arguments)?;
        }
        "eb_package_bump" => {
            resolve_mcp_toolchain(arguments, false)?;
        }
        _ => {}
    }
    confine_arguments(name, arguments)?;
    match name {
        "eb_package_inspect" => package_inspect(arguments),
        "eb_package_plan" => package_plan(arguments),
        "eb_package_bump" => package_bump(arguments),
        "eb_recipe_read" => recipe_read(arguments),
        "eb_recipe_list" => recipe_list(arguments),
        "eb_recipe_edit" => recipe_edit(arguments),
        "eb_recipe_apply_suggestion" => recipe_apply_suggestion(arguments),
        "eb_recipe_diff" => recipe_diff(arguments),
        "eb_recipe_write" => recipe_write(arguments),
        "eb_recipe_check" => recipe_check(arguments),
        "eb_recipe_grep" => recipe_grep(arguments),
        "eb_recipe_easyblock" => recipe_easyblock_tool(arguments),
        "eb_recipe_templates" => recipe_templates_tool(arguments),
        "eb_recipe_hierarchy" => recipe_hierarchy_tool(arguments),
        "eb_dep_versions" => dep_versions_tool(arguments),
        "eb_recipe_lint" => recipe_lint(arguments),
        "eb_recipe_review" => recipe_review_tool(arguments),
        "eb_recipe_format" => recipe_format(arguments),
        "eb_module_lint" => module_lint(arguments),
        "eb_easyblock_dry_run" => easyblock_dry_run(arguments),
        "eb_build_log" => build_log(arguments),
        "eb_build_test" => build_test(arguments),
        "eb_stack_solve" => stack_solve(arguments),
        "eb_stack_sbom" => stack_sbom(arguments),
        "eb_stack_order" => stack_order_tool(arguments),
        "eb_stack_easystack" => stack_easystack_tool(arguments),
        "eb_stack_sections" => stack_sections_tool(arguments),
        "eb_stack_from_commit" => stack_from_commit_tool(arguments),
        "eb_package_latest" => package_latest_tool(arguments),
        "eb_stack_gap" => stack_gap_tool(arguments),
        "eb_stack_provided" => stack_provided_tool(arguments),
        "eb_stack_buildenv" => stack_buildenv_tool(arguments),
        "eb_stack_shadow" => stack_shadow_tool(arguments),
        "eb_stack_batch" => stack_batch_tool(arguments),
        "eb_stack_shard" => stack_shard_tool(arguments),
        "eb_stack_capacity" => stack_capacity_tool(arguments),
        "eb_stack_footprints" => stack_footprints_tool(arguments),
        "eb_stack_schedule" => stack_schedule_tool(arguments),
        "eb_stack_next" => stack_next_tool(arguments),
        "eb_stack_fill" => stack_fill_tool(arguments),
        "eb_stack_progress" => stack_progress_tool(arguments),
        "eb_stack_admit" => stack_admit_tool(arguments),
        "eb_stack_arch" => stack_arch_tool(arguments),
        "eb_stack_files" => stack_files_tool(arguments),
        "eb_stack_generation" => stack_generation_tool(arguments),
        "eb_stack_cuda_cc" => stack_cuda_cc_tool(arguments),
        "eb_stack_known_failures" => stack_known_failures_tool(arguments),
        "eb_stack_oom" => stack_oom_tool(arguments),
        "eb_stack_bot_classify" => stack_bot_classify_tool(arguments),
        "eb_target_list" => target_list(arguments),
        "eb_target_doctor" => target_doctor(arguments),
        "eb_campaign_run" => campaign_run(arguments),
        "eb_campaign_status" => campaign_status(arguments),
        "eb_campaign_finding_claim" => campaign_finding_claim(arguments),
        "eb_campaign_finding_resolve" => campaign_finding_resolve(arguments),
        "eb_pr_overlap" => pr_overlap(arguments),
        "eb_rebuild_set" => rebuild_set_tool(arguments),
        "eb_component_reach" => component_reach_tool(arguments),
        "eb_where" => where_tool(arguments),
        "eb_stack_inventory" => stack_inventory_tool(arguments),
        "eb_easyblock_reach" => easyblock_reach_tool(arguments),
        "eb_repro_summary" => repro_summary_tool(arguments),
        "eb_ledger_append" => ledger_append_tool(arguments),
        "eb_ledger_head" => ledger_head_tool(arguments),
        "eb_ledger_tiles" => ledger_tiles_tool(arguments),
        "eb_ledger_find" => ledger_find_tool(arguments),
        "eb_ledger_show" => ledger_show_tool(arguments),
        #[cfg(unix)]
        "eb_ledger_sign_evidence" => ledger_evidence_tool(arguments, true),
        #[cfg(unix)]
        "eb_ledger_verify_evidence" => ledger_evidence_tool(arguments, false),
        "eb_ledger_verify" => ledger_verify_tool(arguments),
        "eb_ledger_prove" => ledger_prove_tool(arguments),
        "eb_ledger_backfill" => ledger_maintenance_tool(name, arguments),
        "eb_ledger_anchor" => ledger_maintenance_tool(name, arguments),
        "eb_ledger_verify_anchors" => ledger_maintenance_tool(name, arguments),
        "eb_ledger_project" => ledger_maintenance_tool(name, arguments),
        "eb_ledger_ingest_bot" => ledger_ingest_bot_tool(arguments),
        "eb_ledger_ingest_closure" => ledger_ingest_closure_tool(arguments),
        "eb_ledger_move" => ledger_move_tool(arguments),
        _ => Err(format!("unknown tool: {name}")),
    }
}

fn package_inspect(arguments: &Value) -> Result<Value, String> {
    let warning = toolchain_alias_warning(arguments, true);
    with_policy_warning(warning.as_deref(), package_inspect_run(arguments))
}

fn package_inspect_run(arguments: &Value) -> Result<Value, String> {
    let source = required_path(arguments, "source")?;
    let toolchain = toolchain(arguments)?;
    let configs = package_layers(arguments)?;
    let (plan, sbom) =
        inspect_new_package(&source, foreign_format(arguments)?, &toolchain, &configs)
            .map_err(|error| error.to_string())?;
    let output = required_path(arguments, "out_dir")?;
    let written = write_package_bundle(
        &PackageBundle {
            plan: plan.clone(),
            sbom,
            locks: Vec::new(),
            easyconfigs: Vec::new(),
        },
        &output,
    )
    .map_err(|error| error.to_string())?;
    Ok(json!({
        "package": plan.package.name,
        "version": plan.package.version,
        "manifest": written.manifest,
        "sbom": written.sbom,
        "claims": {"resolves": false, "builds": false, "binary_verified": false}
    }))
}

fn package_plan(arguments: &Value) -> Result<Value, String> {
    let warning = toolchain_alias_warning(arguments, true);
    with_policy_warning(warning.as_deref(), package_plan_run(arguments))
}

fn package_plan_run(arguments: &Value) -> Result<Value, String> {
    let stack_policy = load_stack_policy(&required_path(arguments, "stack_policy")?)?;
    let request = NewPackageRequest {
        source: required_path(arguments, "source")?,
        format: foreign_format(arguments)?,
        toolchain: toolchain(arguments)?,
        source_checksums: string_array(arguments, "source_checksums")?,
        package_layers: package_layers(arguments)?,
        package_index: package_index(arguments)?,
        easyconfig_roots: path_array(arguments, "easyconfigs")?,
        stack_policy,
    };
    let output = required_path(arguments, "out_dir")?;
    let catalog_paths = string_array(arguments, "package_catalogs")?
        .into_iter()
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    let source_roots = load_package_source_roots(arguments)?;
    let use_closure = !catalog_paths.is_empty() || !source_roots.source_roots.is_empty();
    let emit_easyblock = optional_bool(arguments, "emit_easyblock");
    let options = PackageEmitOptions {
        easyblock_skeleton_root: emit_easyblock.then(|| output.clone()),
        ..Default::default()
    };
    if !use_closure {
        let bundle =
            plan_new_package_with(&request, &options).map_err(|error| error.to_string())?;
        let written = write_package_bundle(&bundle, &output).map_err(|error| error.to_string())?;
        return Ok(json!({
            "package": bundle.plan.package.name,
            "version": bundle.plan.package.version,
            "manifest": written.manifest,
            "sbom": written.sbom,
            "locks": written.locks,
            "easyconfigs": written.easyconfigs,
            "patches": written.patches,
            "easyblocks": written.easyblocks,
            "claims": {"resolves": true, "builds": false, "binary_verified": false}
        }));
    }

    let mut layers = Vec::with_capacity(catalog_paths.len());
    for path in catalog_paths {
        layers.push(PackageCatalogLayer::from_path(&path).map_err(|error| error.to_string())?);
    }
    let catalog = resolve_package_catalog_layers(&layers).map_err(|error| error.to_string())?;
    let closure = plan_package_closure_with_options(&request, &catalog, &source_roots, &options)
        .map_err(|error| error.to_string())?;
    let package = closure.root.plan.package.name.clone();
    let version = closure.root.plan.package.version.clone();
    let written = write_package_closure(&closure, &output).map_err(|error| error.to_string())?;
    let companions = written
        .companions
        .iter()
        .map(|companion| {
            json!({
                "manifest": companion.manifest,
                "sbom": companion.sbom,
                "locks": companion.locks,
                "easyconfigs": companion.easyconfigs,
                "patches": companion.patches,
                "easyblocks": companion.easyblocks,
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "package": package,
        "version": version,
        "manifest": written.root.manifest,
        "sbom": written.root.sbom,
        "locks": written.root.locks,
        "easyconfigs": written.root.easyconfigs,
        "patches": written.root.patches,
        "easyblocks": written.root.easyblocks,
        "companions": companions,
        "closure_plan": written.closure_plan,
        "closure_sbom": written.closure_sbom,
        "build_order": written.build_order,
        "claims": {"resolves": true, "builds": false, "binary_verified": false}
    }))
}

fn load_package_source_roots(arguments: &Value) -> Result<PackageSourceRoots, String> {
    let mut roots = PackageSourceRoots {
        schema_version: 1,
        source_roots: Vec::new(),
    };
    // Same contract as the CLI: the solve robot is also a discovery root, so a
    // dependency present there only at another generation becomes a companion
    // bump instead of an unsatisfiable solve.
    for path in string_array(arguments, "easyconfigs")? {
        roots.push(SourceRootKind::EasyBuild, PathBuf::from(path));
    }
    for path in string_array(arguments, "package_sources")? {
        let layer =
            PackageSourceRoots::from_path(Path::new(&path)).map_err(|error| error.to_string())?;
        roots.extend_from(&layer);
    }
    for path in string_array(arguments, "easybuild_sources")? {
        roots.push(SourceRootKind::EasyBuild, PathBuf::from(path));
    }
    for path in string_array(arguments, "conda_sources")? {
        roots.push(SourceRootKind::CondaForge, PathBuf::from(path));
    }
    for path in string_array(arguments, "spack_sources")? {
        roots.push(SourceRootKind::Spack, PathBuf::from(path));
    }
    for path in string_array(arguments, "cargo_sources")? {
        roots.push(SourceRootKind::Cargo, PathBuf::from(path));
    }
    Ok(roots)
}

fn package_bump(arguments: &Value) -> Result<Value, String> {
    let warning = toolchain_alias_warning(arguments, false);
    with_policy_warning(warning.as_deref(), package_bump_run(arguments))
}

fn package_bump_run(arguments: &Value) -> Result<Value, String> {
    // Bump has no foss default. Inspect and plan do, which is `toolchain`.
    let target = resolve_mcp_toolchain(arguments, false)?;
    let stack_policy = if let Some(path) = optional_path(arguments, "stack_policy") {
        load_stack_policy(&path)?
    } else {
        StackPolicy {
            schema_version: STACK_POLICY_SCHEMA_VERSION,
            name: "unconstrained".into(),
            toolchain: target.clone(),
            pins: Vec::new(),
            exclusions: Vec::new(),
        }
    };
    let options = PackageEmitOptions {
        easyblock_skeleton_root: optional_bool(arguments, "emit_easyblock")
            .then(|| required_path(arguments, "out_dir"))
            .transpose()?,
        ..Default::default()
    };
    let request = BumpPackageRequest {
        source: required_path(arguments, "source")?,
        toolchain: target,
        version: bump_version_argument(arguments)?,
        source_checksum: optional_string(arguments, "source_checksum"),
        easyconfig_roots: path_array(arguments, "easyconfigs")?,
        hierarchy_fixture: optional_path(arguments, "hierarchy_fixture"),
        overrides: string_map(arguments, "dependencies")?,
        stack_policy,
        strict_patches: optional_bool(arguments, "strict_patches"),
        package_layers: package_layers(arguments)?,
        foreign_sources: string_array(arguments, "foreign")?
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    };
    let fetch = optional_bool(arguments, "fetch_checksums");
    let out_dir = required_path(arguments, "out_dir")?;
    let latest_secondary = optional_bool(arguments, "latest_secondary");
    let mut drop_patches: Vec<(String, String)> =
        string_map(arguments, "drop_patch")?.into_iter().collect();
    drop_patches.sort();
    let decisions = crate::source_fetch::BumpDecisions {
        drop_patches,
        latest_secondary,
        overrides: if latest_secondary {
            crate::upstream::load_overrides(&path_array(arguments, "overrides")?)
                .map_err(|error| format!("{error:#}"))?
        } else {
            Default::default()
        },
    };
    let (bundle, fetched, companions) = if optional_bool(arguments, "no_companions") {
        if fetch {
            crate::source_fetch::plan_package_bump_fetching_with(
                &request,
                &options,
                &crate::registry::UreqClient,
                &decisions,
            )
        } else {
            plan_package_bump_with(&request, &options).map(|bundle| (bundle, Vec::new()))
        }
        .map(|(bundle, fetched)| (bundle, fetched, Vec::new()))
    } else {
        let client: Option<&dyn crate::registry::RegistryClient> =
            fetch.then_some(&crate::registry::UreqClient);
        crate::bump_companion::plan_package_bump_with_companions_deciding(
            &request, &options, client, &decisions,
        )
        .map(|planned| (planned.root, planned.fetched, planned.companions))
    }
    .map_err(|error| error.to_string())?;
    let companion_records = companions
        .iter()
        .map(crate::bump_companion::CompanionBump::record)
        .collect::<Vec<_>>();
    if !companions.is_empty() {
        crate::bump_companion::write_companions(&bundle, &companions, &out_dir)
            .map_err(|error| error.to_string())?;
    }
    let written = write_package_bundle(&bundle, &out_dir).map_err(|error| error.to_string())?;
    Ok(json!({
        "package": bundle.plan.package.name,
        "version": bundle.plan.package.version,
        "manifest": written.manifest,
        "sbom": written.sbom,
        "locks": written.locks,
        "easyconfigs": written.easyconfigs,
        "easyblocks": written.easyblocks,
        "fetched": fetched,
        "companions": companion_records,
        "open": bundle.plan.residuals,
        "claims": {"resolves": true, "builds": false, "binary_verified": false}
    }))
}

/// Same easyblock search as `recipe check`: the bundle `easyblocks/` beside
/// `easyconfigs/` first, then the named roots. A named root makes that set
/// complete, so a missing `EB_` class is the same error the CLI bails with.
fn resolve_easyblock(
    recipe: &Path,
    name: &str,
    easyblock: Option<&str>,
    explicit_roots: &[PathBuf],
) -> Result<(Value, Option<String>), String> {
    let derived = easyblock.is_none();
    let class = easyblock
        .map(str::to_string)
        .unwrap_or_else(|| encode_class_name(name));
    let bundle_root = recipe
        .ancestors()
        .find(|ancestor| {
            ancestor
                .file_name()
                .is_some_and(|name| name == "easyconfigs")
        })
        .and_then(|easyconfigs| easyconfigs.parent())
        .map(|bundle| bundle.join("easyblocks"))
        .filter(|easyblocks| easyblocks.is_dir());
    let mut roots = Vec::new();
    if let Some(bundle) = bundle_root.as_deref() {
        roots.push(bundle);
    }
    roots.extend(explicit_roots.iter().map(PathBuf::as_path));
    let index = index_easyblocks(&roots)?;
    let found = index.get(&class);
    let missing = if found.is_none()
        && !explicit_roots.is_empty()
        && class.starts_with(EASYBLOCK_CLASS_PREFIX)
    {
        Some(format!(
            "No software-specific easyblock '{class}' found for {name}: none of the easyblock roots defines it"
        ))
    } else {
        None
    };
    let resolution = json!({
        "class": class,
        "derived_from_name": derived,
        "defined_in": found.map(|(path, _)| path.display().to_string()),
        "bases": found.map(|(_, class)| class.bases.clone()),
        "extra_options": found.map(|(_, class)| class.extra_options.clone()),
        "searched": roots.iter().map(|root| root.display().to_string()).collect::<Vec<_>>(),
    });
    Ok((resolution, missing))
}

fn recipe_check(arguments: &Value) -> Result<Value, String> {
    let path = required_path(arguments, "recipe")?;
    let source_text = std::fs::read_to_string(&path)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    if let Some((line, column, message)) = python_syntax_error(&source_text) {
        return Err(format!(
            "{}:{line}:{column}: {message}. EasyBuild cannot parse this easyconfig; fix the syntax (eb_recipe_lint reports it as E999) before checking it",
            path.display()
        ));
    }
    let easyconfigs = path_array(arguments, "easyconfigs")?
        .into_iter()
        .map(|root| robot_root(&root))
        .collect::<Result<Vec<_>, _>>()?;
    if optional_string(arguments, "seeded_source_url").is_some()
        && optional_string(arguments, "seeded_from").is_none()
    {
        return Err("seeded_source_url requires seeded_from".into());
    }
    if optional_string(arguments, "seeded_git").is_some()
        && optional_string(arguments, "seeded_from").is_none()
    {
        return Err("seeded_git requires seeded_from".into());
    }
    let verify_sources = optional_bool(arguments, "verify_sources");
    if !verify_sources
        && (optional_string(arguments, "seeded_from").is_some()
            || optional_path(arguments, "source_tree").is_some())
    {
        return Err("seeded_from and source_tree require verify_sources".into());
    }
    let strict = optional_bool(arguments, "strict");
    let (recipe, skipped) = if strict {
        resolve_easyconfig_file_reporting(&path).map_err(|error| error.to_string())?
    } else {
        (
            resolve_easyconfig_file(&path).map_err(|error| error.to_string())?,
            Vec::new(),
        )
    };
    let mut sources = Vec::new();
    let mut source_findings = Vec::new();
    let mut declared_version = Value::Null;
    if verify_sources {
        let seed = optional_string(arguments, "seeded_from").map(|origin| crate::SeededChecksum {
            origin,
            source_url: optional_string(arguments, "seeded_source_url"),
            git: optional_string(arguments, "seeded_git"),
            sha256: recipe.checksums.first().cloned(),
        });
        let mut findings = crate::verify_sources(&recipe.source_urls, seed.as_ref());
        if let Some(tree) = optional_path(arguments, "source_tree") {
            let declared = crate::declared_version(&tree);
            if let Some(found) = declared.as_ref() {
                declared_version = json!({"value": found.value, "source": found.source});
            }
            findings.extend(crate::verify_declared_version(
                &recipe.version,
                declared.as_ref(),
            ));
        }
        for url in &recipe.source_urls {
            sources.push(json!({
                "class": crate::classify_url(url).to_string(),
                "url": url,
            }));
        }
        source_findings = findings.iter().map(|finding| finding.to_string()).collect();
    }
    let required_options = string_array(arguments, "require_configopts")?;
    let option_refs = required_options
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let packaging = packaging_gate(&recipe, &option_refs);
    let maintainer = crate::check_maintainer_acceptability(&recipe, &source_text);
    let easyblock_paths = string_array(arguments, "easyblocks")?
        .into_iter()
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    let (easyblock_resolution, easyblock_error) = resolve_easyblock(
        &path,
        &recipe.name,
        recipe.easyblock.as_deref(),
        &easyblock_paths,
    )?;
    let metadata_only = optional_bool(arguments, "metadata_only");
    let mut dep_ok = true;
    let mut toolchain_verified = true;
    let mut duplicate_error = None;
    let dependency_check = if metadata_only {
        Value::Null
    } else {
        let root_refs = easyconfigs.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        let tree = parse_easyconfig_trees(&root_refs).map_err(|error| error.to_string())?;
        if let Some(dup) = crate::check_duplicate_upstream(&recipe, &tree.candidates)
            .into_iter()
            .find(|finding| finding.is_error())
        {
            duplicate_error = Some(format!("{}: {}", dup.code, dup.message));
        }
        let check = check_recipe_deps(&recipe, &tree.candidates);
        dep_ok = check.ok();
        toolchain_verified = check.toolchain_verified();
        serde_json::to_value(&check).map_err(|error| error.to_string())?
    };
    let packaging_errors = packaging.err().unwrap_or_default();
    let source_failed = source_findings
        .iter()
        .any(|line: &String| line.starts_with("[err]"));
    // A clean dependency list is a resolve only with a real toolchain
    // hierarchy, and only after the maintainer, easyblock, source, and strict
    // gates the CLI bails on. metadata_only stops before the robot tree, as
    // `recipe check --metadata-only` does.
    let resolves = packaging_errors.is_empty()
        && maintainer.ok_for_upstream()
        && easyblock_error.is_none()
        && !source_failed
        && (!strict || skipped.is_empty())
        && duplicate_error.is_none()
        && (metadata_only || (dep_ok && toolchain_verified));
    let skipped_text: Vec<String> = skipped.iter().map(ToString::to_string).collect();
    Ok(json!({
        "recipe": recipe.easyconfig_path,
        "resolves": resolves,
        "dependency_check": dependency_check,
        "packaging_errors": packaging_errors,
        "claims": {"resolves": resolves, "builds": false, "binary_verified": false},
        "strict": if strict { json!({"skipped": skipped_text}) } else { Value::Null },
        "sources": sources,
        "source_findings": source_findings,
        "declared_version": declared_version,
        "maintainer_acceptability": maintainer,
        "easyblock_resolution": easyblock_resolution,
        "easyblock_error": easyblock_error,
        "duplicate_error": duplicate_error,
    }))
}

/// A robot root for `eb_recipe_check`. A `.eb` file stands for the
/// `easyconfigs` directory it sits in (or its own directory when there is
/// none above it), so agents that pass the recipe itself still get a solve.
fn robot_root(path: &Path) -> Result<PathBuf, String> {
    if path.is_dir() {
        return Ok(path.to_path_buf());
    }
    if !path.exists() {
        return Err(format!(
            "easyconfigs path {} does not exist; pass a robot directory such as easybuild/easyconfigs",
            path.display()
        ));
    }
    if path.extension().and_then(|extension| extension.to_str()) != Some("eb") {
        return Err(format!(
            "easyconfigs path {} is a file, not a directory; pass a robot directory such as easybuild/easyconfigs",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let root = parent
        .ancestors()
        .find(|ancestor| ancestor.file_name().and_then(|name| name.to_str()) == Some("easyconfigs"))
        .unwrap_or(parent);
    Ok(root.to_path_buf())
}

fn dep_versions_tool(arguments: &Value) -> Result<Value, String> {
    let name = required_string(arguments, "name")?;
    let mut roots = path_array(arguments, "easyconfigs").unwrap_or_default();
    if roots.is_empty() {
        roots.push(configured_workspace_root()?);
    }
    let toolchain = optional_string(arguments, "toolchain");
    let found = dep_versions(&roots, &name, toolchain.as_deref())?;
    serde_json::to_value(found).map_err(|error| error.to_string())
}

fn recipe_grep(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let path = optional_path(arguments, "path").unwrap_or_else(|| PathBuf::from("."));
    let max_matches = arguments
        .get("max_matches")
        .and_then(Value::as_u64)
        .map(|value| value as usize);
    let found = grep_workspace(
        &root,
        &path,
        &required_string(arguments, "pattern")?,
        optional_bool(arguments, "regex"),
        max_matches,
    )?;
    serde_json::to_value(found).map_err(|error| error.to_string())
}

/// The text of each recipe as this server first saw it, keyed by canonical
/// path. `None` when the first touch created the file. This is the
/// pre-edit baseline for diff-mode lint rules when no base is passed.
static FIRST_SEEN: std::sync::LazyLock<std::sync::Mutex<HashMap<PathBuf, Option<String>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// `path` as the tools see it: as given when it exists, else under the
/// workspace root.
fn resolve_recipe_path(path: &Path) -> PathBuf {
    if path.is_relative() && !path.exists() {
        if let Ok(root) = configured_workspace_root() {
            return root.join(path);
        }
    }
    path.to_path_buf()
}

fn snapshot_key(path: &Path) -> Option<PathBuf> {
    let resolved = resolve_recipe_path(path);
    if let Ok(found) = resolved.canonicalize() {
        return Some(found);
    }
    // Not created yet: key on the canonical directory plus the file name.
    let parent = resolved.parent()?.canonicalize().ok()?;
    Some(parent.join(resolved.file_name()?))
}

/// Record `path`'s current text the first time this server sees it.
fn remember_first_seen(path: &Path) {
    let Some(key) = snapshot_key(path) else {
        return;
    };
    let text = std::fs::read_to_string(resolve_recipe_path(path)).ok();
    if let Ok(mut kept) = PRISTINE.lock() {
        kept.entry(key.clone()).or_insert(text.clone());
    }
    if let Ok(mut seen) = FIRST_SEEN.lock() {
        seen.entry(key).or_insert(text);
    }
}

/// The text of each recipe as this server first saw it. Unlike
/// [`FIRST_SEEN`], `rebaseline` never resets it, so a diff-mode error
/// (a lost sanity entry, a changed easyblock, a removed template) cannot be
/// silenced by rebaselining (proof v6: a lost versioned sanity entry was
/// cleared with `rebaseline: true`).
static PRISTINE: std::sync::LazyLock<std::sync::Mutex<HashMap<PathBuf, Option<String>>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

fn pristine(path: &Path) -> Option<String> {
    let key = snapshot_key(path)?;
    PRISTINE.lock().ok()?.get(&key).cloned().flatten()
}

/// Diff-mode error codes: they compare the file with its earlier version.
const DIFF_MODE_ERRORS: &[&str] = &["EB_SANITY_ENTRY_REMOVED", "EB_EASYBLOCK_CHANGED"];

fn first_seen(path: &Path) -> Option<String> {
    let key = snapshot_key(path)?;
    FIRST_SEEN.lock().ok()?.get(&key).cloned().flatten()
}

fn rebaseline(path: &Path) {
    if let Some(key) = snapshot_key(path) {
        let text = std::fs::read_to_string(resolve_recipe_path(path)).ok();
        if let Ok(mut seen) = FIRST_SEEN.lock() {
            seen.insert(key, text);
        }
    }
}

/// Top-level assignment names (`name = ...` / `name += ...`) in file order.
fn top_level_assignment_names(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter(|line| !line.starts_with([' ', '\t', '#']))
        .filter_map(|line| {
            let name: String = line
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() {
                return None;
            }
            let rest = line[name.len()..].trim_start();
            (rest.starts_with('=') || rest.starts_with("+=")).then_some(name)
        })
        .collect()
}

/// `easyblock = 'Class'` / `easyblock = "Class"` at top level.
fn easyblock_name(text: &str) -> Option<String> {
    text.lines()
        .filter(|line| !line.starts_with([' ', '\t', '#']))
        .find_map(|line| {
            let (name, value) = line.split_once('=')?;
            if name.trim() != "easyblock" {
                return None;
            }
            let trimmed = value.trim();
            for quote in ['\'', '"'] {
                if let Some(body) = trimmed.strip_prefix(quote) {
                    let end = body.find(quote)?;
                    let class = body[..end].trim();
                    return (!class.is_empty()).then_some(class.to_string());
                }
            }
            None
        })
}

/// Post-model guard for deterministic bump recipes.
///
/// When enabled, an edit is rolled back if it modifies a deterministic field
/// from the first-seen baseline or introduces a top-level name that is not a
/// valid EasyBuild parameter for the recipe's easyblock.
fn enforce_model_guard(root: &Path, path: &Path, baseline: &str) -> Result<(), String> {
    let after = read_workspace(root, path)?.content;
    let deterministic = top_level_assignment_names(baseline);
    let touched = hunks(baseline, &after)
        .into_iter()
        .flat_map(|hunk| hunk.params.into_iter())
        .collect::<BTreeSet<_>>();
    let mut changed_deterministic = touched
        .iter()
        .filter(|name| deterministic.contains(*name))
        .cloned()
        .collect::<Vec<_>>();
    changed_deterministic.sort();
    changed_deterministic.dedup();

    let current = top_level_assignment_names(&after);
    let introduced = current
        .difference(&deterministic)
        .cloned()
        .collect::<Vec<_>>();
    let easyblock = easyblock_name(&after).or_else(|| easyblock_name(baseline));
    let valid = valid_easyconfig_parameters(easyblock.as_deref());
    let mut invalid_added = introduced
        .into_iter()
        .filter(|name| !valid.contains(name))
        .collect::<Vec<_>>();
    invalid_added.sort();
    invalid_added.dedup();

    if changed_deterministic.is_empty() && invalid_added.is_empty() {
        return Ok(());
    }

    write_workspace(root, path, baseline)?;
    let mut reasons = Vec::new();
    if !changed_deterministic.is_empty() {
        reasons.push(format!(
            "deterministic fields changed: {}",
            changed_deterministic.join(", ")
        ));
    }
    if !invalid_added.is_empty() {
        reasons.push(format!(
            "invalid top-level names added: {}",
            invalid_added.join(", ")
        ));
    }
    Err(format!(
        "not applied: post-model guard reverted this edit ({})",
        reasons.join("; ")
    ))
}

fn recipe_read(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let path = PathBuf::from(required_string(arguments, "path")?);
    let (_, _) = resolve_inside(&root, &path)?;
    remember_first_seen(&path);
    let text = read_workspace(&root, &path)?;
    serde_json::to_value(text).map_err(|error| error.to_string())
}

fn recipe_list(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let path = PathBuf::from(required_string(arguments, "path")?);
    let listing = list_workspace(&root, &path)?;
    serde_json::to_value(listing).map_err(|error| error.to_string())
}

fn recipe_edit(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let path = PathBuf::from(required_string(arguments, "path")?);
    let (_, _) = resolve_inside(&root, &path)?;
    remember_first_seen(&path);
    let guarded = optional_bool(arguments, "model_guard");
    let baseline = if guarded { pristine(&path) } else { None };
    if guarded && baseline.is_none() {
        return Err(format!(
            "model_guard needs an existing baseline for {}",
            path.display()
        ));
    }
    let within = optional_string(arguments, "within").filter(|name| !name.is_empty());
    let occurrence = arguments
        .get("occurrence")
        .and_then(Value::as_u64)
        .map(|value| value as usize);
    // A module edit that leaves invalid Python is undone (proof-easyblock r2:
    // a pasted `+` line shipped after five lint runs).
    let edited = edit_workspace_checked(
        &root,
        &path,
        &required_string(arguments, "old")?,
        &required_string(arguments, "new")?,
        optional_bool(arguments, "replace_all"),
        within.as_deref(),
        occurrence,
    )?;
    if let Some(kept) = baseline.as_deref() {
        enforce_model_guard(&root, &path, kept)?;
    }
    serde_json::to_value(edited).map_err(|error| error.to_string())
}

/// `eb_recipe_apply_suggestion`: put a review suggestion on the lines its
/// comment is anchored to (an empty suggestion deletes them).
fn recipe_apply_suggestion(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let path = PathBuf::from(required_string(arguments, "path")?);
    let (_, _) = resolve_inside(&root, &path)?;
    remember_first_seen(&path);
    let guarded = optional_bool(arguments, "model_guard");
    let baseline = if guarded { pristine(&path) } else { None };
    if guarded && baseline.is_none() {
        return Err(format!(
            "model_guard needs an existing baseline for {}",
            path.display()
        ));
    }
    let line = |name: &str| {
        arguments
            .get(name)
            .and_then(Value::as_u64)
            .map(|value| value as usize)
            .ok_or_else(|| format!("missing integer argument {name}"))
    };
    let start = line("line_start")?;
    let end = arguments
        .get("line_end")
        .and_then(Value::as_u64)
        .map_or(start, |value| value as usize);
    let suggestion = optional_string(arguments, "suggestion").unwrap_or_default();
    let expect = optional_string(arguments, "expect");
    let kept = pristine(&path);
    let edited = apply_suggestion_workspace(
        &root,
        &path,
        start,
        end,
        &suggestion,
        expect.as_deref(),
        kept.as_deref(),
    )?;
    if let Some(kept) = baseline.as_deref() {
        enforce_model_guard(&root, &path, kept)?;
    }
    serde_json::to_value(edited).map_err(|error| error.to_string())
}

/// `review_items` that belong to `path`: items whose `recipe` names it, and
/// items without a recipe when the call is about one recipe only.
fn review_items_for(arguments: &Value, path: &Path, single: bool) -> Vec<ReviewItem> {
    let Some(items) = arguments.get("review_items").and_then(Value::as_array) else {
        return Vec::new();
    };
    let wanted = snapshot_key(path);
    items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            let line_start = item.get("line_start").and_then(Value::as_u64)? as usize;
            let belongs = match item
                .get("recipe")
                .and_then(Value::as_str)
                .filter(|recipe| !recipe.is_empty())
            {
                Some(recipe) => {
                    let key = Path::new(recipe);
                    key == path
                        || (wanted.is_some() && snapshot_key(key) == wanted)
                        || (key.components().count() == 1 && key.file_name() == path.file_name())
                }
                None => single,
            };
            if !belongs {
                return None;
            }
            let id = match item.get("id") {
                Some(Value::String(id)) if !id.is_empty() => id.clone(),
                Some(Value::Number(id)) => id.to_string(),
                _ => format!("item{}", index + 1),
            };
            Some(ReviewItem {
                id,
                line_start,
                line_end: item
                    .get("line_end")
                    .and_then(Value::as_u64)
                    .map_or(line_start, |line| line as usize),
                suggestion: item
                    .get("suggestion")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                comment: item
                    .get("comment")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
        })
        .collect()
}

/// Ids in `no_change_needed` (strings or numbers).
fn acknowledged_items(arguments: &Value) -> Vec<String> {
    arguments
        .get("no_change_needed")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(|id| match id {
                    Value::String(id) => Some(id.clone()),
                    Value::Number(id) => Some(id.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Review item status of `path` against the file as first seen (never
/// rebaselined), or nothing when no item belongs to it.
fn item_statuses(arguments: &Value, path: &Path, single: bool, now: &str) -> Vec<ReviewItemStatus> {
    let items = review_items_for(arguments, path, single);
    if items.is_empty() {
        return Vec::new();
    }
    let Some(kept) = pristine(path) else {
        return Vec::new();
    };
    review_item_status(&kept, now, &items, &acknowledged_items(arguments))
}

/// The summary sentence about review items, empty when none were given.
fn review_items_note(statuses: &[ReviewItemStatus]) -> String {
    if statuses.is_empty() {
        return String::new();
    }
    let open = statuses
        .iter()
        .filter(|status| status.open)
        .map(|status| format!("{} ({})", status.id, status.status))
        .collect::<Vec<_>>();
    if open.is_empty() {
        return format!(
            " All {} review item(s) are answered by a change or marked no_change_needed.",
            statuses.len()
        );
    }
    format!(
        " {} of {} review item(s) are not answered: {}. The review fix is not done until each one has its change, or its id is in no_change_needed with the reason in the final answer.",
        open.len(),
        statuses.len(),
        open.join(", ")
    )
}

/// `eb_recipe_diff`: what changed in each recipe since this server first saw
/// it, hunk by hunk, so a final answer can describe exactly that.
fn recipe_diff(arguments: &Value) -> Result<Value, String> {
    let paths = recipe_paths(arguments)?;
    let mut files = Vec::new();
    let mut all_params = std::collections::BTreeSet::new();
    let mut total = 0usize;
    let mut statuses_all = Vec::new();
    for path in &paths {
        remember_first_seen(path);
        let now = std::fs::read_to_string(resolve_recipe_path(path))
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        let Some(kept) = pristine(path) else {
            files.push(json!({"recipe": path, "created": true, "hunks": []}));
            continue;
        };
        let statuses = item_statuses(arguments, path, paths.len() == 1, &now);
        let hunks = crate::eb_style::hunks(&kept, &now);
        total += hunks.len();
        // A Python module has no top-level parameters; name the def or class
        // each hunk sits in instead, so the answer can say "configure_step".
        let python = path.extension().and_then(|value| value.to_str()) == Some("py");
        let rendered = hunks
            .iter()
            .map(|hunk| {
                all_params.extend(hunk.params.iter().cloned());
                let mut diff = String::new();
                for line in &hunk.removed {
                    diff.push_str(&format!("-{line}\n"));
                }
                for line in &hunk.added {
                    diff.push_str(&format!("+{line}\n"));
                }
                let scope = python
                    .then(|| {
                        crate::eb_module::enclosing_scope(&now, hunk.new_start.max(1)).or_else(
                            || crate::eb_module::enclosing_scope(&kept, hunk.old_start.max(1)),
                        )
                    })
                    .flatten();
                json!({
                    "old_line": hunk.old_start,
                    "new_line": hunk.new_start,
                    "parameters": hunk.params,
                    "scope": scope,
                    "comment_only": hunk.comment_only(),
                    "diff": diff,
                })
            })
            .collect::<Vec<_>>();
        let mut entry = json!({"recipe": path, "hunks": rendered});
        if !statuses.is_empty() {
            entry["review_items"] = json!(statuses);
        }
        files.push(entry);
        statuses_all.extend(statuses);
    }
    let params = all_params.into_iter().collect::<Vec<_>>();
    let summary = if total == 0 {
        "no changes since the files were first seen. If the review asked for a change, it is not made yet; if not, say that nothing needed changing.".to_string()
    } else {
        format!(
            "{total} hunk(s), parameters touched: {}. Your final answer must describe these hunks and nothing else: name every hunk, do not claim a change that has no hunk (for example a removal that was already absent, or a value you only meant to change), and do not call a comment-only hunk a change the review asked for. If a hunk is not something the review asked for or needs, revert it first.",
            if params.is_empty() { "none".to_string() } else { params.join(", ") }
        )
    };
    let summary = summary + &review_items_note(&statuses_all);
    let open = statuses_all.iter().filter(|status| status.open).count();
    Ok(json!({"files": files, "summary": summary, "parameters": params, "open_review_items": open}))
}

fn recipe_write(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let path = PathBuf::from(required_string(arguments, "path")?);
    let (_, _) = resolve_inside(&root, &path)?;
    remember_first_seen(&path);
    let written = write_workspace(&root, &path, &required_string(arguments, "content")?)?;
    serde_json::to_value(written).map_err(|error| error.to_string())
}

/// `eb_module_lint`: the easyblocks CI checks on Python modules.
fn module_lint(arguments: &Value) -> Result<Value, String> {
    let paths = path_array(arguments, "modules")?;
    if paths.is_empty() {
        return Err("argument modules requires at least one path".into());
    }
    let base = match optional_path(arguments, "base").filter(|base| !base.as_os_str().is_empty()) {
        Some(base) => Some(
            std::fs::read_to_string(&base)
                .map_err(|error| format!("read base {}: {error}", base.display()))?,
        ),
        None => None,
    };
    let flake8 = arguments
        .get("flake8")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut results = Vec::new();
    let mut reports = Vec::new();
    for path in &paths {
        remember_first_seen(path);
        let resolved = resolve_recipe_path(path);
        let text = std::fs::read_to_string(&resolved)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        // An unedited module keeps its errors (proof v7: a plain lint must
        // not call a file clean because it has not changed yet).
        let kept = base
            .clone()
            .or_else(|| pristine(path).filter(|kept| *kept != text));
        let (file, report) =
            crate::eb_module::lint_module(&resolved, &text, kept.as_deref(), flake8);
        results.push(file);
        reports.push(report);
    }
    let clean = results.iter().all(|file| file.clean);
    let errors: usize = results
        .iter()
        .map(|file| {
            file.findings
                .iter()
                .filter(|item| item.severity == Severity::Error && !item.info)
                .count()
        })
        .sum();
    let warnings: usize = results
        .iter()
        .map(|file| {
            file.findings
                .iter()
                .filter(|item| item.severity == Severity::Warning && !item.info)
                .count()
        })
        .sum();
    // Name each warning in the summary: a count alone was read as clean
    // (proof-easyblock r2).
    let listed = results
        .iter()
        .flat_map(|file| file.findings.iter())
        .filter(|item| item.severity == Severity::Warning && !item.info)
        .take(3)
        .map(|item| {
            let message: String = item.message.chars().take(240).collect();
            format!("{} line {}: {message}", item.code, item.line)
        })
        .collect::<Vec<_>>()
        .join("; ");
    let summary = if clean && warnings > 0 {
        format!("clean: no error outside the pre-existing ones, but {warnings} new warning(s) to fix or justify before calling the change done: {listed}. Then check the generated commands with eb_easyblock_dry_run.")
    } else if clean {
        "clean: no error outside the pre-existing ones. Check the generated commands with eb_easyblock_dry_run before calling the change done.".to_string()
    } else {
        format!("{errors} error(s) to fix before the module is clean")
    };
    Ok(json!({
        "clean": clean,
        "errors": errors,
        "warnings": warnings,
        "results": results,
        "flake8": reports,
        "summary": summary,
    }))
}

/// Refuse `tool` unless the operator switched builds on for this server.
///
/// Every tool that runs EasyBuild or a campaign's verification program calls
/// this before it starts a process or writes a file: `eb_build_test`,
/// `eb_easyblock_dry_run` (EasyBuild evaluates the recipe and imports the
/// easyblock modules to print their commands) and `eb_campaign_run`.
/// `eb_recipe_lint` does not refuse; it leaves `eb --check-contrib` out.
fn require_builds(tool: &str) -> Result<(), String> {
    if builds_allowed() {
        return Ok(());
    }
    Err(format!(
        "builds are off on this server ({ALLOW_BUILD_ENV}=1 is not set), so {tool} does not run EasyBuild here. The operator sets {ALLOW_BUILD_ENV}=1 when starting the server; say which runs are still owed."
    ))
}

/// `lint_recipe_files_scoped` for a server that may run EasyBuild; the local
/// rules alone, with `eb --check-contrib` reported as skipped, for one that
/// may not.
fn lint_recipes(
    paths: &[&Path],
    scopes: &[RecipeScope],
) -> Result<crate::eb_style::RecipeLintReport, String> {
    let report = if builds_allowed() {
        lint_recipe_files_scoped(paths, scopes)
    } else {
        lint_recipe_files_local(
            paths,
            scopes,
            &format!(
                "{ALLOW_BUILD_ENV}=1 is not set: eb --check-contrib skipped; local easyconfig style checks still ran"
            ),
        )
    };
    report.map_err(|error| error.to_string())
}

/// Easyconfig parameters that `try_amend` does not set over MCP.
///
/// EasyBuild runs the value of each as a shell command, splices it into
/// one, or writes it into the module file as code; `exts_list` and
/// `components` carry the same parameters for their entries. A recipe file
/// states them where a reviewer reads them; a `try_amend` value exists only
/// in the tool call.
const COMMAND_PARAMETERS: &[&str] = &[
    "preconfigopts",
    "configopts",
    "prebuildopts",
    "buildopts",
    "preinstallopts",
    "installopts",
    "postinstallcmds",
    "pretestopts",
    "testopts",
    "runtest",
    "sanity_check_commands",
    "modluafooter",
    "modtclfooter",
    "exts_list",
    "components",
    "exts_default_options",
    "cmds_map",
    "unpack_options",
    "osdependencies",
];

/// Parameter names a `try_amend` value sets.
///
/// EasyBuild accepts `name=value`, `name+=value` and `name-=value`, and a
/// name may be indexed (`exts_list[0].configopts`). The stem is the text
/// before `=`, without one trailing `+` or `-`, and each dotted or indexed
/// piece is a name of its own.
fn amend_parameter_names(value: &str) -> Vec<&str> {
    let mut lhs = value.split_once('=').map(|(lhs, _)| lhs).unwrap_or(value);
    lhs = lhs.trim();
    if let Some(stripped) = lhs.strip_suffix('+').or_else(|| lhs.strip_suffix('-')) {
        lhs = stripped.trim();
    }
    lhs.split(['[', '.'])
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.chars().all(|c| c.is_ascii_digit()))
        .collect()
}

/// Refuse a `try_amend` value that names one of `COMMAND_PARAMETERS`.
fn refuse_command_amends(values: &[String]) -> Result<(), String> {
    for value in values {
        for name in amend_parameter_names(value) {
            if COMMAND_PARAMETERS.contains(&name) {
                return Err(format!(
                    "try_amend does not set {name} over MCP: EasyBuild runs that parameter as a command or writes it into the module file; change it in the recipe file instead"
                ));
            }
        }
    }
    Ok(())
}

/// The recipe, easyblocks, robot paths and overrides of an eb tool call.
fn eb_invocation(arguments: &Value) -> Result<EbInvocation, String> {
    let try_amend = string_array(arguments, "try_amend")?;
    refuse_command_amends(&try_amend)?;
    Ok(EbInvocation {
        recipe: required_path(arguments, "recipe")?,
        easyblocks: path_array(arguments, "easyblocks")?,
        robot: string_array(arguments, "robot")?
            .into_iter()
            .map(PathBuf::from)
            .collect(),
        try_amend,
    })
}

/// A fresh numbered directory under `<root>/.eb-stack/<kind>/`.
fn eb_run_dir(root: &Path, kind: &str) -> Result<PathBuf, String> {
    let base = root.join(".eb-stack").join(kind);
    std::fs::create_dir_all(&base)
        .map_err(|error| format!("create {}: {error}", base.display()))?;
    let taken = std::fs::read_dir(&base)
        .map_err(|error| format!("list {}: {error}", base.display()))?
        .count();
    let dir = base.join(format!("{:03}", taken + 1));
    std::fs::create_dir_all(&dir).map_err(|error| format!("create {}: {error}", dir.display()))?;
    Ok(dir)
}

fn workspace_relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|relative| relative.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

fn timeout_arg(arguments: &Value, default: u64, min: u64, max: u64) -> Duration {
    Duration::from_secs(
        arguments
            .get("timeout_s")
            .and_then(Value::as_u64)
            .unwrap_or(default)
            .clamp(min, max),
    )
}

/// A missing `eb` binary is an environment failure: no easyblock code ran.
///
/// `run_eb` returns that as a tool error. Write it where the dry-run parser
/// reads errors so `failure_kind` can classify it with every other environment
/// failure instead of leaving the caller with an unclassified tool error.
fn run_eb_or_absent_with(
    args: &[String],
    limit: Duration,
    output: &Path,
    extra_env: &[(String, String)],
) -> Result<EbRun, String> {
    match run_eb_with(args, limit, output, extra_env) {
        Ok(run) => Ok(run),
        Err(error) if error.contains("eb is not on PATH") || error.contains("EB_STACK_EB=") => {
            std::fs::write(output, format!("ERROR: {error}\n"))
                .map_err(|err| format!("write {}: {err}", output.display()))?;
            Ok(EbRun {
                argv: vec!["eb".into()],
                exit_code: Some(127),
                timed_out: false,
                seconds: 0,
                output_file: output.to_path_buf(),
            })
        }
        Err(error) => Err(error),
    }
}

/// `eb_easyblock_dry_run`: the commands an easyblock generates, from `eb -x`.
fn easyblock_dry_run(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let invocation = eb_invocation(arguments)?;
    require_builds("eb_easyblock_dry_run")?;
    let invocation = invocation.resolved(&root)?;
    for path in &invocation.easyblocks {
        remember_first_seen(path);
    }
    let dir = eb_run_dir(&root, "dry-run")?;
    let output = dir.join("eb.out");
    let guard = dry_run_guard(&dir)?;
    // timeout_s covers the robot-path probe and the dry run together.
    let deadline = crate::eb_run::Deadline::after(timeout_arg(arguments, 600, 10, 3600));
    // Extra robot paths go before the ones EasyBuild is configured with; an
    // eb that cannot be found is reported by the run below.
    let args = match (invocation.robot.is_empty(), resolve_eb()) {
        (false, Ok(program)) => {
            let configured = crate::eb_run::configured_robot_paths(
                &program,
                &dir.join("show-config.out"),
                deadline,
                &guard,
            )?;
            invocation.dry_run_args_with_configured(&dir, &configured)?
        }
        _ => invocation.dry_run_args(&dir)?,
    };
    let run = run_eb_or_absent_with(&args, deadline.remaining(), &output, &guard)?;
    let (text, _) = read_tail(&output, 4 * 1024 * 1024)?;
    let lines = text.lines().collect::<Vec<_>>();
    let steps = parse_dry_run(&text);
    // The plain and threaded library variables are defined whatever the
    // recipe's toolchain options say; report the options and the pairs so a
    // threaded build is not judged by an unchanged environment.
    let toolchain_options =
        recipe_toolchain_options(&std::fs::read_to_string(&invocation.recipe).unwrap_or_default());
    let pairs = threaded_pairs(&dry_run_environment(&text, None));
    let mut notes = Vec::new();
    if let Some(note) = threaded_note(&toolchain_options, &pairs) {
        notes.push(note);
    }
    let (errors, warnings) = split_warnings(error_lines(&text, 20));
    let kind = if run.exit_code == Some(0) {
        None
    } else {
        failure_kind(&errors)
    };
    let (failed_summary, failed_next) = failed_dry_run_text(kind, &errors);
    let next = if run.exit_code == Some(0) {
        dry_run_next(builds_allowed(), !steps.is_empty())
    } else {
        failed_next
    };
    // A command that still carries a plain value under a threaded option is
    // a finding, not a note: it decides summary and next (proof-easyblock r2:
    // a conditional note under a success summary was never acted on).
    let findings = threaded_findings(&toolchain_options, &pairs, &steps);
    let threaded_text = if run.exit_code == Some(0) {
        threaded_findings_text(&toolchain_options, &findings)
    } else {
        None
    };
    let next = match &threaded_text {
        Some((_, edit)) => edit.clone(),
        None => next.to_string(),
    };
    let summary = match (run.exit_code, steps.is_empty()) {
        (Some(0), false) if threaded_text.is_some() => threaded_text
            .as_ref()
            .map(|(text, _)| text.clone())
            .unwrap_or_default(),
        (Some(0), false) => {
            "dry run finished: check each step's commands against what the task asks for"
                .to_string()
        }
        (Some(0), true) => {
            "dry run finished but reported no commands: read the output with eb_build_log"
                .to_string()
        }
        _ => failed_summary,
    };
    Ok(json!({
        "exit_code": run.exit_code,
        "timed_out": run.timed_out,
        "seconds": run.seconds,
        "argv": run.argv,
        "output": workspace_relative(&root, &output),
        "steps": steps,
        "environment": dry_run_environment(&text, optional_string(arguments, "env_filter").as_deref()),
        "toolchain_options": toolchain_options,
        "threaded_pairs": pairs,
        "threaded_findings": findings,
        "notes": notes,
        "errors": errors,
        "warnings": warnings,
        "failure_kind": kind,
        "tail": tail(&lines, 40),
        "summary": summary,
        "next": next,
        "claims": {"builds": false, "tests_ran": false},
    }))
}

/// `eb_build_log`: one step of an EasyBuild log, bounded.
fn build_log(arguments: &Value) -> Result<Value, String> {
    let root = configured_workspace_root()?;
    let requested = PathBuf::from(required_string(arguments, "path")?);
    let (_, path) = resolve_inside(&root, &requested)?;
    let max_bytes = arguments
        .get("max_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(8 * 1024 * 1024)
        .clamp(1024, 64 * 1024 * 1024);
    let (text, start_truncated) = read_tail(&path, max_bytes)?;
    let steps = split_steps(&text);
    let step = optional_string(arguments, "step").filter(|step| !step.is_empty());
    // A step whose output alone is longer than the tail leaves no step marker
    // in it (proof-easyblock r2: "no build step ...; steps: " on a build that
    // failed in the build step). The whole file says which step the tail is in.
    let whole_file_step = if start_truncated && steps.is_empty() {
        last_step_in_file(&path)
    } else {
        None
    };
    let mut note = None;
    let selected = match step.as_deref() {
        Some(name) => match step_text(&text, &steps, name) {
            Some(lines) => lines,
            None if whole_file_step
                .as_ref()
                .is_some_and(|(found, _)| found == name) =>
            {
                note = Some(format!(
                    "the {name} step starts at line {} of the whole log, before the last {max_bytes} bytes read here, so all of them are shown as that step",
                    whole_file_step.as_ref().map_or(0, |(_, line)| *line)
                ));
                text.lines().collect()
            }
            None => {
                let listed = steps
                    .iter()
                    .map(|span| span.step.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(match &whole_file_step {
                    Some((found, line)) => format!(
                        "no {name} step in the last {max_bytes} bytes of {}: they are all inside the {found} step (it starts at line {line} of the whole log). Call again with step \"{found}\", or without step and with grep",
                        requested.display()
                    ),
                    None => format!("no {name} step in {}; steps: {listed}", requested.display()),
                });
            }
        },
        None => text.lines().collect(),
    };
    let shown = match optional_string(arguments, "grep").filter(|pattern| !pattern.is_empty()) {
        Some(pattern) => selected
            .iter()
            .copied()
            .filter(|line| line.contains(pattern.as_str()))
            .collect::<Vec<_>>(),
        None => selected.clone(),
    };
    let count = arguments
        .get("tail")
        .and_then(Value::as_u64)
        .map_or(120, |value| value as usize)
        .clamp(1, 600);
    let mut body = tail(&shown, count);
    if body.len() > 20_000 {
        let cut = body.len() - 20_000;
        let cut = (cut..body.len())
            .find(|index| body.is_char_boundary(*index))
            .unwrap_or(cut);
        body = body[cut..].to_string();
    }
    let part = selected.join("\n");
    Ok(json!({
        "path": workspace_relative(&root, &path),
        "steps": steps,
        "step": step,
        "lines_selected": selected.len(),
        "lines_matched": shown.len(),
        "text": body,
        "commands": commands_in(&part),
        "errors": error_lines(&part, 20),
        "nested_outputs": crate::campaign::easybuild_output_paths(&text),
        "start_truncated": start_truncated,
        "whole_log_last_step": whole_file_step.map(|(found, _)| found),
        "note": note,
    }))
}

/// `eb_build_test`: one real build with workspace easyblocks, refused unless
/// [`ALLOW_BUILD_ENV`] is `1`.
fn build_test(arguments: &Value) -> Result<Value, String> {
    require_builds("eb_build_test")?;
    let root = configured_workspace_root()?;
    let invocation = eb_invocation(arguments)?.resolved(&root)?;
    for path in &invocation.easyblocks {
        remember_first_seen(path);
    }
    let dir = eb_run_dir(&root, "builds")?;
    let output = dir.join("eb.out");
    let extra = vec![
        "--rebuild".to_string(),
        "--logtostdout".to_string(),
        "--trace".to_string(),
        "--disable-cleanup-tmpdir".to_string(),
        format!("--tmpdir={}", dir.join("tmp").display()),
        format!("--buildpath={}", dir.join("build").display()),
    ];
    let program = resolve_eb()?;
    // timeout_s covers the robot-path probe and the build together.
    let deadline = crate::eb_run::Deadline::after(timeout_arg(arguments, 7200, 60, 6 * 3600));
    let args = if invocation.robot.is_empty() {
        invocation.args(&extra)?
    } else {
        let configured = crate::eb_run::configured_robot_paths(
            &program,
            &dir.join("show-config.out"),
            deadline,
            &[],
        )?;
        invocation.args_with_configured(&configured, &extra)?
    };
    let run = run_eb_build(&program, &args, deadline.remaining(), &output)?;
    let (text, start_truncated) = read_tail(&output, 16 * 1024 * 1024)?;
    let steps = split_steps(&text);
    let completed = run.exit_code == Some(0)
        && (text.contains("COMPLETED: Installation ended successfully")
            || text.contains("Build succeeded for 1 out of 1"));
    // No step marker in the tail: the whole file says which step it is in.
    let whole_file_step = if start_truncated && steps.is_empty() {
        last_step_in_file(&output).map(|(found, _)| found)
    } else {
        None
    };
    let last_step = steps
        .last()
        .map(|span| span.step.clone())
        .or_else(|| whole_file_step.clone());
    let test_lines = step_text(&text, &steps, "test")
        .or_else(|| (whole_file_step.as_deref() == Some("test")).then(|| text.lines().collect()));
    let test = test_lines.map(|lines| {
        let part = lines.join("\n");
        json!({
            "commands": commands_in(&part),
            "errors": error_lines(&part, 20),
            "tail": tail(&lines, 80),
        })
    });
    let test_ran = test
        .as_ref()
        .and_then(|test| test["commands"].as_array())
        .is_some_and(|commands| !commands.is_empty());
    // A failed configure says why in config.log, not in the EasyBuild log
    // (proof-easyblock r2: trials stopped after a configure failure without
    // reading it).
    let config_log = if !completed && last_step.as_deref() == Some("configure") {
        find_config_log(&dir.join("build")).and_then(|found| {
            let failure = config_log_failure(&std::fs::read_to_string(&found).ok()?)?;
            Some((workspace_relative(&root, &found), failure))
        })
    } else {
        None
    };
    let summary = match (completed, test_ran) {
        (true, true) => {
            "installed, and the test step ran the commands listed under test".to_string()
        }
        (true, false) => {
            "installed, but the test step ran no command: nothing was tested".to_string()
        }
        (false, _) if run.timed_out => "killed at the time limit".to_string(),
        (false, _) => match (&config_log, last_step.as_deref()) {
            (Some((found, failure)), _) => format!(
                "failed in the configure step; config.log ({found}) shows the last failed check, 'checking {}' at its line {}: config_log.excerpt has that check's commands and compiler or linker output. Fix what that output shows, then build again",
                failure.check, failure.line
            ),
            (None, Some(step)) if step != "start" => format!(
                "failed in the {step} step: read errors (the first lines name the cause), then eb_build_log with step \"{step}\""
            ),
            _ => match lmod_error(&text) {
                // proof-easyblock r3: a module load failed before EasyBuild
                // started, and the summary did not say so.
                Some(message) => format!(
                    "failed before EasyBuild started: {message}. No easyblock code ran, so this is not a fault in your easyblock; say that the build could not start on this server and quote the error"
                ),
                None => "failed: read errors, then the failing step with eb_build_log".to_string(),
            },
        },
    };
    Ok(json!({
        "exit_code": run.exit_code,
        "timed_out": run.timed_out,
        "seconds": run.seconds,
        "completed": completed,
        "last_step": last_step,
        "steps": steps,
        "log": workspace_relative(&root, &output),
        "build_dir": workspace_relative(&root, &dir.join("build")),
        "test": test,
        "test_ran": test_ran,
        "errors": error_lines(&text, 20),
        "config_log": config_log.map(|(found, failure)| json!({
            "path": found,
            "check": failure.check,
            "line": failure.line,
            "excerpt": failure.excerpt,
        })),
        "nested_outputs": crate::campaign::easybuild_output_paths(&text),
        "start_truncated": start_truncated,
        "summary": summary,
        "claims": {"builds": true, "tests_ran": test_ran},
    }))
}

fn recipe_review_tool(arguments: &Value) -> Result<Value, String> {
    let recipes = recipe_paths(arguments)?;
    let repo = optional_path(arguments, "easyconfigs_repo");
    let robot = optional_paths(arguments, "easyconfigs")?;
    if repo.is_none() && robot.is_empty() {
        return Err(
            "pass easyconfigs_repo or easyconfigs: the tree to search for related easyconfigs"
                .into(),
        );
    }
    let roots = recipe_review::easyconfig_roots(repo.as_deref(), &robot)
        .map_err(|error| error.to_string())?;
    let report =
        recipe_review::review_recipes(&recipes, &roots).map_err(|error| format!("{error:#}"))?;
    serde_json::to_value(report).map_err(|error| error.to_string())
}

fn recipe_lint(arguments: &Value) -> Result<Value, String> {
    let paths = recipe_paths(arguments)?;
    let refs = paths.iter().map(PathBuf::as_path).collect::<Vec<_>>();
    let review_lines = arguments
        .get("review_lines")
        .and_then(Value::as_array)
        .map(|lines| {
            lines
                .iter()
                .filter_map(Value::as_u64)
                .map(|line| line as usize)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    // `"base": ""` or `null` means no base (proof v5: "read base : No such file").
    let explicit_base =
        match optional_path(arguments, "base").filter(|base| !base.as_os_str().is_empty()) {
            Some(base) => Some(
                std::fs::read_to_string(&base)
                    .map_err(|error| format!("read base {}: {error}", base.display()))?,
            ),
            None => None,
        };
    // review_scope "file": a PR-level comment asked for the style everywhere,
    // so lines unchanged from base still count (proof v5, PR 27186).
    let file_scope = optional_string(arguments, "review_scope").as_deref() == Some("file");
    // review_lines_by_recipe: {recipe path: [lines]} for a call that lints
    // several recipes, each with its own anchors (proof v6: a two-recipe lint
    // call carried no anchors at all, so a hardcoded .so on an anchored line
    // never counted).
    let by_recipe = arguments
        .get("review_lines_by_recipe")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let lines_for = |path: &Path| -> Vec<usize> {
        let wanted = snapshot_key(path);
        by_recipe
            .iter()
            .find(|(key, _)| {
                let key = Path::new(key.as_str());
                key == path || (wanted.is_some() && snapshot_key(key) == wanted)
            })
            .and_then(|(_, lines)| lines.as_array())
            .map(|lines| {
                lines
                    .iter()
                    .filter_map(Value::as_u64)
                    .map(|line| line as usize)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| review_lines.clone())
    };
    let mut baselines = Vec::with_capacity(paths.len());
    let mut notes: Vec<String> = Vec::new();
    let scopes = paths
        .iter()
        .map(|path| {
            remember_first_seen(path);
            if optional_bool(arguments, "rebaseline") {
                // Refuse while a diff-mode error against the pristine copy is
                // outstanding off the review lines: rebaselining would only
                // hide it.
                let outstanding = pristine(path)
                    .and_then(|kept| {
                        let scope = RecipeScope {
                            base: Some(kept),
                            scope_to_base: false,
                            review_lines: lines_for(path.as_path()),
                            file_scope: false,
                        };
                        lint_recipes(&[path.as_path()], &[scope]).ok()
                    })
                    .map(|report| {
                        report
                            .files
                            .iter()
                            .flat_map(|file| file.findings.iter())
                            .filter(|finding| {
                                DIFF_MODE_ERRORS.contains(&finding.code.as_str())
                                    && !finding.in_review
                            })
                            .map(|finding| format!("{} (line {})", finding.code, finding.line))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if outstanding.is_empty() {
                    rebaseline(path);
                } else {
                    notes.push(format!(
                        "rebaseline refused for {}: {} still compare(s) against the file as first seen. Restore what was lost (re-spelling an entry must keep the same path and every %(...)s template); if the review explicitly asked for the removal, pass its anchored lines as review_lines.",
                        path.display(),
                        outstanding.join(", ")
                    ));
                }
            }
            let (base, scope_to_base, baseline) = match &explicit_base {
                Some(text) => (Some(text.clone()), !file_scope, "base"),
                None => match first_seen(path) {
                    Some(text) => (Some(text), false, "first seen in this session"),
                    None => (None, false, "none"),
                },
            };
            baselines.push(baseline);
            RecipeScope {
                base,
                scope_to_base,
                review_lines: lines_for(path.as_path()),
                file_scope,
            }
        })
        .collect::<Vec<_>>();
    let mut report = lint_recipes(&refs, &scopes)?;
    // Diff scope against the file as first seen (never rebaselined): hunks
    // far from every review line that are not the reviewed change repeated.
    if !file_scope {
        for (index, file) in report.files.iter_mut().enumerate() {
            let Some(path) = paths.get(index) else {
                continue;
            };
            let lines = lines_for(path.as_path());
            let (Some(kept), Ok(now)) = (pristine(path), std::fs::read_to_string(&file.path))
            else {
                continue;
            };
            file.findings
                .extend(crate::eb_style::diff_scope_findings(&kept, &now, &lines));
        }
    }
    // Pre-existing errors: the same code on the same line text in the
    // baseline. Out of scope unless a review line covers it (proof v6: a
    // pre-existing checksum-count error drove the agent to delete checksums
    // or invent sources in a review that never mentioned them).
    // review_scope "file" widens the formatting scope only (a PR-level "use
    // f-strings" comment): EB_FMT_* findings still count on every line, but
    // other errors the file already had stay advisory (proof v7: agents passed
    // review_scope "file" on two of three lint calls, and a pre-existing
    // EB_PY_NO_USER_SITE or EB_LOCAL_VAR_NAMING then blocked clean, so they
    // edited sanity commands and renamed variables no comment was about).
    let mut preexisting = 0usize;
    {
        for (index, file) in report.files.iter_mut().enumerate() {
            let Some(base) = scopes.get(index).and_then(|scope| scope.base.as_deref()) else {
                continue;
            };
            let base_lines: Vec<&str> = base.lines().collect();
            let base_findings = lint_style(base);
            // A review whose anchored lines carry no EB_FMT finding (before or
            // now) is not a formatting review: formatting the file already had
            // elsewhere is out of its scope too (proof v6: nine pre-existing
            // '%' findings made "clean" false in a one-option review and the
            // agent rewrote the whole file).
            let anchored = paths
                .get(index)
                .map(|path| lines_for(path.as_path()))
                .unwrap_or_default();
            let formatting_review = file_scope
                || anchored.is_empty()
                || base_findings
                    .iter()
                    .chain(file.findings.iter())
                    .any(|finding| {
                        is_formatting_code(&finding.code) && anchored.contains(&finding.line)
                    });
            let before: std::collections::HashSet<(String, String)> = base_findings
                .into_iter()
                .filter(|finding| {
                    finding.severity == Severity::Error
                        || (!formatting_review && is_formatting_code(&finding.code))
                })
                .map(|finding| {
                    let text = finding
                        .line
                        .checked_sub(1)
                        .and_then(|i| base_lines.get(i))
                        .map(|line| line.trim().to_string())
                        .unwrap_or_default();
                    (finding.code, text)
                })
                .collect();
            let now = std::fs::read_to_string(&file.path).unwrap_or_default();
            let now_lines: Vec<&str> = now.lines().collect();
            // A plain lint of an unedited file has no review to be outside
            // of: E501 and E999 still block clean. Demote a pre-existing
            // error once review lines were given, or once the file differs
            // from the baseline (the error survived an edit).
            let demote_errors = !anchored.is_empty() || now != base;
            for finding in file.findings.iter_mut() {
                let counted_fmt = !formatting_review && is_formatting_code(&finding.code);
                if (finding.severity != Severity::Error && !counted_fmt)
                    || finding.in_review
                    || finding.info
                    || DIFF_MODE_ERRORS.contains(&finding.code.as_str())
                    || (file_scope && is_formatting_code(&finding.code))
                {
                    continue;
                }
                let text = finding
                    .line
                    .checked_sub(1)
                    .and_then(|i| now_lines.get(i))
                    .map(|line| line.trim().to_string())
                    .unwrap_or_default();
                if before.contains(&(finding.code.clone(), text)) {
                    if finding.severity == Severity::Error && !demote_errors {
                        continue;
                    }
                    finding.info = true;
                    if counted_fmt {
                        finding.message.push_str(" (info: the file had this before your edits and the review is not about formatting; leave it)");
                        continue;
                    }
                    preexisting += 1;
                    finding.message.push_str(" (info: pre-existing, the file had this before your edits and the review does not cover the line; advisory only, leave it unless a review comment is about it. review_scope \"file\" does not make it count. Never delete or invent checksums, sources, crates, patches or sanity entries to clear it)");
                }
            }
        }
    }
    // Review items: each comment answered by a change, or still open
    // (proof v7: a prose comment with no hunk and empty suggestions left
    // unapplied still ended "clean").
    let mut statuses_by_file: Vec<Vec<ReviewItemStatus>> = Vec::new();
    for (index, file) in report.files.iter_mut().enumerate() {
        let statuses = match (paths.get(index), std::fs::read_to_string(&file.path)) {
            (Some(path), Ok(now)) => item_statuses(arguments, path, paths.len() == 1, &now),
            _ => Vec::new(),
        };
        file.findings.extend(review_item_findings(&statuses));
        statuses_by_file.push(statuses);
    }
    let count = |severity: Severity| {
        report
            .files
            .iter()
            .flat_map(|file| file.findings.iter())
            .filter(|finding| finding.severity == severity)
            .count()
    };
    let errors = report
        .files
        .iter()
        .flat_map(|file| file.findings.iter())
        .filter(|finding| finding.severity == Severity::Error && !finding.info)
        .count();
    let warnings = count(Severity::Warning);
    let all = || report.files.iter().flat_map(|file| file.findings.iter());
    let formatting = all()
        .filter(|finding| is_formatting_code(&finding.code) && !finding.info)
        .count();
    let info = all()
        .filter(|finding| finding.info && is_formatting_code(&finding.code))
        .count();
    let other_warnings = all()
        .filter(|finding| {
            finding.severity == Severity::Warning && !is_formatting_code(&finding.code)
        })
        .count();
    let mut other_codes = all()
        .filter(|finding| {
            finding.severity == Severity::Warning
                && !is_formatting_code(&finding.code)
                && !crate::eb_style::blocks_clean(finding)
        })
        .map(|finding| finding.code.clone())
        .collect::<Vec<_>>();
    other_codes.sort();
    other_codes.dedup();
    let results = report
        .files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let findings = file
                .findings
                .iter()
                .map(|finding| {
                    let mut item = json!({
                        "path": file.path.display().to_string(),
                        "line": finding.line,
                        "column": finding.column,
                        "code": finding.code,
                        "message": finding.message,
                        "severity": finding.severity,
                        "mechanical": finding.mechanical,
                    });
                    if !finding.origin.is_empty() {
                        item["origin"] = json!(finding.origin);
                    }
                    if finding.info {
                        item["info"] = json!(true);
                    }
                    if finding.in_review {
                        item["in_review"] = json!(true);
                    }
                    item
                })
                .collect::<Vec<_>>();
            let mut entry = json!({
                "recipe": file.path,
                "baseline": baselines.get(index).copied().unwrap_or("none"),
                "clean": file.clean(),
                "findings": findings,
            });
            if let Ok(text) = std::fs::read_to_string(&file.path) {
                let maintainer = crate::check_maintainer_acceptability_text(&text);
                entry["maintainer_acceptability"] = json!(maintainer
                    .findings
                    .into_iter()
                    .map(|finding| {
                        json!({
                            "path": file.path.display().to_string(),
                            "code": finding.code,
                            "severity": finding.severity,
                            "message": finding.message,
                            "evidence": finding.evidence,
                        })
                    })
                    .collect::<Vec<_>>());
            }
            if let Some(statuses) = statuses_by_file.get(index).filter(|s| !s.is_empty()) {
                entry["review_items"] = json!(statuses);
            }
            entry
        })
        .collect::<Vec<_>>();
    let clean = report.clean();
    let mut summary = lint_summary(clean, errors, formatting, other_warnings);
    if clean && !other_codes.is_empty() {
        summary.push_str(&format!(
            " Not blocking: {}. These still count when the review is about them: an inline comment anchored on that line, a PR-level comment about the same thing, or a review whose subject is that convention (for EB_SHLIB_HARDCODED: shared-library names, SHLIB_EXT or '.so'). Then fix every such line and lint with review_lines or review_scope \"file\".",
            other_codes.join(", ")
        ));
    }
    if info > 0 {
        summary.push_str(&format!(
            " {info} EB_FMT finding(s) are info (outside the review scope: unchanged from the base, or untouched %%-escaped entries) and do not count. Convert them too when the review asks for this change in general (a PR-level comment such as \"use f-strings\") or its comment is anchored on that line: lint again with review_scope \"file\" or with those review_lines."
        ));
    }
    if preexisting > 0 {
        summary.push_str(&format!(
            " {preexisting} pre-existing error(s) (info) were already in the file before your edits and are outside the review scope: they do not count, and error_free still reports them."
        ));
    }
    for note in &notes {
        summary.push(' ');
        summary.push_str(note);
    }
    let all_statuses = statuses_by_file.concat();
    summary.push_str(&review_items_note(&all_statuses));
    let open_items = all_statuses.iter().filter(|status| status.open).count();
    Ok(json!({
        "open_review_items": open_items,
        "info": info,
        "preexisting_errors": preexisting,
        "clean": clean,
        "error_free": report.error_free(),
        "errors": errors,
        "warnings": warnings,
        "formatting": formatting,
        "summary": summary,
        "results": results,
        "check_contrib": report.check_contrib,
    }))
}

/// The one-line verdict `eb_recipe_lint` returns. `clean` is false while any
/// error or any `EB_FMT_*` finding remains, so leftover `'%s' % X` formatting
/// reads as not done.
pub(crate) fn lint_summary(
    clean: bool,
    errors: usize,
    formatting: usize,
    other_warnings: usize,
) -> String {
    if clean && other_warnings == 0 {
        return "clean: no findings. If nothing else matches what the reviewer asked for, changing nothing is a valid result.".to_string();
    }
    if clean {
        return format!(
            "clean: no errors and no EB_FMT findings; {other_warnings} other warning(s) that do not block clean on their own."
        );
    }
    let mut parts = Vec::new();
    if errors > 0 {
        parts.push(format!("{errors} error(s)"));
    }
    if formatting > 0 {
        parts.push(format!(
            "{formatting} EB_FMT formatting finding(s) (for example '%s' % SHLIB_EXT left over)"
        ));
    }
    if other_warnings > 0 {
        parts.push(format!("{other_warnings} other warning(s)"));
    }
    format!(
        "not clean: {}. The review fix is not done: fix every error, and in a style or formatting review convert every EB_FMT finding the same way (f-strings for constants and locals, %(...)s templates kept), then lint again.",
        parts.join(", ")
    )
}

fn recipe_format(arguments: &Value) -> Result<Value, String> {
    let recipe = required_path(arguments, "recipe")?;
    remember_first_seen(&recipe);
    let before = std::fs::read_to_string(&recipe).map_err(|error| error.to_string())?;
    let before_findings = lint_style(&before);
    if optional_bool(arguments, "dry_run") {
        let result = format_style(&before);
        return Ok(json!({
            "recipe": recipe,
            "written": Value::Null,
            "text": result.text,
            "before": before_findings,
            "rewritten": result.lines_rewritten,
            "remaining": result.remaining
        }));
    }
    let Some(out) = optional_path(arguments, "out") else {
        // In place: the recipe is rewritten, so a read root is not enough.
        confine_write("recipe", &recipe)?;
        let result = format_style_file(&recipe, None).map_err(|error| error.to_string())?;
        return Ok(json!({
            "recipe": recipe,
            "written": recipe,
            "before": before_findings,
            "rewritten": result.lines_rewritten,
            "remaining": result.remaining
        }));
    };
    if out.extension().and_then(|extension| extension.to_str()) != Some("eb") {
        return Err(format!(
            "out {} is not a .eb path; omit out to format the recipe in place, or set dry_run to get the text without writing a file",
            out.display()
        ));
    }
    let result = format_style(&before);
    let root = configured_workspace_root()?;
    let written = write_workspace(&root, &out, &result.text)?;
    Ok(json!({
        "recipe": recipe,
        "written": written.path,
        "before": before_findings,
        "rewritten": result.lines_rewritten,
        "remaining": result.remaining
    }))
}

fn stack_solve(arguments: &Value) -> Result<Value, String> {
    let easyconfigs = path_array(arguments, "easyconfigs")?;
    let mut roots = string_array(arguments, "root")?;
    let list_paths = string_array(arguments, "roots_from_build_list")?;
    for path in &list_paths {
        let text = read_tool_file("roots_from_build_list", Path::new(path))?;
        for line in crate::jenkins::parse_build_list(&text) {
            if let Some(name) = crate::jenkins::package_name(&line.file) {
                if !roots.iter().any(|root| root == name) {
                    roots.push(name.to_string());
                }
            }
        }
    }
    let toolchain = optional_string(arguments, "toolchain");
    let (policy_arg, policy_key, warning) = stack_policy_argument(arguments)?;
    let result = (move || -> Result<Value, String> {
        if policy_arg.is_some()
            && (toolchain.is_some() || !roots.is_empty() || !list_paths.is_empty())
        {
            return Err("pass stack_policy, or toolchain and root, not both".into());
        }
        if toolchain.is_none() && policy_arg.is_none() {
            return Err("pass stack_policy, or toolchain as name/version with root".into());
        }
        if let Some(path) = policy_arg.as_deref() {
            allow_tool_path(policy_key, path)?;
            if !path.is_file() {
                return Err(format!("{policy_key} {}: not a file", path.display()));
            }
        }
        if toolchain.is_some() && roots.is_empty() {
            return Err("toolchain needs at least one root or roots_from_build_list".into());
        }
        let generated;
        let created = policy_arg.is_none();
        let policy = if let Some(path) = policy_arg {
            path
        } else {
            let Some(spec) = toolchain.as_deref() else {
                return Err("pass stack_policy, or toolchain as name/version with root".into());
            };
            let parsed = crate::cli_parse::parse_toolchain_spec(spec, "toolchain")
                .map_err(|error| error.to_string())?;
            let name = parsed.name.as_str();
            let version = parsed.version.as_str();
            generated = crate::workspace_fs::exclusive_temp_path(&format!(
                "eb-stack-policy-{name}-{version}"
            ))
            .map_err(|error| error.to_string())?;
            let body = json!({
                "toolchain": {"name": name, "version": version},
                "roots": roots,
                "objective": "prefer_newer",
            });
            std::fs::write(
                &generated,
                serde_json::to_vec_pretty(&body).map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
            generated
        };
        // The CLI removes a policy it wrote. Leave this one until the solve
        // returns, including the error paths above the solve.
        struct GeneratedPolicy(Option<PathBuf>);
        impl Drop for GeneratedPolicy {
            fn drop(&mut self) {
                if let Some(path) = self.0.take() {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        let _remove_generated = GeneratedPolicy(created.then(|| policy.clone()));
        let stacks = string_array(arguments, "baseline_easystack")?
            .into_iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        let baseline_tree = optional_path(arguments, "baseline_easyconfigs");
        let baseline_version = optional_string(arguments, "baseline_toolchain_version");
        if !stacks.is_empty() && (baseline_tree.is_some() || baseline_version.is_some()) {
            return Err(
                "baseline_easystack conflicts with baseline_easyconfigs and baseline_toolchain_version"
                    .into(),
            );
        }
        let commits_from = optional_path(arguments, "baseline_commits_from");
        if commits_from.is_some() && stacks.is_empty() {
            return Err("baseline_commits_from requires baseline_easystack".into());
        }
        let also_specs = string_array(arguments, "baseline_also_toolchain")?;
        if !also_specs.is_empty() && stacks.is_empty() {
            return Err("baseline_also_toolchain requires baseline_easystack".into());
        }
        let also = also_specs
            .iter()
            .map(|spec| {
                let (name, version) = spec.split_once('/').ok_or_else(|| {
                    format!("baseline_also_toolchain wants name/version, got {spec}")
                })?;
                Ok(Toolchain {
                    name: name.into(),
                    version: version.into(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        for path in &stacks {
            allow_tool_path("baseline_easystack", path)?;
        }
        if let Some(path) = baseline_tree.as_deref() {
            allow_tool_path("baseline_easyconfigs", path)?;
        }
        if let Some(path) = commits_from.as_deref() {
            allow_tool_path("baseline_commits_from", path)?;
        }
        for path in &easyconfigs {
            allow_tool_path("easyconfigs", path)?;
        }
        let stack_refs = stacks.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        let baseline = if stacks.is_empty() {
            match baseline_tree
                .as_deref()
                .or_else(|| easyconfigs.first().map(PathBuf::as_path))
            {
                Some(root) => BaselineSource::Tree {
                    root,
                    toolchain_version: baseline_version.as_deref(),
                },
                None => BaselineSource::None,
            }
        } else {
            BaselineSource::Easystacks {
                files: &stack_refs,
                commits_repo: commits_from.as_deref(),
                also_toolchains: &also,
            }
        };
        let filter_deps = string_array(arguments, "filter_deps")?;
        let jenkins_out = optional_path(arguments, "jenkins_build_list_out");
        let flags_from = string_array(arguments, "jenkins_flags_from")?;
        let gpu_systems = string_array(arguments, "jenkins_gpu_systems")?;
        let roots_only = optional_bool(arguments, "jenkins_roots_only");
        if jenkins_out.is_none()
            && (!flags_from.is_empty() || !gpu_systems.is_empty() || roots_only)
        {
            return Err(
                "jenkins_flags_from, jenkins_gpu_systems, and jenkins_roots_only require jenkins_build_list_out"
                    .into(),
            );
        }
        let mut previous = Vec::new();
        for path in &flags_from {
            let text = read_tool_file("jenkins_flags_from", Path::new(path))?;
            previous.extend(crate::jenkins::parse_build_list(&text));
        }
        let only = if roots_only {
            let value: Value = load_json_file(&policy).map_err(|error| error.to_string())?;
            let list = value
                .get("roots")
                .and_then(Value::as_array)
                .ok_or_else(|| format!("jenkins_roots_only needs roots in {}", policy.display()))?;
            Some(
                list.iter()
                    .filter_map(|root| root.as_str().map(str::to_string))
                    .collect(),
            )
        } else {
            None
        };
        let lock_out = output_path(arguments, "lock_out", "stack.lock.json")?;
        confine_write_if_active("lock_out", &lock_out)?;
        let sbom_out = optional_path(arguments, "sbom_out");
        if let Some(path) = sbom_out.as_deref() {
            confine_write_if_active("sbom_out", path)?;
        }
        let build_list_out = optional_path(arguments, "build_list_out");
        if let Some(path) = build_list_out.as_deref() {
            confine_write_if_active("build_list_out", path)?;
        }
        let stack_diff_out = optional_path(arguments, "stack_diff_out");
        if let Some(path) = stack_diff_out.as_deref() {
            confine_write_if_active("stack_diff_out", path)?;
        }
        if let Some(path) = jenkins_out.as_deref() {
            confine_write_if_active("jenkins_build_list_out", path)?;
        }
        let root_refs = easyconfigs.iter().map(PathBuf::as_path).collect::<Vec<_>>();
        let lock = solve_with_baseline_source(
            &root_refs,
            &policy,
            baseline,
            &lock_out,
            sbom_out.as_deref(),
            SolveExtraOut {
                build_list_out: build_list_out.as_deref(),
                stack_diff_out: stack_diff_out.as_deref(),
                build_list_excludes_baseline: optional_bool(
                    arguments,
                    "build_list_excludes_baseline",
                ),
                filter_deps: &filter_deps,
                jenkins_build_list_out: jenkins_out.as_deref(),
                jenkins: crate::jenkins::JenkinsOptions {
                    previous,
                    gpu_systems,
                    only,
                },
            },
        )
        .map_err(|error| error.to_string())?;
        if let Some(path) = optional_path(arguments, "dot_out") {
            confine_write_if_active("dot_out", &path)?;
            crate::sbom::write_solved_dependency_graph(&lock, &lock_out, &path)?;
        }
        Ok(json!({
            "lock": lock_out,
            "packages": lock.packages.len(),
            "solver": lock.solver.engine,
            "claims": {"resolves": true, "builds": false, "binary_verified": false}
        }))
    })();
    with_policy_warning(warning, result)
}

fn stack_sbom(arguments: &Value) -> Result<Value, String> {
    let lock_path = required_path(arguments, "lock")?;
    let out = output_path(arguments, "out", "stack.cdx.json")?;
    let backport_list = optional_path(arguments, "backport_list");
    let cve = string_array(arguments, "cve")?;
    let osv_cache = optional_path(arguments, "osv_cache");
    let reachability = optional_path(arguments, "reachability");
    if backport_list.is_none() && (!cve.is_empty() || osv_cache.is_some() || reachability.is_some())
    {
        return Err("--cve, --osv-cache, and --reachability need backport_list".into());
    }
    if backport_list.is_some() && cve.is_empty() && osv_cache.is_none() {
        return Err("backport_list needs cve or osv_cache".into());
    }
    let lock: StackLock = load_json_file(&lock_path).map_err(|error| error.to_string())?;
    confine_lock_recipes(&lock, &lock_path)?;
    let (sbom, stats) = lock_to_cyclonedx_from_recipes(&lock, &lock_path);
    write_json_pretty(&out, &sbom).map_err(|error| error.to_string())?;
    let components = sbom
        .get("components")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let mut body = json!({
        "components": components,
        "lock": lock_path,
        "out": out,
        "recipes_read": stats.recipes_read,
        "recipes_unreadable": stats.recipes_unreadable,
        "with_artifact_facts": stats.with_artifact_facts,
    });
    if let Some(path) = &backport_list {
        let document = crate::backport::backport_list(&crate::backport::BackportRequest {
            lock: &lock,
            lock_path: &lock_path,
            cves: &cve,
            osv_cache: osv_cache.as_deref(),
            reachability: reachability.as_deref(),
        })
        .map_err(|error| error.to_string())?;
        crate::backport::write_backport(path, &document).map_err(|error| error.to_string())?;
        body["listed"] = json!(document.listed);
        body["recorded"] = json!(document.recorded);
        body["stack"] = json!(document.stack_modules);
        body["backport_list"] = json!(path);
    }
    Ok(body)
}

fn workflow_error(error: anyhow::Error) -> String {
    format!("{error:#}")
}

fn recipe_easyblock_tool(arguments: &Value) -> Result<Value, String> {
    let name = optional_string(arguments, "name");
    let report =
        crate::workflows::recipe_easyblock(name.as_deref(), optional_bool(arguments, "charmap"))
            .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "class_name": report.class_name,
        "charmap": report.charmap,
    }))
}

fn recipe_templates_tool(arguments: &Value) -> Result<Value, String> {
    let name = optional_string(arguments, "name");
    let version = optional_string(arguments, "version");
    let report = crate::workflows::recipe_templates(
        name.as_deref(),
        version.as_deref(),
        optional_bool(arguments, "export"),
    )
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "document": report.document,
    }))
}

fn recipe_hierarchy_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::workflows::recipe_hierarchy(optional_bool(arguments, "export"))
        .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "document": report.document,
    }))
}

fn stack_order_tool(arguments: &Value) -> Result<Value, String> {
    let roots = string_array(arguments, "root")?;
    if roots.is_empty() {
        return Err("argument root requires at least one value".into());
    }
    let report = crate::workflows::stack_order(&crate::workflows::StackOrderRequest {
        easyconfigs: path_array(arguments, "easyconfigs")?,
        roots,
        out: output_path(arguments, "out", crate::workflows::STACK_ORDER_OUT)?,
        oldest: optional_bool(arguments, "oldest"),
        easystack_out: optional_path(arguments, "easystack_out"),
        build_list_out: optional_path(arguments, "build_list_out"),
        hashes_out: optional_path(arguments, "hashes_out"),
        filter_deps: filter_dep_specs(arguments)?,
        installed: optional_paths(arguments, "installed")?,
    })
    .map_err(workflow_error)?;
    let multiple = report
        .multiple
        .iter()
        .map(|(name, builds)| json!({"name": name, "builds": builds}))
        .collect::<Vec<_>>();
    let hashes = report.hashes.as_ref().map(|hashes| {
        json!({
            "path": hashes.path,
            "modules": hashes.modules,
            "incomplete": hashes.incomplete,
        })
    });
    Ok(json!({
        "text": report.stdout,
        "out": report.out,
        "builds": report.builds,
        "multiple": multiple,
        "easystack": report.easystack,
        "build_list": report.build_list,
        "hashes": hashes,
        "installed": report.installed_modules,
    }))
}

/// `version`, or with `latest` the version `package latest` decides.
fn bump_version_argument(arguments: &Value) -> Result<Option<String>, String> {
    if !optional_bool(arguments, "latest") {
        return Ok(optional_string(arguments, "version"));
    }
    if optional_string(arguments, "version").is_some() {
        return Err("latest and version cannot both be set".into());
    }
    let source = required_path(arguments, "source")?;
    let ec =
        crate::eb_parse::resolve_easyconfig_file(&source).map_err(|error| error.to_string())?;
    let overrides = crate::upstream::load_overrides(&path_array(arguments, "overrides")?)
        .map_err(workflow_error)?;
    let report = crate::upstream::latest(&ec, &overrides, &crate::registry::UreqClient)
        .map_err(workflow_error)?;
    crate::upstream::bump_version(&report).map_err(workflow_error)
}

fn package_latest_tool(arguments: &Value) -> Result<Value, String> {
    let overrides = crate::upstream::load_overrides(&path_array(arguments, "overrides")?)
        .map_err(workflow_error)?;
    let mut reports = Vec::new();
    for source in path_array(arguments, "source")? {
        let ec =
            crate::eb_parse::resolve_easyconfig_file(&source).map_err(|error| error.to_string())?;
        reports.push(
            crate::upstream::latest(&ec, &overrides, &crate::registry::UreqClient)
                .map_err(workflow_error)?,
        );
    }
    let text = if optional_bool(arguments, "json") {
        serde_json::to_string_pretty(&reports).map_err(|error| error.to_string())?
    } else {
        reports.iter().map(crate::upstream::render_text).collect()
    };
    Ok(json!({
        "text": text,
        "reports": reports,
    }))
}

/// A comma-separated `filter_deps` string, as the CLI flag takes it.
fn filter_deps_argument(arguments: &Value) -> Vec<String> {
    optional_string(arguments, "filter_deps")
        .map(|text| {
            text.split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn stack_gap_tool(arguments: &Value) -> Result<Value, String> {
    let installed = optional_paths(arguments, "installed")?;
    if installed.is_empty() {
        return Err("argument installed requires at least one path".to_string());
    }
    let run = crate::site_commands::run_stack_gap(&crate::site_commands::StackGapRequest {
        site: optional_paths(arguments, "site")?,
        older: optional_paths(arguments, "older")?,
        installed,
        easyconfigs: path_array(arguments, "easyconfigs")?,
        generation: required_string(arguments, "generation")?,
        exclude_file: optional_path(arguments, "exclude_file"),
        filter_deps: filter_deps_argument(arguments),
        open_layer: optional_paths(arguments, "open_layer")?,
        open_easyconfigs: optional_paths(arguments, "open_easyconfigs")?,
        eessi_version: optional_string(arguments, "eessi_version"),
        out_dir: required_path(arguments, "out_dir")?,
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": run.summary(),
        "out_dir": run.out_dir,
        "rows": run.rows.len(),
    }))
}

fn stack_shadow_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::shadow::run(&crate::shadow::ShadowRequest {
        easyconfigs: path_array(arguments, "easyconfigs")?,
        base: path_array(arguments, "base")?,
        json: optional_bool(arguments, "json"),
    })
    .map_err(workflow_error)?;
    if let Some(message) = report.failure() {
        return Err(format!("{}\n{message}", report.stdout));
    }
    Ok(json!({
        "text": report.stdout,
        "same": report.count(crate::shadow::SHADOW_SAME),
        "different": report.count(crate::shadow::SHADOW_DIFFERENT),
        "unversioned": report.count(crate::shadow::SHADOW_UNVERSIONED),
        "recipes": report.recipes,
        "base": report.base_names,
    }))
}

fn stack_buildenv_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::buildenv::run_buildenv(&crate::buildenv::BuildenvRequest {
        build_lists: path_array(arguments, "build_list")?,
        installed: optional_paths(arguments, "installed")?,
        json: optional_bool(arguments, "json"),
        strict: optional_bool(arguments, "strict"),
    })
    .map_err(workflow_error)?;
    if let Some(message) = report.failure() {
        return Err(format!("{}\n{message}", report.stdout));
    }
    Ok(json!({
        "text": report.stdout,
        "toolchains": report.toolchains,
        "missing": report.missing,
    }))
}

fn stack_provided_tool(arguments: &Value) -> Result<Value, String> {
    let json = optional_bool(arguments, "json");
    let format = match optional_string(arguments, "format") {
        Some(value) if !json => {
            crate::provided::ProvidedFormat::parse(&value).map_err(workflow_error)?
        }
        _ => crate::provided::ProvidedFormat::Text,
    };
    let report = crate::provided::run_provided(&crate::provided::ProvidedRequest {
        build_lists: path_array(arguments, "build_list")?,
        installed: optional_paths(arguments, "installed")?,
        baseline_lock: optional_path(arguments, "baseline_lock"),
        allow: string_array(arguments, "allow")?,
        family_locks: optional_paths(arguments, "family_lock")?,
        licensed: string_array(arguments, "licensed")?,
        licensed_file: optional_path(arguments, "licensed_file"),
        ledger: optional_path(arguments, "ledger"),
        require_route: optional_bool(arguments, "require_route"),
        generation: optional_string(arguments, "generation"),
        json,
        format,
        strict: optional_bool(arguments, "strict"),
    })
    .map_err(workflow_error)?;
    if let Some(message) = report.failure() {
        return Err(format!("{}\n{message}", report.stdout));
    }
    Ok(json!({
        "text": report.stdout,
        "hits": report.hits.len(),
        "unparsed": report.unparsed.len(),
        "allowed": report.allowed,
        "provided": report.provided,
        "toolchain": report.toolchain.len(),
        "hooks": report.hooks.len(),
        "family": report.family.len(),
        "licensed": report.licensed.len(),
        "kept": report.kept.len(),
        "moved": report.moved.len(),
        "annotations": report.annotations.len(),
    }))
}

fn stack_capacity_tool(arguments: &Value) -> Result<Value, String> {
    let path = required_path(arguments, "snapshot")?;
    let bytes =
        std::fs::read(&path).map_err(|error| format!("snapshot {}: {error}", path.display()))?;
    let request = crate::planning_capacity::CapacityRequest {
        partition: required_string(arguments, "partition")?,
        host_target: required_string(arguments, "target")?,
        features: string_array(arguments, "feature")?.into_iter().collect(),
        cpus: optional_u64(arguments, "cpus")?.ok_or("cpus is required")?,
        memory_mib: optional_u64(arguments, "memory_mib")?.ok_or("memory_mib is required")?,
        gpus: optional_u64(arguments, "gpus")?.unwrap_or(0),
        gpu_type: optional_string(arguments, "gpu_type"),
        exclusive_node: arguments
            .get("exclusive_node")
            .map(|value| value.as_bool().ok_or("exclusive_node must be boolean"))
            .transpose()?,
        max_slots_per_node: optional_u64(arguments, "max_slots_per_node")?,
    };
    let evaluated_at =
        crate::site_commands::generated_at(optional_string(arguments, "generated_at"), false)
            .map_err(workflow_error)?;
    crate::planning_capacity::inspect(
        &bytes,
        &request,
        &evaluated_at,
        optional_u64(arguments, "max_age_seconds")?.unwrap_or(300),
    )
    .map_err(workflow_error)
}

fn stack_shard_tool(arguments: &Value) -> Result<Value, String> {
    let shards = optional_u64(arguments, "shards")?.ok_or("shards is required")?;
    let request = crate::site_commands::StackShardRequest {
        build_list: required_path(arguments, "build_list")?,
        easyconfigs: path_array(arguments, "easyconfigs")?,
        commit_trees: string_array(arguments, "commit_tree")?,
        pr_trees: string_array(arguments, "pr_tree")?,
        commit_cache: optional_path(arguments, "commit_cache"),
        installed: path_array(arguments, "installed")?,
        installed_modules_dirs: path_array(arguments, "installed_modules_dir")?,
        shards: usize::try_from(shards).map_err(|error| format!("shards: {error}"))?,
        weights: optional_path(arguments, "weights"),
        default_weight: optional_u64(arguments, "default_weight")?.unwrap_or(1),
        filter_deps: filter_deps_argument(arguments),
        generated_at: optional_string(arguments, "generated_at"),
        out_dir: required_path(arguments, "out_dir")?,
        inode_quota: optional_u64(arguments, "inode_quota")?,
        inode_footprints: optional_path(arguments, "inode_footprints"),
        inode_margin: optional_u64(arguments, "inode_margin")?
            .unwrap_or(crate::inode_budget::DEFAULT_MARGIN),
        inode_line_overhead: optional_u64(arguments, "inode_line_overhead")?
            .unwrap_or(crate::inode_budget::DEFAULT_LINE_OVERHEAD),
        lift_cpu_prerequisites: optional_bool(arguments, "lift_cpu_prerequisites"),
    };
    let sources = crate::site_commands::StackShardSources {
        easyconfigs_repo: optional_path(arguments, "easyconfigs_repo"),
        materialize: optional_bool(arguments, "materialize"),
        build_robot_paths: string_array(arguments, "build_robot_path")?,
    };
    let run = crate::site_commands::run_stack_shard_sources_storage(
        &request,
        &sources,
        optional_path(arguments, "storage_policy").as_deref(),
    )
    .map_err(workflow_error)?;
    Ok(json!({
        "text": run.summary(),
        "shards": run.shards,
        "prelude": run.prelude,
        "cpu_prerequisites": run.cpu_prerequisites,
        "lift_cpu_prerequisites": run.lift_cpu_prerequisites,
        "lines": run.lines,
        "max_concurrent_shards": run.max_concurrent,
        "opaque": run.opaque,
        "warnings": run.warnings,
    }))
}

fn stack_footprints_tool(arguments: &Value) -> Result<Value, String> {
    let request = crate::inode_budget::FootprintsRequest {
        ledgers: optional_paths(arguments, "ledger")?,
        tables: optional_paths(arguments, "table")?,
        out: required_path(arguments, "out")?,
        generated_at: optional_string(arguments, "generated_at"),
    };
    let run = crate::inode_budget::run_stack_footprints(&request).map_err(workflow_error)?;
    Ok(json!({
        "text": run.summary(),
        "packages": run.packages,
        "ledger": run.from_ledger,
        "table": run.from_table,
        "class": run.from_class,
        "records": run.records,
    }))
}

fn stack_schedule_tool(arguments: &Value) -> Result<Value, String> {
    let workers = optional_u64(arguments, "workers")?.ok_or("workers is required")?;
    let mem_mb = optional_u64(arguments, "mem_mb")?;
    let profiles = optional_path(arguments, "profiles");
    let nodes = match optional_u64(arguments, "cores")? {
        Some(cores) => Some(crate::schedule_run::ScheduleNodes {
            cores: u32::try_from(cores).map_err(|error| format!("cores: {error}"))?,
            mem_mb,
            profiles,
        }),
        None if mem_mb.is_some() || profiles.is_some() => {
            return Err("mem_mb and profiles need cores".to_string())
        }
        None => None,
    };
    let report = crate::schedule_run::run_stack_schedule_on(
        &required_path(arguments, "plan_dir")?,
        usize::try_from(workers).map_err(|error| format!("workers: {error}"))?,
        nodes.as_ref(),
    )
    .map_err(workflow_error)?;
    let text = if optional_bool(arguments, "json") {
        serde_json::to_string(&report).map_err(|error| error.to_string())?
    } else {
        report.summary()
    };
    let mut result = serde_json::to_value(&report).map_err(|error| error.to_string())?;
    result["text"] = Value::String(text);
    Ok(result)
}

fn stack_progress_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::schedule_run::run_stack_progress(&required_path(arguments, "plan_dir")?)
        .map_err(workflow_error)?;
    let text = if optional_bool(arguments, "json") {
        serde_json::to_string(&report).map_err(|error| error.to_string())?
    } else {
        report.summary()
    };
    let mut result = serde_json::to_value(&report).map_err(|error| error.to_string())?;
    result["lines"] = json!(report.lines());
    result["text"] = Value::String(text);
    Ok(result)
}

/// `stack next` exits 75, 76 or 77 for wait, complete and stuck. A tool call
/// has no exit status, so those answers are results: `status` names the
/// answer and `exit_code` carries the status the command exits with.
fn stack_next_tool(arguments: &Value) -> Result<Value, String> {
    let workers = optional_u64(arguments, "workers")?.ok_or("workers is required")?;
    let done = optional_string(arguments, "done");
    let failed = optional_string(arguments, "failed");
    let seconds = optional_u64(arguments, "seconds")?;
    let report = match (done, failed) {
        (Some(_), Some(_)) => return Err("done and failed do not go together".to_string()),
        (Some(task), None) => Some(crate::schedule_run::Report::Done { task, seconds }),
        (None, _) if seconds.is_some() => return Err("seconds needs done".to_string()),
        (None, Some(task)) => Some(crate::schedule_run::Report::Failed { task }),
        (None, None) => None,
    };
    let request = crate::schedule_run::NextRequest {
        plan_dir: required_path(arguments, "plan_dir")?,
        worker: required_string(arguments, "worker")?,
        workers: usize::try_from(workers).map_err(|error| format!("workers: {error}"))?,
        report,
        retry: string_array(arguments, "retry")?,
        stop: optional_bool(arguments, "stop"),
        lock_kind: match optional_string(arguments, "lock_kind") {
            None => crate::inode_budget::LockKind::Auto,
            Some(name) => crate::inode_budget::LockKind::parse(&name).map_err(|e| e.to_string())?,
        },
        lock_wait_s: optional_u64(arguments, "lock_wait")?.unwrap_or(60),
        now: optional_string(arguments, "now"),
    };
    let run = crate::schedule_run::run_stack_next(&request).map_err(workflow_error)?;
    let text = if optional_bool(arguments, "json") {
        serde_json::to_string(&run).map_err(|error| error.to_string())?
    } else {
        run.summary()
    };
    let mut result = serde_json::to_value(&run).map_err(|error| error.to_string())?;
    result["text"] = Value::String(text);
    result["exit_code"] = json!(run.exit_code());
    if let Some(line) = run.line() {
        result["line"] = Value::String(line);
    }
    Ok(result)
}

/// `stack fill` exits 75, 76 or 77 for wait, complete and stuck. A tool call
/// has no exit status, so those answers are results: `status` names the
/// answer and `exit_code` carries the status the command exits with.
fn stack_fill_tool(arguments: &Value) -> Result<Value, String> {
    let cores = optional_u32(arguments, "cores")?.ok_or("cores is required")?;
    let mut ended: Vec<crate::schedule_run::Ended> = Vec::new();
    for done in string_array(arguments, "done")? {
        // A suffix after the last `=` that is a whole number is the build
        // time; any other entry is a task id as it stands.
        let (task, seconds) = match done.rsplit_once('=') {
            Some((task, seconds)) => match seconds.parse::<u64>() {
                Ok(seconds) => (task.to_string(), Some(seconds)),
                Err(_) => (done.clone(), None),
            },
            None => (done.clone(), None),
        };
        ended.push(crate::schedule_run::Ended {
            task,
            built: true,
            seconds,
        });
    }
    for task in string_array(arguments, "failed")? {
        ended.push(crate::schedule_run::Ended {
            task,
            built: false,
            seconds: None,
        });
    }
    let request = crate::schedule_run::FillRequest {
        plan_dir: required_path(arguments, "plan_dir")?,
        worker: required_string(arguments, "worker")?,
        cores,
        mem_mb: optional_u64(arguments, "mem_mb")?,
        seconds_left: optional_u64(arguments, "seconds_left")?,
        profiles: optional_path(arguments, "profiles"),
        ended,
        retry: string_array(arguments, "retry")?,
        stop: optional_bool(arguments, "stop"),
        lease_s: optional_u64(arguments, "lease")?,
        lock_kind: match optional_string(arguments, "lock_kind") {
            None => crate::inode_budget::LockKind::Auto,
            Some(name) => crate::inode_budget::LockKind::parse(&name).map_err(|e| e.to_string())?,
        },
        lock_wait_s: optional_u64(arguments, "lock_wait")?.unwrap_or(60),
        now: optional_string(arguments, "now"),
    };
    let run = crate::schedule_run::run_stack_fill(&request).map_err(workflow_error)?;
    let text = if optional_bool(arguments, "json") {
        serde_json::to_string(&run).map_err(|error| error.to_string())?
    } else {
        run.summary()
    };
    let mut result = serde_json::to_value(&run).map_err(|error| error.to_string())?;
    result["text"] = Value::String(text);
    result["exit_code"] = json!(run.exit_code());
    let lines = run.lines();
    if !lines.is_empty() {
        result["lines"] = json!(lines);
    }
    Ok(result)
}

/// The CLI's quota and scheduler reads run a program (mmlsquota, squeue).
/// The CLI takes them from the operator who types them; a tool call is not
/// that operator. `quota_cmd` and `live_jobs_cmd` were shell command lines
/// and stay refused.
fn refuse_admit_commands(arguments: &Value) -> Result<(), String> {
    for (name, instead) in [
        ("quota_gpfs", "quota_json"),
        ("quota_user", "quota_json"),
        ("mmlsquota", "quota_json"),
        ("quota_cmd", "quota_json"),
        ("live_jobs_user", "live_jobs"),
        ("live_jobs_skip", "live_jobs"),
        ("squeue", "live_jobs"),
        ("live_jobs_cmd", "live_jobs"),
    ] {
        if arguments.get(name).is_some_and(|value| !value.is_null()) {
            return Err(format!("{name} is not available over MCP; pass {instead}"));
        }
    }
    Ok(())
}

fn stack_admit_tool(arguments: &Value) -> Result<Value, String> {
    refuse_admit_commands(arguments)?;
    let live_jobs = match arguments.get("live_jobs") {
        None | Some(Value::Null) => None,
        Some(_) => Some(string_array(arguments, "live_jobs")?),
    };
    // `stack admit` reads the quota from standard input for `-`. The
    // standard input of the server carries the protocol, so a call names a file.
    let quota_json = match optional_path(arguments, "quota_json") {
        Some(path) if path != Path::new("-") => path,
        _ => {
            return Err(
                "quota_json is required over MCP and names a file; a tool call does not read standard input"
                    .to_string(),
            );
        }
    };
    let request = crate::inode_budget::AdmitRequest {
        quota_json: Some(quota_json),
        quota_gpfs: None,
        lock: optional_path(arguments, "lock"),
        lock_kind: match optional_string(arguments, "lock_kind") {
            None => crate::inode_budget::LockKind::default(),
            Some(name) => crate::inode_budget::LockKind::parse(&name).map_err(|e| e.to_string())?,
        },
        lock_timeout_s: optional_u64(arguments, "lock_timeout_s")?
            .unwrap_or(crate::inode_budget::DEFAULT_LOCK_TIMEOUT_S),
        unknown_reserve: optional_u64(arguments, "unknown_reserve")?.unwrap_or(0),
        drop_stale: optional_bool(arguments, "drop_stale"),
        footprint: optional_u64(arguments, "footprint")?.ok_or("footprint is required")?,
        job: required_string(arguments, "job")?,
        reservations: required_path(arguments, "reservations")?,
        shared_reservations: optional_bool(arguments, "shared_reservations"),
        margin: optional_u64(arguments, "margin")?.unwrap_or(crate::inode_budget::DEFAULT_MARGIN),
        live_jobs,
        live_jobs_squeue: None,
        ts: optional_string(arguments, "ts"),
    };
    let report = crate::inode_budget::run_stack_admit(&request).map_err(workflow_error)?;
    let mut result: Value =
        serde_json::from_str(&report.line).map_err(|error| error.to_string())?;
    result["text"] = Value::String(report.line.clone());
    Ok(result)
}

fn stack_batch_tool(arguments: &Value) -> Result<Value, String> {
    let mut roots = string_array(arguments, "root")?;
    if let Some(path) = optional_path(arguments, "roots_file") {
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("roots_file {}: {error}", path.display()))?;
        roots.extend(
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(String::from),
        );
    }
    let size = optional_u64(arguments, "size")?.unwrap_or(3);
    let request = crate::site_commands::StackBatchRequest {
        roots,
        easyconfigs: path_array(arguments, "easyconfigs")?,
        commit_trees: string_array(arguments, "commit_tree")?,
        installed: required_path(arguments, "installed")?,
        installed_modulerc: path_array(arguments, "installed_modulerc")?,
        open_prs: path_array(arguments, "open_prs")?,
        open_repo: optional_string(arguments, "open_repo"),
        eessi_version: required_string(arguments, "eessi_version")?,
        easybuild_version: required_string(arguments, "easybuild_version")?,
        generation: required_string(arguments, "generation")?,
        filter_deps: filter_deps_argument(arguments),
        allow_versions: string_array(arguments, "allow_versions")?,
        size: usize::try_from(size).map_err(|error| format!("size: {error}"))?,
        easyconfigs_repo: optional_path(arguments, "easyconfigs_repo"),
        generated_at: optional_string(arguments, "generated_at"),
        arches: string_array(arguments, "arch")?,
        unsupported: optional_path(arguments, "unsupported"),
        known_failures: optional_path(arguments, "known_failures"),
        oom_profile: optional_path(arguments, "oom_profile"),
        oom_resources: optional_path(arguments, "oom_resources"),
        command_line: batch_command_line(arguments),
        out_dir: required_path(arguments, "out_dir")?,
    };
    let run = crate::site_commands::run_stack_batch(&request).map_err(workflow_error)?;
    Ok(json!({
        "text": run.summary(),
        "out_dir": run.out_dir,
        "batches": run.plan.batches.len(),
        "waits": run.plan.waits.len(),
        "digest": run.digest,
    }))
}

/// The `eb-stack stack batch` command an MCP call amounts to, for
/// `reproduce.sh`.
fn batch_command_line(arguments: &Value) -> String {
    let mut words = vec!["eb-stack".to_string(), "stack".into(), "batch".into()];
    let flags = [
        ("root", "--root"),
        ("roots_file", "--roots-file"),
        ("easyconfigs", "--easyconfigs"),
        ("commit_tree", "--commit-tree"),
        ("installed", "--installed"),
        ("installed_modulerc", "--installed-modulerc"),
        ("open_prs", "--open-prs"),
        ("open_repo", "--open-repo"),
        ("eessi_version", "--eessi-version"),
        ("easybuild_version", "--easybuild-version"),
        ("generation", "--generation"),
        ("filter_deps", "--filter-deps"),
        ("allow_versions", "--allow-versions"),
        ("size", "--size"),
        ("easyconfigs_repo", "--easyconfigs-repo"),
        ("generated_at", "--generated-at"),
        ("arch", "--arch"),
        ("unsupported", "--unsupported"),
        ("known_failures", "--known-failures"),
        ("oom_profile", "--oom-profile"),
        ("oom_resources", "--oom-resources"),
        ("out_dir", "--out-dir"),
    ];
    for (key, flag) in flags {
        let values: Vec<String> = match arguments.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map_or_else(|| item.to_string(), String::from))
                .collect(),
            Some(Value::String(text)) => vec![text.clone()],
            Some(Value::Null) | None => Vec::new(),
            Some(other) => vec![other.to_string()],
        };
        for value in values {
            words.push(flag.to_string());
            words.push(crate::target::shell_quote(&value));
        }
    }
    words.join(" ")
}

fn stack_arch_tool(arguments: &Value) -> Result<Value, String> {
    let probe_sources = optional_bool(arguments, "probe_sources");
    let probe_retries = optional_u64(arguments, "probe_retries")?.unwrap_or(2) as u32;
    let probe_timeout_s = optional_u64(arguments, "probe_timeout_s")?.unwrap_or(8);
    let report = crate::arch_support::run_arch_check(&crate::arch_support::ArchCheckRequest {
        arches: string_array(arguments, "arch")?,
        easystacks: path_array(arguments, "easystack")?,
        easyconfigs: optional_paths(arguments, "easyconfigs")?,
        installed: string_array(arguments, "installed")?,
        additional: string_array(arguments, "additional_arch")?,
        unsupported: optional_path(arguments, "unsupported"),
        source_probe: probe_sources.then(|| crate::arch_support::SourceProbeRequest {
            retries: probe_retries,
            timeout: std::time::Duration::from_secs(probe_timeout_s),
        }),
    })
    .map_err(workflow_error)?;
    let failed = !report.parse_failed.is_empty()
        || !report.unsupported.is_empty()
        || !report.flagged.is_empty()
        || !report.source_findings.is_empty();
    if failed {
        return Err(report
            .parse_failed
            .iter()
            .chain(report.unsupported.iter())
            .chain(report.flagged.iter())
            .chain(report.source_findings.iter())
            .cloned()
            .collect::<Vec<_>>()
            .join("\n"));
    }
    Ok(json!({
        "text": report.stdout,
        "parse_failed": report.parse_failed,
        "unsupported": report.unsupported,
        "flagged": report.flagged,
        "source_findings": report.source_findings,
    }))
}

fn stack_files_tool(arguments: &Value) -> Result<Value, String> {
    let report =
        crate::file_presence::run_file_presence(&crate::file_presence::FilePresenceRequest {
            easystacks: path_array(arguments, "easystack")?,
            easyconfigs: optional_paths(arguments, "easyconfigs")?,
            commit_trees: string_array(arguments, "commit_tree")?,
            easyconfigs_repo: optional_path(arguments, "easyconfigs_repo"),
            sourcepaths: optional_paths(arguments, "sourcepath")?,
            path_maps: string_array(arguments, "path_map")?,
        })
        .map_err(workflow_error)?;
    if !report.missing.is_empty() {
        return Err(report
            .missing
            .iter()
            .map(|missing| missing.message.clone())
            .collect::<Vec<_>>()
            .join("\n"));
    }
    Ok(json!({
        "text": report.stdout,
        "missing": report.missing,
        "no_url": report.no_url,
        "unchecked": report.unchecked,
        "easyconfigs": report.checked,
        "files": report.files,
    }))
}

fn stack_generation_tool(arguments: &Value) -> Result<Value, String> {
    use crate::generation_lint::{run_generation_lint, FindingKind, GenerationLintRequest};
    let report = run_generation_lint(&GenerationLintRequest {
        easystacks: optional_paths(arguments, "easystack")?,
        prs: optional_paths(arguments, "pr")?,
        eessi_version: optional_string(arguments, "eessi_version"),
        deployed: optional_paths(arguments, "deployed")?,
        allow_versions: string_array(arguments, "allow_versions")?,
        generations: optional_path(arguments, "generations"),
    })
    .map_err(workflow_error)?;
    if !report.findings.is_empty() {
        return Err(report
            .findings
            .iter()
            .map(|f| f.message.as_str())
            .collect::<Vec<_>>()
            .join("\n"));
    }
    Ok(json!({
        "text": report.stdout,
        "outside": report.of(FindingKind::Outside),
        "mixed": report.of(FindingKind::Mixed),
        "versions": report.of(FindingKind::Versions),
        "filename": report.of(FindingKind::FileName),
    }))
}

fn stack_cuda_cc_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::cuda_cc::run_cuda_cc_check(&crate::cuda_cc::CudaCcRequest {
        easystacks: path_array(arguments, "easystack")?,
        easyconfigs: path_array(arguments, "easyconfigs")?,
        targets: string_array(arguments, "target")?,
        cuda_table: optional_path(arguments, "cuda_table"),
        accelerator_targets: optional_path(arguments, "accelerator_targets"),
        easyblock_map: optional_path(arguments, "easyblock_map"),
    })
    .map_err(workflow_error)?;
    if !report.findings.is_empty() {
        return Err(report.findings.join("\n"));
    }
    Ok(json!({
        "text": report.stdout,
        "findings": report.findings,
    }))
}

fn stack_known_failures_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::arch_known_failures::run_known_failures(
        &crate::arch_known_failures::KnownFailuresRequest {
            arches: string_array(arguments, "arch")?,
            easystacks: path_array(arguments, "easystack")?,
            easyconfigs: optional_paths(arguments, "easyconfigs")?,
            installed: optional_path(arguments, "installed"),
            known_failures: optional_path(arguments, "known_failures"),
            eessi_version: optional_string(arguments, "eessi_version"),
            easybuild_version: optional_string(arguments, "easybuild_version"),
        },
    )
    .map_err(workflow_error)?;
    if optional_bool(arguments, "strict") {
        if let Some(error) = report.strict_error() {
            return Err(error);
        }
    }
    Ok(json!({
        "text": report.stdout,
        "hits": report.hits,
    }))
}

fn stack_oom_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::oom_profile::run_oom_check(&crate::oom_profile::OomCheckRequest {
        arches: string_array(arguments, "arch")?,
        easystacks: optional_paths(arguments, "easystack")?,
        easyconfigs: optional_paths(arguments, "easyconfigs")?,
        installed: optional_path(arguments, "installed"),
        profile: optional_path(arguments, "profile"),
        resources: optional_path(arguments, "resources"),
        nodes: string_array(arguments, "node")?,
        job_memory: optional_path(arguments, "job_memory"),
        hooks: optional_path(arguments, "hooks"),
        parallel: optional_u32(arguments, "parallel")?,
        max_parallel: optional_u32(arguments, "max_parallel")?,
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "warnings": report
            .warnings
            .iter()
            .map(|warning| json!({
                "file": warning.file,
                "target": warning.partition.target,
                "instance": warning.partition.instance,
                "node": warning.partition.node,
                "parallel": warning.parallel.level,
                "peak_gib": warning.peak_gib,
                "memory_gib": warning.partition.memory_gib,
                "message": warning.message(),
                "remedies": warning.remedies,
            }))
            .collect::<Vec<_>>(),
        "fits": report.fits,
        "builds": report.builds,
        "nodes": report.partitions,
        "unknown_arch": report.unknown_arches,
        "factor_warnings": report.factor_warnings,
        "hook_warnings": report.hook_warnings,
    }))
}

fn stack_bot_classify_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::bot_result::run_bot_classify(&crate::bot_result::BotClassifyRequest {
        files: path_array(arguments, "files")?,
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "jobs": report.jobs,
        "counts": report.counts(),
    }))
}

fn stack_easystack_tool(arguments: &Value) -> Result<Value, String> {
    let options = string_array(arguments, "option")?;
    let lock = optional_path(arguments, "lock");
    let build_lists = optional_paths(arguments, "build_list")?;
    let route = optional_string(arguments, "route");
    let exclude_site_only = optional_bool(arguments, "exclude_site_only");
    let licensed = string_array(arguments, "licensed")?;
    let licensed_file = optional_path(arguments, "licensed_file");
    let repository =
        optional_string(arguments, "repository").unwrap_or_else(|| "software.eessi.io".into());
    let report = match optional_string(arguments, "eessi_version") {
        Some(eessi_version) => {
            crate::workflows::stack_easystack_eessi(&crate::workflows::StackEasystackEessiRequest {
                lock,
                build_lists,
                out_dir: required_path(arguments, "out_dir")?,
                eessi_version,
                easybuild_version: required_string(arguments, "easybuild_version")?,
                generation: required_string(arguments, "generation")?,
                repository,
                options,
                route,
                exclude_site_only,
                licensed,
                licensed_file,
            })
        }
        None => crate::workflows::stack_easystack(&crate::workflows::StackEasystackRequest {
            lock,
            build_lists,
            out: output_path(arguments, "out", crate::workflows::STACK_EASYSTACK_OUT)?,
            options,
            route,
            exclude_site_only,
            licensed,
            licensed_file,
        }),
    }
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "out": report.out,
        "entries": report.entries,
        "packages": report.packages,
    }))
}

fn stack_from_commit_tool(arguments: &Value) -> Result<Value, String> {
    if optional_bool(arguments, "rewrite") {
        // `rewrite` edits each easystack in place.
        for path in optional_paths(arguments, "easystack")? {
            confine_write("easystack", &path)?;
        }
    }
    let report = crate::from_commit::check(&crate::from_commit::FromCommitRequest {
        easystacks: path_array(arguments, "easystack")?,
        easyconfigs_repo: optional_path(arguments, "easyconfigs_repo"),
        easyblocks_repo: optional_path(arguments, "easyblocks_repo"),
        easybuild_version: optional_string(arguments, "easybuild_version"),
        json: optional_bool(arguments, "json"),
        rewrite: optional_bool(arguments, "rewrite"),
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "rewritten": report.rewritten,
        "released": report.released,
        "newer": report.newer,
        "unknown": report.unknown,
        "pins": report.document["pins"].clone(),
    }))
}

fn stack_sections_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::workflows::stack_sections(&crate::workflows::StackSectionsRequest {
        list: required_path(arguments, "list")?,
        from: required_path(arguments, "from")?,
        unfiled: optional_string(arguments, "unfiled")
            .unwrap_or_else(|| crate::workflows::STACK_SECTIONS_UNFILED.to_string()),
        out: required_path(arguments, "out")?,
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "out": report.out,
        "sections": report.sections,
        "of": report.of,
    }))
}

fn repro_summary_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::workflows::repro_summary(&crate::workflows::ReproSummaryRequest {
        scores: required_path(arguments, "scores")?,
        ratchet: optional_path(arguments, "ratchet"),
        json: optional_bool(arguments, "json"),
    })
    .map_err(workflow_error)?;
    if !report.violations.is_empty() {
        let mut message = format!("{} ratchet violation(s)", report.violations.len());
        for violation in &report.violations {
            message.push_str(&format!("\nratchet: {violation}"));
        }
        return Err(message);
    }
    Ok(json!({
        "text": report.stdout(),
    }))
}

fn ledger_append_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::ledger::append(&crate::ledger::AppendRequest {
        log: required_path(arguments, "log")?,
        record: required_path(arguments, "record")?,
        expect_head: optional_path(arguments, "expect_head"),
        key: optional_path(arguments, "key"),
        head_out: optional_path(arguments, "head_out"),
        tiles: optional_path(arguments, "tiles"),
        origin: optional_string(arguments, "origin"),
    })
    .map_err(workflow_error)?;
    let mut text = format!("{}\n{}", report.summary(), report.tiles.summary());
    if let Some(checkpoint) = &report.checkpoint {
        text.push('\n');
        text.push_str(&checkpoint.summary());
    }
    Ok(json!({
        "text": text,
        "index": report.index,
        "id": report.id,
        "size": report.head.size,
        "root": report.head.root,
        "signed": report.signed,
        "replayed": report.replayed,
        "tiles": report.tiles,
        "checkpoint": report.checkpoint,
    }))
}

fn ledger_head_tool(arguments: &Value) -> Result<Value, String> {
    let out = required_path(arguments, "out")?;
    let report = crate::ledger::sign_head(&crate::ledger::HeadRequest {
        log: required_path(arguments, "log")?,
        key: required_path(arguments, "key")?,
        out: out.clone(),
        ts: optional_string(arguments, "ts"),
        tiles: optional_path(arguments, "tiles"),
        origin: optional_string(arguments, "origin"),
    })
    .map_err(workflow_error)?;
    let mut text = format!(
        "signed head size {} root {} at {} to {}",
        report.head.size,
        report.head.root,
        report.head.ts,
        out.display()
    );
    if let Some(checkpoint) = &report.checkpoint {
        text.push('\n');
        text.push_str(&checkpoint.summary());
    }
    Ok(json!({
        "text": text,
        "head": report.head,
        "tiles": report.tiles,
        "checkpoint": report.checkpoint,
    }))
}

fn ledger_tiles_tool(arguments: &Value) -> Result<Value, String> {
    let log = required_path(arguments, "log")?;
    let entries = crate::ledger::read_log(&log).map_err(workflow_error)?;
    let dir = crate::ledger_tiles::tiles_dir(&log, optional_path(arguments, "tiles").as_deref());
    let report = crate::ledger_tiles::sync(&entries, &dir).map_err(workflow_error)?;
    Ok(json!({
        "text": report.summary(),
        "tiles": report,
    }))
}

fn ledger_find_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::ledger_tiles::find(&crate::ledger_tiles::FindRequest {
        log: required_path(arguments, "log")?,
        tiles: optional_path(arguments, "tiles"),
        keys: string_array(arguments, "keys")?,
        public_key: required_path(arguments, "public_key")?,
        origin: optional_string(arguments, "origin"),
        json: optional_bool(arguments, "json"),
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "found": report.found,
        "unsigned": report.unsigned,
        "checkpoint_size": report.checkpoint_size,
        "checkpoint_root": report.checkpoint_root,
    }))
}

fn ledger_show_tool(arguments: &Value) -> Result<Value, String> {
    if let Some(module) = optional_string(arguments, "provider") {
        if optional_string(arguments, "package").is_some() {
            return Err("pass package or provider, not both".to_string());
        }
        let report = crate::ledger_provider::provider(&crate::ledger_provider::ProviderRequest {
            log: required_path(arguments, "log")?,
            module,
            target: optional_string(arguments, "target"),
            at: optional_string(arguments, "at"),
            json: optional_bool(arguments, "json"),
        })
        .map_err(workflow_error)?;
        return Ok(json!({
            "text": report.stdout,
            "module": report.module,
            "target": report.target,
            "at": report.at,
            "chain": report.chain,
            "open": report.open,
            "provider": report.provider,
        }));
    }
    for name in ["target", "at"] {
        if optional_string(arguments, name).is_some() {
            return Err(format!("{name} needs provider"));
        }
    }
    let report = crate::ledger::show(&crate::ledger::ShowRequest {
        log: required_path(arguments, "log")?,
        package: optional_string(arguments, "package"),
        json: optional_bool(arguments, "json"),
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "records": report.records,
    }))
}

/// A server can sign examples only with its workspace's disposable key.
/// A read root never grants signing authority. The CLI runs production jobs.
#[cfg(unix)]
fn evidence_test_key(arguments: &Value) -> Result<PathBuf, String> {
    const OPT_IN: &str = "EB_STACK_MCP_ALLOW_EVIDENCE_SIGNING";
    if std::env::var(OPT_IN).as_deref() != Ok("1") {
        return Err(format!(
            "evidence signing is off on this server ({OPT_IN}=1 is not set)"
        ));
    }
    let key = required_path(arguments, "key")?;
    confine_write("key", &key)?;
    let root = configured_workspace_root()?
        .canonicalize()
        .map_err(|error| format!("workspace: {error}"))?;
    let expected = root.join("evidence.test.key");
    if key.is_symlink() || key.canonicalize().as_ref().ok() != Some(&expected) {
        return Err("argument key: expected evidence.test.key in the workspace root".into());
    }
    Ok(expected)
}

#[cfg(unix)]
fn ledger_evidence_tool(arguments: &Value, signing: bool) -> Result<Value, String> {
    const PROVIDER: &str = "/usr/bin/openssl";
    if arguments.get("openssl").is_some() && required_string(arguments, "openssl")? != PROVIDER {
        return Err("argument openssl: the operator fixes the provider at /usr/bin/openssl".into());
    }
    let key = if signing {
        Some(evidence_test_key(arguments)?)
    } else {
        if arguments.get("key").is_some() {
            return Err("verification takes a public key only".into());
        }
        None
    };
    let input = |name: &str| {
        arguments
            .get(name)
            .map(|_| required_path(arguments, name))
            .transpose()
    };
    let request = crate::ledger_evidence::Evidence {
        receipt: input("receipt")?,
        head: input("head")?,
        log: input("log")?,
        ledger_key: input("ledger_key")?,
        origin: required_string(arguments, "origin")?,
        tree: required_string(arguments, "tree")?,
        public_key: required_path(arguments, "public_key")?,
        signature: required_path(arguments, "signature")?,
        openssl: PROVIDER.into(),
    };
    let text = request
        .run(key.as_deref())
        .map_err(|error| format!("{error:#}"))?;
    let binding: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    Ok(json!({"text": format!("{text}\n"), "binding": binding}))
}

fn ledger_verify_tool(arguments: &Value) -> Result<Value, String> {
    let record = optional_u64(arguments, "record")?
        .map(|value| usize::try_from(value).map_err(|_| "argument record is too large".to_string()))
        .transpose()?;
    let mode = match (
        record,
        optional_path(arguments, "head"),
        optional_path(arguments, "from"),
        optional_path(arguments, "to"),
    ) {
        (Some(record), Some(head), None, None) => {
            crate::ledger::VerifyMode::Inclusion { record, head }
        }
        (None, None, Some(from), Some(to)) => crate::ledger::VerifyMode::Consistency { from, to },
        _ => return Err("pass record and head, or from and to".to_string()),
    };
    let report = crate::ledger::verify(&crate::ledger::VerifyRequest {
        log: required_path(arguments, "log")?,
        public_key: required_path(arguments, "public_key")?,
        mode,
        tiles: optional_path(arguments, "tiles"),
        origin: optional_string(arguments, "origin"),
    })
    .map_err(workflow_error)?;
    if optional_bool(arguments, "links") && !report.links.is_empty() {
        return Err(format!(
            "{} ledger links do not name an earlier record of the same module and target: {}",
            report.links.len(),
            report
                .links
                .iter()
                .map(crate::ledger::LinkProblem::summary)
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    Ok(json!({
        "text": report.stdout,
        "kind": report.kind,
        "proof": report.proof,
        "tiles_size": report.tiles_size,
        "tiles_root": report.tiles_root,
        "links": report.links,
    }))
}

fn ledger_prove_tool(arguments: &Value) -> Result<Value, String> {
    let record = optional_u64(arguments, "record")?
        .ok_or_else(|| "missing required argument record".to_string())?;
    let record = usize::try_from(record).map_err(|_| "argument record is too large".to_string())?;
    let report = crate::ledger::prove(&crate::ledger::ProveRequest {
        log: required_path(arguments, "log")?,
        record,
        head: required_path(arguments, "head")?,
        public_key: optional_path(arguments, "public_key"),
        out: optional_path(arguments, "out"),
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "packet": report.packet,
        "json": report.json,
    }))
}

/// `ledger backfill`, `anchor`, `verify-anchors` and `project`: the JSON
/// summary the command prints, with its text.
#[cfg(unix)]
fn ledger_maintenance_tool(name: &str, arguments: &Value) -> Result<Value, String> {
    use crate::ledger_maintenance as maintenance;
    let path = |key: &str| required_path(arguments, key);
    let origin = arguments
        .get("origin")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| "origin must be a string".to_string())
        })
        .transpose()?;
    let result = match name {
        "eb_ledger_backfill" => maintenance::backfill_with_origin(
            &maintenance::BackfillRequest {
                log: path("log")?,
                key: path("key")?,
                head: path("head")?,
                public_key: path("public_key")?,
                manifest: path("manifest")?,
                manifest_sha256: required_string(arguments, "manifest_sha256")?,
                now: maintenance::now_seconds(),
            },
            origin,
        ),
        "eb_ledger_anchor" => maintenance::anchor_with_origin(
            &maintenance::AnchorRequest {
                log: path("log")?,
                key: path("key")?,
                public_key: path("public_key")?,
                anchors: path("anchors")?,
                now: maintenance::now_seconds(),
            },
            origin,
        ),
        "eb_ledger_verify_anchors" => {
            maintenance::verify_anchors(&path("log")?, &path("public_key")?, &path("anchors")?)
        }
        "eb_ledger_project" => maintenance::project(&maintenance::ProjectRequest {
            log: path("log")?,
            head: path("head")?,
            public_key: path("public_key")?,
            out: path("out")?,
        }),
        other => return Err(format!("{other} is not a ledger maintenance tool")),
    };
    let mut value = result.map_err(workflow_error)?;
    let text = maintenance::dumps(&value, None);
    value["text"] = Value::from(text);
    Ok(value)
}

fn ledger_ingest_bot_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::ledger::ingest_bot(&crate::ledger::IngestBotRequest {
        log: required_path(arguments, "log")?,
        tarball: required_path(arguments, "tarball")?,
        meta: optional_path(arguments, "meta"),
        stack: required_string(arguments, "stack")?,
        target: optional_string(arguments, "target"),
        actor: optional_string(arguments, "actor")
            .unwrap_or_else(|| "eessi-bot-software-layer".to_string()),
        prefix: optional_string(arguments, "prefix")
            .unwrap_or_else(|| "/cvmfs/software.eessi.io".to_string()),
        route: optional_string(arguments, "route"),
        reason: optional_string(arguments, "reason"),
        ts: optional_string(arguments, "ts"),
        expect_head: optional_path(arguments, "expect_head"),
        key: optional_path(arguments, "key"),
        head_out: optional_path(arguments, "head_out"),
        tiles: optional_path(arguments, "tiles"),
        origin: optional_string(arguments, "origin"),
        json: optional_bool(arguments, "json"),
    })
    .map_err(workflow_error)?;
    let ids: Vec<&str> = report.appended.iter().map(|r| r.id.as_str()).collect();
    Ok(json!({
        "text": report.stdout,
        "count": report.appended.len(),
        "ids": ids,
    }))
}

fn ledger_ingest_closure_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::ledger::ingest_closure(&crate::ledger::IngestClosureRequest {
        log: required_path(arguments, "log")?,
        export: required_path(arguments, "export")?,
        module: required_string(arguments, "module")?,
        stack: required_string(arguments, "stack")?,
        target: required_string(arguments, "target")?,
        actor: required_string(arguments, "actor")?,
        location: required_string(arguments, "location")?,
        expect_head: optional_path(arguments, "expect_head"),
        key: required_path(arguments, "key")?,
        head_out: required_path(arguments, "head_out")?,
        public_key: optional_path(arguments, "public_key"),
        proof_out: optional_path(arguments, "proof_out"),
        tiles: optional_path(arguments, "tiles"),
        origin: optional_string(arguments, "origin"),
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": format!("{}\n{}", report.append.summary(), report.proof.stdout.trim_end()),
        "index": report.append.index,
        "id": report.append.id,
        "replayed": report.append.replayed,
        "proof": report.proof_out.display().to_string(),
    }))
}

fn ledger_move_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::ledger::move_module(&crate::ledger::MoveRequest {
        log: required_path(arguments, "log")?,
        stack: required_string(arguments, "stack")?,
        target: required_string(arguments, "target")?,
        module: required_string(arguments, "module")?,
        actor: required_string(arguments, "actor")?,
        location: required_string(arguments, "location")?,
        from_location: optional_string(arguments, "from_location"),
        moved_from: optional_string(arguments, "moved_from"),
        moved_to: optional_string(arguments, "moved_to"),
        reason: optional_string(arguments, "reason"),
        route: optional_string(arguments, "route"),
        ts: optional_string(arguments, "ts"),
        expect_head: optional_path(arguments, "expect_head"),
        key: optional_path(arguments, "key"),
        head_out: optional_path(arguments, "head_out"),
        tiles: optional_path(arguments, "tiles"),
        origin: optional_string(arguments, "origin"),
        json: optional_bool(arguments, "json"),
    })
    .map_err(workflow_error)?;
    Ok(json!({
        "text": report.stdout,
        "retired_id": report.retired.as_ref().map(|r| r.id.as_str()),
        "id": report.moved.id,
        "index": report.moved.index,
        "size": report.moved.head.size,
        "root": report.moved.head.root,
    }))
}

#[cfg(not(unix))]
fn ledger_maintenance_tool(name: &str, _arguments: &Value) -> Result<Value, String> {
    Err(format!("{name} needs a Unix system"))
}

fn pr_overlap(arguments: &Value) -> Result<Value, String> {
    let kind = match optional_string(arguments, "kind")
        .as_deref()
        .unwrap_or("software-layer")
    {
        "software-layer" => crate::site_commands::OverlapKind::SoftwareLayer,
        "easyconfigs" => crate::site_commands::OverlapKind::Easyconfigs,
        other => {
            return Err(format!(
                "kind must be software-layer or easyconfigs, got {other}"
            ))
        }
    };
    let open_repo = optional_string(arguments, "open");
    let prs = if open_repo.is_some() && arguments.get("pr").is_none() {
        Vec::new()
    } else {
        path_array(arguments, "pr")?
    };
    let report = crate::site_commands::run_pr_overlap(&crate::site_commands::PrOverlapRequest {
        prs,
        kind,
        easyconfigs: path_array(arguments, "easyconfigs")?,
        commit_trees: string_array(arguments, "commit_tree")?,
        installed: optional_path(arguments, "installed"),
        eessi_version: optional_string(arguments, "eessi_version")
            .unwrap_or_else(|| "2026.06".to_string()),
        installed_label: optional_string(arguments, "installed_label").unwrap_or_default(),
        exclude_paths: string_array(arguments, "exclude_path")?,
        include_paths: string_array(arguments, "include_path")?,
        filter_deps: filter_dep_specs(arguments)?,
        installed_modulerc: optional_paths(arguments, "installed_modulerc")?,
        easyblocks: optional_paths(arguments, "easyblocks")?,
        easyblocks_commits: string_array(arguments, "easyblocks_commit")?,
        generated_at: optional_string(arguments, "generated_at"),
        merge_order: optional_bool(arguments, "merge_order"),
        merged: u64_array(arguments, "merged")?,
        impact: u64_array(arguments, "impact")?,
        repo_url: optional_string(arguments, "repo_url"),
        out_dir: output_path(arguments, "out_dir", "pr-overlap")?,
        open_repo,
        base_ref: optional_string(arguments, "base_ref"),
        bot_build_set: optional_bool(arguments, "bot_build_set"),
        arch_installed: string_array(arguments, "arch_installed")?,
    })
    .map_err(|error| match error {
        crate::site_commands::PrOverlapError::InstalledRequired => {
            "software-layer pr-overlap requires installed".to_string()
        }
        crate::site_commands::PrOverlapError::Failed(error) => error.to_string(),
    })?;
    Ok(json!({
        "prs": report.prs,
        "records": report.records,
        "shared_modules": report.shared_modules,
        "skipped_easyconfigs": report.skipped_easyconfigs,
        "out": report.out_dir,
        "summary": report.summary(),
    }))
}

fn rebuild_set_tool(arguments: &Value) -> Result<Value, String> {
    let report = crate::site_commands::run_rebuild_set(&crate::site_commands::RebuildSetRequest {
        changed: string_array(arguments, "changed")?,
        easystacks: path_array(arguments, "easystack")?,
        findings: optional_path(arguments, "findings"),
        reachability: optional_path(arguments, "reachability"),
        easyconfigs: path_array(arguments, "easyconfigs")?,
        commit_trees: string_array(arguments, "commit_tree")?,
        installed: required_path(arguments, "installed")?,
        installed_label: optional_string(arguments, "installed_label").unwrap_or_default(),
        filter_deps: filter_dep_specs(arguments)?,
        installed_modulerc: optional_paths(arguments, "installed_modulerc")?,
        easyblocks: optional_paths(arguments, "easyblocks")?,
        easyblocks_commits: string_array(arguments, "easyblocks_commit")?,
        generated_at: optional_string(arguments, "generated_at"),
        prefix: optional_path(arguments, "prefix"),
        check_static: optional_bool(arguments, "check_static"),
        bindings: optional_paths(arguments, "bindings")?,
        out_dir: output_path(arguments, "out_dir", "rebuild-set")?,
    })
    .map_err(|error| error.to_string())?;
    let mut body = json!({
        "changed": report.changed,
        "rows": report.rows,
        "must_rebuild": report.must_rebuild,
        "review": report.review,
        "no_rebuild": report.no_rebuild,
        "missing": report.missing,
        "easystacks": report.easystacks,
        "skipped_easyconfigs": report.skipped_easyconfigs,
        "out": report.out_dir,
        "summary": report.summary(),
    });
    if let (Some(counts), Some(object)) = (&report.action_counts, body.as_object_mut()) {
        object.insert("action_counts".to_string(), json!(counts));
        object.insert("observed_only".to_string(), json!(report.observed_only));
    }
    Ok(body)
}

fn component_reach_tool(arguments: &Value) -> Result<Value, String> {
    let report =
        crate::site_commands::run_component_reach(&crate::site_commands::ComponentReachRequest {
            component: optional_string(arguments, "component"),
            version: optional_string(arguments, "version"),
            purl: optional_string(arguments, "purl"),
            cve: optional_string(arguments, "cve"),
            generation: required_string(arguments, "generation")?,
            easyconfigs: path_array(arguments, "easyconfigs")?,
            installed: optional_path(arguments, "installed"),
            easystacks: optional_paths(arguments, "easystack")?,
            easystack_urls: string_array(arguments, "easystack_url")?,
            compat_layer: optional_path(arguments, "compat_layer"),
            filter_deps: filter_dep_specs(arguments)?,
            bindings: optional_paths(arguments, "bindings")?,
            generated_at: optional_string(arguments, "generated_at"),
            out_dir: output_path(arguments, "out_dir", "component-reach")?,
            osv_cache: optional_path(arguments, "osv_cache"),
        })
        .map_err(|error| error.to_string())?;
    let summary = report.summary();
    let out = report.out_dir.clone();
    let mut body = report.document;
    if let Some(object) = body.as_object_mut() {
        object.insert("summary".to_string(), json!(summary));
        object.insert("out".to_string(), json!(out));
    }
    Ok(body)
}

fn stack_inventory_tool(arguments: &Value) -> Result<Value, String> {
    use crate::where_inventory::{
        parse_only_list, read_inventory_signing_key, scan_modules_dirs, sign_inventory,
        write_shard_inventory, ScanOptions, Scope, SCHEMA_VERSION,
    };

    let target = required_string(arguments, "target")?;
    let shard = required_string(arguments, "shard")?;
    let modules_dirs = path_array(arguments, "modules_dir")?;
    let out_dir = required_path(arguments, "out_dir")?;
    confine_write("out_dir", &out_dir)?;

    let scope = match optional_string(arguments, "scope").as_deref() {
        Some("arch") => Some(Scope::Arch),
        Some("noarch") => Some(Scope::Noarch),
        Some(other) => return Err(format!("scope expects `arch` or `noarch`, got {other:?}")),
        None => None,
    };

    let only_filter = if let Some(path) = optional_path(arguments, "only_list") {
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("read only_list {}: {e}", path.display()))?;
        Some(parse_only_list(&text))
    } else {
        None
    };

    let producer = optional_string(arguments, "producer")
        .unwrap_or_else(|| format!("eb-stack/{}", env!("CARGO_PKG_VERSION")));
    let mut inv = scan_modules_dirs(
        &modules_dirs,
        &ScanOptions {
            target,
            shard,
            scope,
            tree: optional_string(arguments, "tree"),
            generated_at: optional_string(arguments, "generated_at"),
            producer,
            only_filter,
        },
    )
    .map_err(|e| e.to_string())?;

    let signed = if let Some(key_path) = optional_path(arguments, "key") {
        let sk =
            read_inventory_signing_key(&key_path, Some(&out_dir)).map_err(|e| e.to_string())?;
        sign_inventory(&mut inv, &sk).map_err(|e| e.to_string())?;
        true
    } else {
        false
    };

    let written = write_shard_inventory(&out_dir, &inv).map_err(|e| e.to_string())?;
    Ok(json!({
        "schema": SCHEMA_VERSION,
        "path": written.display().to_string(),
        "target": inv.target,
        "shard": inv.shard,
        "scope": inv.scope.as_str(),
        "modules": inv.modules.len(),
        "aliases": inv.aliases.len(),
        "signed": signed,
        "generated_at": inv.generated_at,
    }))
}

fn where_tool(arguments: &Value) -> Result<Value, String> {
    use crate::where_inventory::{
        format_query_human, format_query_tsv, load_inventory_dir, load_targets_map, query_where,
        require_verified_shards, resolve_public_key, summarize_targets, LoadOptions, QueryOptions,
    };

    let inventory_dir = required_path(arguments, "inventory_dir")?;
    let trusted_key = resolve_public_key(optional_path(arguments, "public_key").as_deref())
        .map_err(|e| e.to_string())?;
    let targets_filter = string_array(arguments, "target")?;
    let require_signature = optional_bool(arguments, "require_signature");
    let shards = load_inventory_dir(
        &inventory_dir,
        &LoadOptions {
            trusted_key,
            require_signature,
            targets_filter: targets_filter.clone(),
        },
    )
    .map_err(|e| e.to_string())?;

    if optional_bool(arguments, "verify") {
        require_verified_shards(&shards, &inventory_dir, &targets_filter)
            .map_err(|e| e.to_string())?;
        let total_modules: usize = shards.iter().map(|s| s.modules.len()).sum();
        let signed_shards = shards.iter().filter(|s| s.signature.is_some()).count();
        return Ok(json!({
            "ok": true,
            "shards": shards.len(),
            "signed_shards": signed_shards,
            "total_modules": total_modules,
        }));
    }

    let targets_map_override = optional_path(arguments, "targets_map");
    let tmap = load_targets_map(targets_map_override.as_deref(), &inventory_dir)
        .map_err(|e| e.to_string())?;

    if optional_bool(arguments, "targets") {
        let summaries = summarize_targets(&shards, &tmap);
        return Ok(json!({ "targets": summaries }));
    }

    let query = optional_string(arguments, "query")
        .ok_or_else(|| "where requires `query`, `targets: true`, or `verify: true`".to_string())?;
    let result = query_where(
        &inventory_dir,
        &shards,
        &tmap,
        &query,
        QueryOptions {
            exact: optional_bool(arguments, "exact"),
            contains: optional_bool(arguments, "contains"),
        },
        optional_u64(arguments, "max_age_hours")?,
    );
    let verbose = optional_bool(arguments, "verbose");
    let text = if optional_bool(arguments, "tsv") {
        format_query_tsv(&result)
    } else {
        format_query_human(&result, &tmap, verbose)
    };
    let mut doc = serde_json::to_value(&result).map_err(|e| e.to_string())?;
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("text".to_string(), json!(text));
    }
    Ok(doc)
}

fn easyblock_reach_tool(arguments: &Value) -> Result<Value, String> {
    if !matches!(arguments.get("pr"), None | Some(Value::Null)) {
        // `pr` fetches the pull request head into the clone git reads:
        // `repo`, or the first `easyblocks` path.
        match optional_path(arguments, "repo") {
            Some(repo) => confine_write("repo", &repo)?,
            None => {
                if let Some(first) = optional_paths(arguments, "easyblocks")?.first() {
                    confine_write("easyblocks", first)?;
                }
            }
        }
    }
    let report =
        crate::site_commands::run_easyblock_reach(&crate::site_commands::EasyblockReachRequest {
            easyblocks: optional_paths(arguments, "easyblocks")?,
            framework: optional_paths(arguments, "framework")?,
            easyconfigs: optional_paths(arguments, "easyconfigs")?,
            file: optional_paths(arguments, "file")?,
            range: optional_string(arguments, "range"),
            pr: optional_u64(arguments, "pr")?,
            remote: optional_string(arguments, "remote").unwrap_or_else(|| "origin".to_string()),
            base: optional_string(arguments, "base").unwrap_or_else(|| "develop".to_string()),
            repo: optional_path(arguments, "repo"),
            installed: optional_path(arguments, "installed"),
            reverse: optional_bool(arguments, "reverse"),
            generated_at: optional_string(arguments, "generated_at"),
            out_dir: output_path(arguments, "out_dir", "easyblock-reach")?,
        })
        .map_err(|error| error.to_string())?;
    Ok(json!({
        "easyconfigs": report.easyconfigs,
        "installed": report.installed,
        "classes": report.classes,
        "reverse": report.reverse,
        "out": report.out_dir,
        "summary": report.summary(),
    }))
}

fn target_list(arguments: &Value) -> Result<Value, String> {
    serde_json::to_value(load_targets(arguments)?).map_err(|error| error.to_string())
}

fn target_doctor(arguments: &Value) -> Result<Value, String> {
    let name = required_string(arguments, "target")?;
    let targets = load_targets(arguments)?;
    let target = targets
        .iter()
        .find(|candidate| candidate.name == name)
        .ok_or_else(|| format!("target {name} is not configured"))?;
    let report = doctor_target(target).map_err(|error| error.to_string())?;
    Ok(json!({"target": report.target, "ok": report.ok(), "checks": report.checks}))
}

/// Environment variable that lists, comma-separated, the programs a bundle's
/// verification commands may run when `eb_campaign_run` drives the campaign.
/// The operator sets it when starting the server. Unset or empty, no
/// verification program is accepted.
pub const VERIFY_PROGRAMS_ENV: &str = "EB_STACK_MCP_VERIFY_PROGRAMS";

fn verification_programs() -> Vec<String> {
    std::env::var(VERIFY_PROGRAMS_ENV)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|program| !program.is_empty())
        .map(str::to_string)
        .collect()
}

/// A required path argument resolved inside the workspace root: `..`, an
/// absolute path outside the root and a symlink that leaves it are errors.
/// The last component may not exist yet; its directory must.
fn workspace_path(arguments: &Value, name: &str) -> Result<PathBuf, String> {
    let root = configured_workspace_root()?;
    let requested = PathBuf::from(required_string(arguments, name)?);
    resolve_inside(&root, &requested)
        .map(|(_, path)| path)
        .map_err(|error| format!("argument {name}: {error}"))
}

fn campaign_run(arguments: &Value) -> Result<Value, String> {
    require_builds("eb_campaign_run")?;
    let name = required_string(arguments, "target")?;
    let target = load_targets(arguments)?
        .into_iter()
        .find(|candidate| candidate.name == name)
        .ok_or_else(|| format!("target {name} is not configured"))?;
    let request = CampaignRequest {
        bundle: workspace_path(arguments, "bundle")?,
        target,
        state_path: workspace_path(arguments, "state")?,
    };
    let state = run_campaign_with_verification_programs(&request, &verification_programs())
        .map_err(|error| match error {
            CampaignError::VerificationProgram { .. } => format!(
                "{error}; over MCP a campaign runs only the verification programs that the operator names in {VERIFY_PROGRAMS_ENV} when starting the server"
            ),
            other => other.to_string(),
        })?;
    if state.status == CampaignStatus::Failed {
        let body = serde_json::to_string_pretty(&state).unwrap_or_default();
        return Err(format!(
            "campaign build failed with typed findings in its state file\n{body}"
        ));
    }
    Ok(json!({
        "ok": true,
        "state": state,
    }))
}

fn campaign_status(arguments: &Value) -> Result<Value, String> {
    let state = required_path(arguments, "state")?;
    load_json_file(&state).map_err(|error| error.to_string())
}

fn campaign_finding_claim(arguments: &Value) -> Result<Value, String> {
    let state = claim_finding(
        &required_path(arguments, "state")?,
        &required_string(arguments, "id")?,
        &required_string(arguments, "owner")?,
    )
    .map_err(|error| error.to_string())?;
    serde_json::to_value(state).map_err(|error| error.to_string())
}

fn campaign_finding_resolve(arguments: &Value) -> Result<Value, String> {
    let state = resolve_finding(
        &required_path(arguments, "state")?,
        &required_string(arguments, "id")?,
        &required_string(arguments, "owner")?,
        FindingResolution {
            action: required_string(arguments, "action")?,
            evidence: required_string(arguments, "evidence")?,
            changes: string_array(arguments, "changes")?,
        },
    )
    .map_err(|error| error.to_string())?;
    serde_json::to_value(state).map_err(|error| error.to_string())
}

/// The targets of the configuration files this server was started with.
///
/// A target configuration names the programs a target runs (its transport,
/// runtime and EasyBuild commands), so a tool call does not supply one. The
/// `configs` argument may repeat start-time files; any other path is an
/// error, and the full start-time list is what loads.
fn load_targets(arguments: &Value) -> Result<Vec<BuildTarget>, String> {
    let configured = server_scope().target_configs;
    if configured.is_empty() {
        return Err(format!(
            "this server was started without a target configuration; the operator names the files with `eb-stack mcp --config FILE` or {TARGET_CONFIGS_ENV}, and a tool call cannot add one"
        ));
    }
    let canonical = configured
        .iter()
        .map(|path| {
            path.canonicalize()
                .map_err(|error| format!("target configuration {}: {error}", path.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for requested in string_array(arguments, "configs")? {
        let found = Path::new(&requested).canonicalize().ok();
        if !found.is_some_and(|found| canonical.contains(&found)) {
            return Err(format!(
                "argument configs: {requested} is not a target configuration this server was started with; the operator names the files with `eb-stack mcp --config FILE` or {TARGET_CONFIGS_ENV}, and a tool call cannot add one. Omit configs to use the server's"
            ));
        }
    }
    let layers = configured
        .iter()
        .map(|path| TargetConfigLayer::from_path(path).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    resolve_target_layers(&layers).map_err(|error| error.to_string())
}

fn package_layers(arguments: &Value) -> Result<Vec<PackageConfigLayer>, String> {
    string_array(arguments, "package_configs")?
        .iter()
        .map(|path| {
            PackageConfigLayer::from_path(Path::new(path)).map_err(|error| error.to_string())
        })
        .collect()
}

fn load_stack_policy(path: &Path) -> Result<StackPolicy, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    if path.extension().and_then(|value| value.to_str()) == Some("json") {
        serde_json::from_str(&text).map_err(|error| error.to_string())
    } else {
        toml::from_str(&text).map_err(|error| error.to_string())
    }
}

fn toolchain(arguments: &Value) -> Result<Toolchain, String> {
    resolve_mcp_toolchain(arguments, true)
}

/// A split pair the tool will reject is not accepted, so it is not warned.
fn toolchain_alias_warning(arguments: &Value, default_name: bool) -> Option<String> {
    if resolve_mcp_toolchain(arguments, default_name).is_err() {
        return None;
    }
    let mut lines = Vec::new();
    if optional_string(arguments, "toolchain_name").is_some() {
        lines.push(
            "warning: toolchain_name is accepted for compatibility. Use toolchain as name/version.",
        );
    }
    if optional_string(arguments, "toolchain_version").is_some() {
        lines.push(
            "warning: toolchain_version is accepted for compatibility. Use toolchain as name/version.",
        );
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

/// `name/version` in `toolchain`, or the split fields.
///
/// Inspect and plan default a missing name to `foss`. Bump does not.
fn resolve_mcp_toolchain(arguments: &Value, default_name: bool) -> Result<Toolchain, String> {
    let spec = optional_string(arguments, "toolchain");
    let name = optional_string(arguments, "toolchain_name");
    let version = optional_string(arguments, "toolchain_version");
    crate::cli_parse::resolve_toolchain(
        name.as_deref(),
        version.as_deref(),
        spec.as_deref(),
        default_name,
        "toolchain",
    )
    .map_err(|error| error.to_string())
}

/// `stack_policy` is the argument `stack solve --stack-policy` takes.
/// `policy` is that same argument, kept and warned about.
const POLICY_ALIAS_WARNING: &str =
    "warning: policy is accepted for compatibility. Use stack_policy.";

fn stack_policy_argument(
    arguments: &Value,
) -> Result<(Option<PathBuf>, &'static str, Option<&'static str>), String> {
    let stack_policy = optional_path(arguments, "stack_policy");
    let policy = optional_path(arguments, "policy");
    match (stack_policy, policy) {
        (Some(_), Some(_)) => {
            Err("stack_policy and policy are the same argument; pass stack_policy".into())
        }
        (Some(path), None) => Ok((Some(path), "stack_policy", None)),
        (None, Some(path)) => Ok((Some(path), "policy", Some(POLICY_ALIAS_WARNING))),
        (None, None) => Ok((None, "stack_policy", None)),
    }
}

/// Surface the retired `policy` spelling on both a tool error and a success.
fn with_policy_warning(
    warning: Option<&str>,
    result: Result<Value, String>,
) -> Result<Value, String> {
    let Some(warning) = warning else {
        return result;
    };
    match result {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                object.insert("warning".to_string(), Value::String(warning.to_string()));
            }
            Ok(value)
        }
        Err(message) => Err(format!("{warning}\n{message}")),
    }
}

fn foreign_format(arguments: &Value) -> Result<Option<ForeignFormat>, String> {
    let value = optional_string(arguments, "format").unwrap_or_else(|| "auto".to_string());
    crate::cli_parse::parse_foreign_format(&value, "format").map_err(|error| error.to_string())
}

fn required_string(arguments: &Value, name: &str) -> Result<String, String> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("missing string argument {name}"))
}

fn package_index(
    arguments: &Value,
) -> Result<std::collections::BTreeMap<String, crate::ecosystem::IndexEntry>, String> {
    let Some(path) = optional_path(arguments, "package_index") else {
        return Ok(Default::default());
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("read package index {}: {error}", path.display()))?;
    Ok(crate::parse_package_index(&text))
}

fn optional_bool(arguments: &Value, name: &str) -> bool {
    arguments
        .get(name)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn optional_string(arguments: &Value, name: &str) -> Option<String> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Largest build list or flag file a tool call reads into memory.
const TOOL_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// True when this call has a workspace or a read root to stay inside.
///
/// `handle_message_scoped` sets the workspace (the MCP tests use the system
/// temporary directory). `EB_STACK_WORKSPACE` and [`READ_ROOTS_ENV`] do the
/// same for a server started from the environment. With none of those set,
/// a path is the caller's, so a CLI test can still use its own temporary
/// directory.
fn confinement_active() -> bool {
    let scoped = ACTIVE_SCOPE.with(|active| {
        active
            .borrow()
            .as_ref()
            .map(|scope| scope.workspace.is_some() || !scope.read_roots.is_empty())
    });
    match scoped {
        Some(active) => active,
        None => {
            std::env::var_os("EB_STACK_WORKSPACE").is_some_and(|value| !value.is_empty())
                || std::env::var_os(READ_ROOTS_ENV).is_some_and(|value| !value.is_empty())
        }
    }
}

/// `path` is inside the workspace, resolved the way [`workspace_path`]
/// resolves a relative path, or inside a read root the way [`confine_read`]
/// resolves one. A path that does not exist yet is allowed when its existing
/// ancestors stay in one of those roots.
fn link_refusal(error: &str) -> bool {
    error.contains("symlink escapes") || error.contains("hard link")
}

fn root_admits(root: &Path, path: &Path) -> Result<bool, String> {
    match resolve_inside(root, path) {
        Ok(_) => Ok(true),
        Err(error) if link_refusal(&error) => Err(error),
        Err(_) => Ok(resolves_inside(root, path).unwrap_or(false)),
    }
}

fn tool_path_allowed(path: &Path) -> Result<bool, String> {
    let root = configured_workspace_root()?;
    if root_admits(&root, path)? {
        return Ok(true);
    }
    for read in server_scope().read_roots {
        if root_admits(&read, path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse `path` when this server has a workspace or a read root and `path`
/// is outside both. With no root configured, the path is left as given.
/// A symlink or hard link that leaves a root keeps that reason.
fn allow_tool_path(name: &str, path: &Path) -> Result<(), String> {
    if !confinement_active() {
        return Ok(());
    }
    match tool_path_allowed(path) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "argument {name}: path is outside the workspace root and the read roots of this server: {}. The operator adds a read root with `eb-stack mcp --read-root DIR` or {READ_ROOTS_ENV}; a tool call cannot",
            path.display()
        )),
        Err(error) => Err(format!("argument {name}: {error}")),
    }
}

/// [`confine_write`] when a workspace is configured, and a no-op when it is not.
fn confine_write_if_active(name: &str, path: &Path) -> Result<(), String> {
    if confinement_active() {
        confine_write(name, path)?;
    }
    Ok(())
}

/// Read a regular file a tool named, capped, and inside the configured roots.
fn read_tool_file(name: &str, path: &Path) -> Result<String, String> {
    allow_tool_path(name, path)?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|error| format!("argument {name}: read {}: {error}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "argument {name}: {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > TOOL_FILE_BYTES {
        return Err(format!(
            "argument {name}: {} is larger than {TOOL_FILE_BYTES} bytes",
            path.display()
        ));
    }
    std::fs::read_to_string(path)
        .map_err(|error| format!("argument {name}: read {}: {error}", path.display()))
}

fn required_path(arguments: &Value, name: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(required_string(arguments, name)?);
    allow_tool_path(name, &path)?;
    Ok(path)
}

fn optional_path(arguments: &Value, name: &str) -> Option<PathBuf> {
    optional_string(arguments, name).map(PathBuf::from)
}

fn optional_paths(arguments: &Value, name: &str) -> Result<Vec<PathBuf>, String> {
    Ok(string_array(arguments, name)?
        .into_iter()
        .map(PathBuf::from)
        .collect())
}

fn optional_u64(arguments: &Value, name: &str) -> Result<Option<u64>, String> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("argument {name} must be an integer")),
    }
}

fn optional_u32(arguments: &Value, name: &str) -> Result<Option<u32>, String> {
    optional_u64(arguments, name)?
        .map(|value| u32::try_from(value).map_err(|_| format!("argument {name} is too large")))
        .transpose()
}

fn u64_array(arguments: &Value, name: &str) -> Result<Vec<u64>, String> {
    match arguments.get(name) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_u64()
                    .ok_or_else(|| format!("argument {name} must contain integers"))
            })
            .collect(),
        Some(_) => Err(format!("argument {name} must be an array of integers")),
    }
}

/// `--filter-deps` tokens. A comma inside one value splits the way the CLI flag does.
fn filter_dep_specs(arguments: &Value) -> Result<Vec<String>, String> {
    let mut specs = Vec::new();
    for value in string_array(arguments, "filter_deps")? {
        for spec in value.split(',') {
            let spec = spec.trim();
            if !spec.is_empty() {
                specs.push(spec.to_string());
            }
        }
    }
    Ok(specs)
}

fn path_array(arguments: &Value, name: &str) -> Result<Vec<PathBuf>, String> {
    let values = string_array(arguments, name)?;
    if values.is_empty() {
        return Err(format!("argument {name} requires at least one path"));
    }
    Ok(values.into_iter().map(PathBuf::from).collect())
}

/// Accept either `recipes: [path, ...]` or a single `recipe` path.
fn recipe_paths(arguments: &Value) -> Result<Vec<PathBuf>, String> {
    if arguments.get("recipes").is_some() {
        return path_array(arguments, "recipes");
    }
    if let Some(path) = optional_path(arguments, "recipe") {
        return Ok(vec![path]);
    }
    Err("argument recipes requires at least one path".into())
}

fn string_array(arguments: &Value, name: &str) -> Result<Vec<String>, String> {
    match arguments.get(name) {
        None => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("argument {name} must contain strings"))
            })
            .collect(),
        Some(Value::String(value)) => Ok(vec![value.clone()]),
        Some(_) => Err(format!("argument {name} must be an array of strings")),
    }
}

fn string_map(arguments: &Value, name: &str) -> Result<HashMap<String, String>, String> {
    match arguments.get(name) {
        None => Ok(HashMap::new()),
        Some(Value::Object(values)) => values
            .iter()
            .map(|(key, value)| {
                value
                    .as_str()
                    .map(|value| (key.clone(), value.to_string()))
                    .ok_or_else(|| format!("argument {name}.{key} must be a string"))
            })
            .collect(),
        Some(_) => Err(format!("argument {name} must be an object")),
    }
}

fn tool_success(value: Value) -> Value {
    json!({
        "content": [{"type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default()}],
        "structuredContent": value,
        "isError": false
    })
}

fn tool_error(error: String) -> Value {
    json!({
        "content": [{"type": "text", "text": error}],
        "isError": true
    })
}

fn json_rpc_error(id: Value, code: i64, message: String) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

#[cfg(test)]
mod tests {
    use super::refuse_command_amends;

    #[test]
    fn try_amend_rejects_plus_equals_and_shell_parameters() {
        for value in [
            "configopts+=--evil",
            "postinstallcmds+=['touch /tmp/x']",
            "modluafooter+=os.execute('id')",
            "exts_default_options={'prebuildopts':'touch /tmp/x'}",
            "cmds_map=[('.*','touch /tmp/x')]",
            "unpack_options=--checkpoint-action=exec=sh",
            "osdependencies=['curl']",
            "exts_list[0].configopts=--evil",
            "components[0].prebuildopts=x",
        ] {
            let error = refuse_command_amends(&[value.to_string()]).expect_err(value);
            assert!(error.contains("try_amend does not set"), "{value}: {error}");
        }
        assert!(refuse_command_amends(&[
            "version=1.0".to_string(),
            "versionsuffix=-mt".to_string(),
            "toolchain=foss".to_string(),
        ])
        .is_ok());
    }
}
