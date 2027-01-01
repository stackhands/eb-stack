//! Version-one command surface for canonical package planning and build campaigns.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use eb_stack::campaign::{
    claim_finding, resolve_finding, run_campaign as execute_campaign, CampaignRequest,
    CampaignStatus, FindingResolution,
};
#[cfg(unix)]
use eb_stack::ledger_evidence;
use eb_stack::package::{StackPolicy, STACK_POLICY_SCHEMA_VERSION};
use eb_stack::package_config::PackageConfigLayer;
use eb_stack::package_sources::{PackageSourceRoots, SourceRootKind};
use eb_stack::target::{doctor_target, resolve_target_layers, BuildTarget, TargetConfigLayer};
use eb_stack::{
    check_duplicate_upstream, check_maintainer_acceptability, check_maintainer_acceptability_text,
    check_recipe_deps, format_style, format_style_file, inspect_new_package, is_registry_name,
    lint_recipe_files, lint_recipe_files_against, load_json_file, materialize_registry_name,
    packaging_gate, parse_easyconfig_trees, plan_new_package_with, plan_package_bump_with,
    plan_package_closure_with_options, resolve_easyconfig_file, resolve_package_catalog_layers,
    write_json_pretty, write_package_bundle, write_package_closure, BumpPackageRequest,
    ForeignFormat, NewPackageRequest, PackageBundle, PackageCatalogLayer, PackageEmitOptions,
    SolveExtraOut, StackLock, Toolchain, UreqClient,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn usage(message: impl std::fmt::Display) -> anyhow::Error {
    eb_stack::cli_parse::usage(message)
}

fn is_usage(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<eb_stack::cli_parse::UsageError>())
}

#[derive(Parser, Debug)]
#[command(
    name = "eb-stack",
    version,
    about = "Canonical SBOM, build-manifest, Resolvo, EasyBuild, and campaign workflows",
    after_long_help = "Exit status is 0 when the command finished, 1 when the work failed, and 2 when the command line was rejected. `stack admit` exits 78 when it refuses the job. `ledger backfill`, `anchor`, `verify-anchors` and `project` exit 2 when they refuse, and `ledger backfill` and `anchor` exit 75 when an append or a signature did not finish. `stack next` and `stack fill` exit 75 when no task can start yet, 76 when every task built, and 77 when the tasks left cannot start.\n\nA directory of artifacts is --out-dir. A single output file is --out.\n\nExamples:\n  eb-stack package inspect --source recipe.yaml --format conda-forge --toolchain foss/2026.1 --out-dir bundle\n  eb-stack --help"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Parse, solve, and emit package artifacts.
    #[command(
        after_long_help = "Examples:\n  eb-stack package inspect --source recipe.yaml --format conda-forge --toolchain foss/2026.1 --out-dir bundle"
    )]
    Package {
        #[command(subcommand)]
        command: Box<PackageCommand>,
    },
    /// Check and format EasyBuild recipes.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe lint recipe.eb\n  eb-stack recipe check --recipe recipe.eb --easyconfigs easyconfigs/"
    )]
    Recipe {
        #[command(subcommand)]
        command: RecipeCommand,
    },
    /// Solve EasyBuild stack locks and SBOMs.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack solve --easyconfigs easyconfigs/ --toolchain foss/2026.1 --root zlib"
    )]
    Stack {
        #[command(subcommand)]
        command: Box<StackCommand>,
    },
    /// Inspect declarative build targets.
    #[command(
        after_long_help = "Examples:\n  eb-stack target list --config target.toml\n  eb-stack target doctor --config target.toml --target local"
    )]
    Target {
        #[command(subcommand)]
        command: TargetCommand,
    },
    /// Run and inspect persisted build campaigns.
    #[command(
        after_long_help = "Examples:\n  eb-stack campaign run --bundle bundle/ --config target.toml --target local --state campaign.json\n  eb-stack campaign status --state campaign.json"
    )]
    Campaign {
        #[command(subcommand)]
        command: CampaignCommand,
    },
    /// Read the reproduction grind's score artifacts.
    #[command(after_long_help = "Examples:\n  eb-stack repro summary --scores scores/")]
    Repro {
        #[command(subcommand)]
        command: ReproCommand,
    },
    /// Append to, list, verify, anchor and project a per-stack software ledger.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger append record.json --log ledger/2026.06.jsonl --key ~/keys/ledger.pem --head-out head.json\n  eb-stack ledger show --log ledger/2026.06.jsonl --package PETSc\n  eb-stack ledger find --log ledger/2026.06.jsonl --public-key ledger.pub --key pkg=PETSc --key route=kvm\n  eb-stack ledger verify --log ledger/2026.06.jsonl --public-key ledger.pub --record 3 --head head.json\n  eb-stack ledger anchor --log /srv/ledger/2026.06.jsonl --key /etc/eb-stack/ledger.pem --public-key /etc/eb-stack/ledger.pub --anchors /srv/ledger-anchors"
    )]
    Ledger {
        #[command(subcommand)]
        command: Box<LedgerCommand>,
    },
    /// Serve each CLI workflow over stdio, including pr-overlap, rebuild-set,
    /// component-reach, and easyblock-reach.
    #[command(
        after_long_help = "Examples:\n  eb-stack mcp --workspace .\n\nThe server reads JSON-RPC on stdin and writes it on stdout. --workspace sets EB_STACK_WORKSPACE for the recipe file tools. When it is omitted, an existing EB_STACK_WORKSPACE is kept; otherwise the server uses its current directory. --config names a target configuration file for the target and campaign tools and sets EB_STACK_MCP_TARGET_CONFIGS; a tool call cannot name another one. --read-root names a directory a tool call may read besides the workspace and adds it to EB_STACK_MCP_READ_ROOTS; a tool call writes only inside the workspace."
    )]
    Mcp {
        /// Workspace root for the recipe file tools.
        ///
        /// Sets `EB_STACK_WORKSPACE` for this process. When omitted, an existing
        /// `EB_STACK_WORKSPACE` is kept; otherwise the server uses its current directory.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Target configuration file for the target and campaign tools; repeat
        /// for layers.
        ///
        /// Sets `EB_STACK_MCP_TARGET_CONFIGS` for this process. A tool call
        /// reads these files and cannot name another one.
        #[arg(long = "config", value_name = "FILE")]
        config: Vec<PathBuf>,
        /// Directory a tool call may read besides the workspace; repeatable.
        ///
        /// Added to `EB_STACK_MCP_READ_ROOTS` for this process. Without a read
        /// root a tool call reads only inside the workspace. A tool call
        /// writes only inside the workspace, whatever the read roots are.
        #[arg(long = "read-root", value_name = "DIR")]
        read_root: Vec<PathBuf>,
    },
    /// Which easyconfigs an easyblock or framework change reaches.
    #[command(
        after_long_help = "Examples:\n  eb-stack easyblock-reach --easyblocks easybuild/easyblocks --easyconfigs easyconfigs/ --file easybuild/easyblocks/generic/cmakemake.py"
    )]
    EasyblockReach(Box<EasyblockReachArgs>),
    /// Which open pull requests would build the same modules.
    ///
    /// Reads each pull request's changes as data (never runs them). For a
    /// software-layer pull request, closes the added easystack entries over
    /// the robot path against an installed module list. For an easyconfigs
    /// pull request, closes the changed easyconfigs over the base tree with
    /// those files overlaid. Writes one TOML record per pull request plus an
    /// overlap index and a Markdown report. No build and no model.
    #[command(
        after_long_help = "Examples:\n  eb-stack pr-overlap --pr pr.json --easyconfigs easyconfigs/ --installed installed.txt"
    )]
    PrOverlap(Box<PrOverlapArgs>),
    /// Which installed modules an in-place easyconfig patch forces a rebuild of.
    ///
    /// The closure is everything that depends on the patched module within
    /// its toolchain generation. Resolves the deployed easystacks, then the
    /// installed reverse dependents of each changed easyconfig. Classification
    /// uses the easyconfig graph only: a runtime dependency needs no rebuild,
    /// a builddependency only needs review, and the patched easyconfig or a
    /// bundle that ships it as an extension must be rebuilt.
    #[command(
        after_long_help = "Examples:\n  eb-stack rebuild-set --changed zlib-1.3.1-GCCcore-15.2.0.eb --easystack stack.yml --easyconfigs easyconfigs/ --installed installed.txt"
    )]
    RebuildSet(Box<RebuildSetArgs>),
    /// List what carries a component in one generation, then the rebuild closure.
    #[command(
        after_long_help = "Examples:\n  eb-stack component-reach --component curl --version '>=8,<9' --generation 2026.1 --easyconfigs easyconfigs/"
    )]
    ComponentReach(Box<ComponentReachArgs>),
    /// Answer which node types / build targets have a module installed, from any login node.
    ///
    /// Reads signed shard inventories written by build shards into a shared
    /// world-readable `noarch` directory (`--inventory-dir` or
    /// `EB_STACK_INVENTORY_DIR`). Automatically accelerates through the static
    /// Zig `eb-where` companion binary when a trusted one sits beside this
    /// program or is named by `EB_WHERE_BIN`; otherwise the Rust engine runs.
    #[command(
        after_long_help = "Examples:\n  eb-stack where dask --inventory-dir /sw/noarch/inventory\n  eb-stack where HDF5/1.14.6 --inventory-dir /sw/noarch/inventory --public-key inventory.pub\n  eb-stack where --targets --inventory-dir /sw/noarch/inventory\n  eb-stack where --verify --inventory-dir /sw/noarch/inventory --public-key inventory.pub"
    )]
    Where(Box<WhereArgs>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum OverlapKind {
    /// Easystack additions on a software-layer pull request.
    #[value(name = "software-layer")]
    SoftwareLayer,
    /// Easyconfig files on an easybuild-easyconfigs pull request.
    #[value(name = "easyconfigs")]
    Easyconfigs,
}

/// The error clap printed when `--installed` was a required flag.
const INSTALLED_REQUIRED: &str = "\
error: the following required arguments were not provided:
  --installed <INSTALLED>

Usage: eb-stack pr-overlap --pr <PRS>... --easyconfigs <EASYCONFIGS> --installed <INSTALLED>

For more information, try '--help'.
";

#[derive(clap::Args, Debug)]
struct PrOverlapArgs {
    /// Pull request JSON: one object `{number, head_sha, title, easystacks:
    /// [{path, base, head}], easyconfigs: [{path, base, head}]}` or an array
    /// of them.
    ///
    /// Repeat the flag, or pass several paths after one flag. A shell glob
    /// `in/prs/*.json` is the second form.
    #[arg(long = "pr", num_args = 1.., required_unless_present = "open")]
    prs: Vec<PathBuf>,
    /// Read open easyconfigs pull requests from `OWNER/NAME` over HTTPS.
    ///
    /// Requires `--kind easyconfigs`. Those pull requests are added to any
    /// `--pr` files. `GITHUB_TOKEN` or `GH_TOKEN` is sent to api.github.com when set. A repository that is not `owner/name`
    /// is an error before a request is sent. A changed-file list that stops
    /// at GitHub's limit of 3000 files is kept; the record notes
    /// `truncated at GitHub's limit`.
    #[arg(long)]
    open: Option<String>,
    /// Git ref for the base text of files read by `--open`.
    ///
    /// Defaults to `develop`. A branch such as `release/2026.1` is a valid
    /// ref. A ref git would reject is an error before a request is sent.
    #[arg(long = "base-ref")]
    base_ref: Option<String>,
    /// `software-layer` (the default) reads easystack additions. `easyconfigs`
    /// reads changed `.eb` files.
    #[arg(long, value_enum, default_value = "software-layer")]
    kind: OverlapKind,
    /// Easyconfig tree of the EasyBuild release the stack uses. Repeatable;
    /// later trees take precedence.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Easyconfigs for one `from-commit` pin, as `<commit>=<dir>`. Repeatable.
    #[arg(long = "commit-tree")]
    commit_trees: Vec<String>,
    /// Installed modules, one `Name/VersionFull` per line.
    ///
    /// Required for `--kind software-layer`. For `--kind easyconfigs`,
    /// `to_build` is the closure minus this list when the flag is set, and
    /// the new modules when it is absent.
    #[arg(long)]
    installed: Option<PathBuf>,
    /// Stack version whose easystacks count. Ignored for `--kind easyconfigs`.
    #[arg(long, default_value = "2026.06")]
    eessi_version: String,
    /// Label for where the installed list came from, e.g. a CPU target.
    #[arg(long, default_value = "")]
    installed_label: String,
    /// Skip easystack paths containing this substring. Repeatable.
    #[arg(long = "exclude-path")]
    exclude_paths: Vec<String>,
    /// Keep only easystack paths containing this substring. Repeatable.
    /// With none set, every path that survives `--exclude-path` is kept.
    #[arg(long = "include-path")]
    include_paths: Vec<String>,
    /// Dependencies to drop the way EasyBuild's `--filter-deps` drops them.
    ///
    /// Comma-separated. A name drops every version and the whole subtree under
    /// it. `name=version` drops that version. `name=[low:high]` drops a
    /// version range, with `[`/`]` inclusive and the opposite bracket
    /// exclusive. When the flag is omitted, `EASYBUILD_FILTER_DEPS` is used
    /// if it is set.
    #[arg(long, value_delimiter = ',')]
    filter_deps: Vec<String>,
    /// Lmod `.modulerc.lua` file, or a module tree to scan for them.
    ///
    /// `module_version("Name/full", "alias")` makes `Name/alias` installed
    /// when `Name/full` is. Repeatable.
    #[arg(long = "installed-modulerc")]
    installed_modulerc: Vec<PathBuf>,
    /// Installed easyblocks package (`easybuild/easyblocks`). Repeatable.
    ///
    /// Passing any root checks every easyblock class. A software-specific
    /// class none of them defines is `easyblock <class> missing` and is not
    /// counted as a module to build.
    #[arg(long = "easyblocks")]
    easyblocks: Vec<PathBuf>,
    /// Easyblocks added by one `include-easyblocks-from-commit`, as
    /// `<commit>=<dir>`. The directory is the easyblock files that commit
    /// touches, which is what EasyBuild includes ahead of the installed
    /// package. Repeatable.
    #[arg(long = "easyblocks-commit")]
    easyblocks_commits: Vec<String>,
    /// Timestamp to record (RFC 3339); defaults to now, in UTC.
    #[arg(long)]
    generated_at: Option<String>,
    /// Write `merge-order.toml`: an order that builds each shared module once.
    #[arg(long)]
    merge_order: bool,
    /// Pull request already merged. Repeat the flag. Implies `--merge-order`.
    #[arg(long)]
    merged: Vec<u64>,
    /// Pull request to judge on its own. Repeat the flag.
    ///
    /// Writes `merge-impact.toml`: other pull requests whose build set shrinks,
    /// or whose depends-on edge from this pull request resolves. This is the
    /// effect of merging this pull request alone, not the residual after
    /// earlier steps of `--merge-order`.
    #[arg(long)]
    impact: Vec<u64>,
    /// Repository URL used for links in the Markdown report.
    ///
    /// Defaults to `https://github.com/EESSI/software-layer`, or to
    /// `https://github.com/easybuilders/easybuild-easyconfigs` for
    /// `--kind easyconfigs`.
    #[arg(long)]
    repo_url: Option<String>,
    /// Output directory: `prs/<N>.toml`, `overlap.toml`, `overlap.md`.
    #[arg(long, default_value = "pr-overlap")]
    out_dir: PathBuf,
    /// Close every entry of each changed easystack, not only added lines.
    ///
    /// The EESSI bot builds every entry of a changed easystack that is not
    /// installed yet. With one `--installed` list, that set is `to_build`.
    /// `--arch-installed` implies this flag.
    #[arg(long)]
    bot_build_set: bool,
    /// Installed modules for one architecture, as `ARCH=FILE`. Repeatable.
    ///
    /// Implies `--bot-build-set`. Each file is one `Name/VersionFull` per
    /// line, the same as `--installed`. The name before `=` is the label
    /// recorded for that architecture. Replaces `--installed`.
    #[arg(long = "arch-installed")]
    arch_installed: Vec<String>,
}

#[derive(clap::Args, Debug)]
struct RebuildSetArgs {
    /// Patched easyconfig filename. Repeatable. A value that is a file and
    /// does not end in `.eb` is read as a list, one filename per line.
    #[arg(long = "changed", required_unless_present = "findings")]
    changed: Vec<String>,
    /// Deployed easystack. Repeatable. `from-commit` is resolved with
    /// `--commit-tree`, the same way as `pr-overlap`. Without it, every
    /// installed module is a root, read as `Name-VersionFull.eb`.
    #[arg(long = "easystack")]
    easystacks: Vec<PathBuf>,
    /// Vulnerability scanner export (CSV with `severity`, `vuln_id`,
    /// `package`, and `used_in`). Every installed module in `used_in` is
    /// patched; writes `findings.json`, `findings.md`, `findings.csv`,
    /// `backport.md`, and the per-finding route report `fix-cost.json`,
    /// `fix-cost.tsv`, and `fix-cost.md`.
    #[arg(long)]
    findings: Option<PathBuf>,
    /// Site reachability file. Requires `--findings`.
    ///
    /// One `name class` per line. A `#` line is a comment. The class is
    /// `cross-user`, `network-facing`, `local-only`, or `not-reachable`.
    /// A name replaces the built-in class or adds one. The built-in names
    /// are Jupyter server, JupyterLab, notebook, cURL, urllib3, aiohttp,
    /// tornado, cryptography, and git. Any other name stays unclassified.
    #[arg(long, requires = "findings")]
    reachability: Option<PathBuf>,
    /// Easyconfig tree of the EasyBuild release the stack uses. Repeatable;
    /// later trees take precedence.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Easyconfigs for one `from-commit` pin, as `<commit>=<dir>`. Repeatable.
    #[arg(long = "commit-tree")]
    commit_trees: Vec<String>,
    /// Installed modules, one `Name/VersionFull` per line.
    #[arg(long)]
    installed: PathBuf,
    /// Label for where the installed list came from, for example a CPU target.
    #[arg(long, default_value = "")]
    installed_label: String,
    /// Dependencies to drop the way EasyBuild's `--filter-deps` drops them.
    ///
    /// Comma-separated, same matching as `pr-overlap`. When the flag is
    /// omitted, `EASYBUILD_FILTER_DEPS` is used if it is set.
    #[arg(long, value_delimiter = ',')]
    filter_deps: Vec<String>,
    /// Lmod `.modulerc.lua` file, or a module tree to scan for them. Repeatable.
    #[arg(long = "installed-modulerc")]
    installed_modulerc: Vec<PathBuf>,
    /// Installed easyblocks package (`easybuild/easyblocks`). Repeatable.
    ///
    /// A missing class is recorded and left in the set: the module is already
    /// installed.
    #[arg(long = "easyblocks")]
    easyblocks: Vec<PathBuf>,
    /// Easyblocks added by one `include-easyblocks-from-commit`, as
    /// `<commit>=<dir>`. Repeatable.
    #[arg(long = "easyblocks-commit")]
    easyblocks_commits: Vec<String>,
    /// Timestamp to record (RFC 3339); defaults to now, in UTC.
    #[arg(long)]
    generated_at: Option<String>,
    /// Installed EESSI prefix (`$EESSI_SOFTWARE_PATH`).
    ///
    /// Static archives are read from `<prefix>/software/<name>/<version>/lib*/`.
    /// A patched module with no `*.a` there cannot have been linked
    /// statically, so a builddependency-only dependent is no-rebuild.
    #[arg(long)]
    prefix: Option<PathBuf>,
    /// Compare defined dynamic symbols of the remaining review dependents
    /// with the patched library's exports. Requires `--prefix`.
    ///
    /// A dependent that defines one of those exports is must-rebuild. A
    /// dependent that defines none is no-rebuild. An empty export set stays
    /// in review. The scan sees dynamic symbols only: a hidden or inlined
    /// static link is a false no-rebuild, and a short name shared with
    /// another library is a false must-rebuild.
    #[arg(long)]
    check_static: bool,
    /// JSON of `eb-local consumers NAME/VERSION --json`. Repeatable.
    ///
    /// Joins the declared closure with what the installed files bind to.
    /// Each row of the document's module gains `observed` (`through-forwarder`,
    /// `bound-to-base`, `bound-to-local`, `follows-name`, `declared-only`, or
    /// `not-installed`), `action` (`switch`, `rebuild`, `reload`, `review`, or
    /// `none`), and `action_reason`. `class` and `reason` do not change.
    /// Consumers the files show and the closure does not name go to
    /// `observed_only`. A file that is not that document is refused.
    #[arg(long = "bindings")]
    bindings: Vec<PathBuf>,
    /// Output directory: `rebuild-set.json`, `rebuild-set.md`, `rebuilds/`.
    ///
    /// With `--findings`, also `findings.json`, `findings.md`, `findings.csv`,
    /// `backport.md`, `fix-cost.json`, `fix-cost.tsv`, and `fix-cost.md`.
    #[arg(long, default_value = "rebuild-set")]
    out_dir: PathBuf,
}

#[derive(clap::Args, Debug)]
struct ComponentReachArgs {
    /// Component name. ASCII case is ignored, so `curl` matches `cURL`.
    ///
    /// Pass this, `--purl`, or `--cve`.
    #[arg(long, required_unless_present_any = ["purl", "cve"], conflicts_with = "cve")]
    component: Option<String>,
    /// Exact version, `*`, or a requirement such as `>=8,<9`.
    ///
    /// Required with `--component`. With `--purl`, it replaces the version
    /// in the URL. Not allowed with `--cve`, which takes versions from OSV.
    #[arg(long)]
    version: Option<String>,
    /// Package URL, for example `pkg:cargo/rustls-webpki@0.102.8`.
    #[arg(long, conflicts_with_all = ["component", "cve"])]
    purl: Option<String>,
    /// CVE id, or another OSV id. Affected packages come from OSV.
    #[arg(long, conflicts_with_all = ["component", "purl", "version"])]
    cve: Option<String>,
    /// Toolchain generation, for example `2026.1`.
    #[arg(long)]
    generation: String,
    /// Easyconfig tree. Repeatable; later trees take precedence.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Installed modules, one `Name/version-toolchain` per line.
    #[arg(long)]
    installed: Option<PathBuf>,
    /// Deployed easystack. Repeatable. With none, the generation is the stack.
    #[arg(long = "easystack")]
    easystacks: Vec<PathBuf>,
    /// Deployed easystack fetched over HTTPS. Repeatable.
    #[arg(long = "easystack-url")]
    easystack_urls: Vec<String>,
    /// Compat-layer components, `name version` or `name==version` per line.
    #[arg(long)]
    compat_layer: Option<PathBuf>,
    /// Dependencies to drop before the closure, EasyBuild `--filter-deps`.
    #[arg(long, value_delimiter = ',')]
    filter_deps: Vec<String>,
    /// JSON of `eb-local consumers NAME/VERSION --json`. Repeatable.
    ///
    /// Joins the declared closure with what the installed files bind to.
    /// Each row of the document's module gains `observed` (`through-forwarder`,
    /// `bound-to-base`, `bound-to-local`, `follows-name`, `declared-only`, or
    /// `not-installed`), `action` (`switch`, `rebuild`, `reload`, `review`, or
    /// `none`), and `action_reason`. `class` and `reason` do not change.
    /// Consumers the files show and the closure does not name go to
    /// `observed_only`. A file that is not that document is refused.
    #[arg(long = "bindings")]
    bindings: Vec<PathBuf>,
    /// Timestamp to record (RFC 3339); defaults to now, in UTC.
    #[arg(long)]
    generated_at: Option<String>,
    /// Output directory: `component-reach.toml`, `.json`, and `.md`.
    #[arg(long, default_value = "component-reach")]
    out_dir: PathBuf,
    /// Directory of recorded OSV responses (`queries.json` plus one body per
    /// query). Absent, `--cve` asks api.osv.dev. Hidden: the reach tests use
    /// it so they do not depend on the live records.
    #[arg(long, hide = true)]
    osv_cache: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct WhereArgs {
    /// Module name, `MODULE/VERSION`, or glob pattern (required unless `--verify` or `--targets`).
    query: Option<String>,
    /// Shared world-readable inventory root (or set `EB_STACK_INVENTORY_DIR`).
    #[arg(long)]
    inventory_dir: Option<PathBuf>,
    /// Trusted Ed25519 public key (SPKI PEM or 64-hex; or set `EB_STACK_INVENTORY_PUBKEY`).
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// Refuse unsigned shard inventories. Needs `--public-key` or
    /// `EB_STACK_INVENTORY_PUBKEY`; without a trusted key it is a usage error.
    #[arg(long)]
    require_signature: bool,
    /// Restrict query to target(s); repeatable (`noarch` is always included).
    #[arg(long = "target")]
    targets_filter: Vec<String>,
    /// Optional `targets.toml` mapping targets to labels, trees, and Slurm partitions
    /// (defaults to `<inventory-dir>/targets.toml` if present).
    #[arg(long)]
    targets_map: Option<PathBuf>,
    /// Case-sensitive exact module and version match.
    #[arg(long)]
    exact: bool,
    /// Substring match against module name or version.
    #[arg(long)]
    contains: bool,
    /// Show shard, path, digest, and timestamp per target hit.
    #[arg(long)]
    verbose: bool,
    /// Flag shard inventories older than this many hours.
    #[arg(long)]
    max_age_hours: Option<u64>,
    /// Verify every shard inventory file in `--inventory-dir` and exit non-zero on error.
    /// Finding no shard inventory to verify is an error.
    #[arg(long, conflicts_with = "list_targets")]
    verify: bool,
    /// List known targets, shard counts, and module counts.
    #[arg(long = "targets", conflicts_with = "verify")]
    list_targets: bool,
    /// Print machine-readable JSON.
    #[arg(long, conflicts_with = "tsv")]
    json: bool,
    /// Print tab-separated rows (query mode only).
    #[arg(long, conflicts_with = "json")]
    tsv: bool,
    /// Disable automatic `eb-where` Zig companion acceleration and force the pure-Rust engine.
    #[arg(long)]
    no_zig: bool,
}

#[derive(clap::Args, Debug)]
struct InventoryEmitArgs {
    /// Hardware target name (e.g. `x86_64-zen2`, `x86_64-gpu`) or `noarch`.
    #[arg(long)]
    target: String,
    /// Build shard identifier (e.g. `shard-01`, `full`).
    #[arg(long)]
    shard: String,
    /// Lmod `modules/all` directory to scan; repeatable.
    #[arg(long = "modules-dir", required = true)]
    modules_dirs: Vec<PathBuf>,
    /// Shared world-readable inventory root (`<out-dir>/shards/<target>/<shard>.json`).
    #[arg(long)]
    out_dir: PathBuf,
    /// Scope override (`arch` or `noarch`; defaults to `noarch` when `--target noarch`).
    #[arg(long)]
    scope: Option<String>,
    /// Logical software tree path recorded in metadata (defaults to first `--modules-dir`).
    #[arg(long)]
    tree: Option<String>,
    /// Optional newline-delimited list of module names or `module/version` pairs to include.
    #[arg(long)]
    only_list: Option<PathBuf>,
    /// Ed25519 private signing key (RFC 8410 PKCS#8 PEM or 64-hex seed). Must not reside inside `--out-dir`.
    #[arg(long)]
    key: Option<PathBuf>,
    /// Override RFC 3339 UTC timestamp (defaults to now).
    #[arg(long)]
    generated_at: Option<String>,
    /// Producer identifier string (defaults to `eb-stack/<version>`).
    #[arg(long)]
    producer: Option<String>,
    /// Print machine-readable JSON summary.
    #[arg(long)]
    json: bool,
    /// Disable automatic `eb-where` Zig companion acceleration and force the pure-Rust emitter.
    #[arg(long)]
    no_zig: bool,
}

#[derive(Subcommand, Debug)]
enum ReproCommand {
    /// Summarize a collected reproduction run for the scoreboard.
    ///
    /// Reads the per-case JSON a suite run wrote under `EB_REPRO_SCORES`
    /// and prints the scoreboard's own table shape. With `--ratchet`, it
    /// also holds the run to the committed allowance counts and exits
    /// nonzero on any disagreement, which is the same gate the suite
    /// applies per case.
    #[command(
        after_long_help = "Examples:\n  eb-stack repro summary --scores scores/\n  eb-stack repro summary --scores scores/ --ratchet tests/repro_ratchet.json --json"
    )]
    Summary {
        /// Directory of per-case score artifacts.
        #[arg(long)]
        scores: PathBuf,
        /// The committed allowance counts to check the run against.
        #[arg(long)]
        ratchet: Option<PathBuf>,
        /// Print the collected scores as JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum LedgerCommand {
    /// Sign a build receipt or countersign a complete, authenticated log head with ML-DSA-65.
    #[cfg(unix)]
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger sign-evidence --receipt receipt.json --origin lab --tree 2026.06 --key builder.pem --public-key builder.pub --signature receipt.sig.json\n  eb-stack ledger sign-evidence --head head.json --log stack.jsonl --ledger-key ledger.pub --origin lab --tree 2026.06 --key publisher.pem --public-key publisher.pub --signature head.sig.json"
    )]
    SignEvidence(ledger_evidence::Sign),
    /// Check detached ML-DSA-65 evidence against a supplied public key, site and tree.
    #[cfg(unix)]
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger verify-evidence --receipt receipt.json --origin lab --tree 2026.06 --public-key builder.pub --signature receipt.sig.json\n  eb-stack ledger verify-evidence --head head.json --log stack.jsonl --ledger-key ledger.pub --origin lab --tree 2026.06 --public-key publisher.pub --signature head.sig.json"
    )]
    VerifyEvidence(ledger_evidence::Evidence),
    /// Append one record to the log and its tile log, and sign the new head.
    ///
    /// The record is a JSON object with the ledger fields. It is written as
    /// one canonical line: keys sorted, no whitespace, integers only, with
    /// `index` (its leaf number) and `id` (SHA-256 of the record without
    /// `id` and `sig`) filled in. `ts` defaults to now, in UTC. The log file
    /// is locked for the append. The same line goes into the tile log beside
    /// the file, and with `--key` its checkpoint is signed too.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger append record.json --log ledger/2026.06.jsonl\n  eb-stack ledger append record.json --log ledger/2026.06.jsonl --expect-head head.json --key ~/keys/ledger.pem --head-out head.json"
    )]
    Append {
        /// The record, a JSON object file.
        record: PathBuf,
        /// The JSON Lines log. Created when absent.
        #[arg(long)]
        log: PathBuf,
        /// Refuse the append unless the log is still at this head's size and root.
        #[arg(long)]
        expect_head: Option<PathBuf>,
        /// Ed25519 PKCS#8 PEM key that signs the new head. Refused inside the log's directory.
        #[arg(long, requires = "head_out")]
        key: Option<PathBuf>,
        /// File for the signed head after the append.
        #[arg(long, requires = "key")]
        head_out: Option<PathBuf>,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// Checkpoint origin for the tile log. Defaults to `eb-stack-ledger/<stack>/<year>`.
        #[arg(long, requires = "key")]
        origin: Option<String>,
    },
    /// Sign the log's current head and the tile log's checkpoint.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger head --log ledger/2026.06.jsonl --key ~/keys/ledger.pem --out anchor.json"
    )]
    Head {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// Ed25519 PKCS#8 PEM key. Refused inside the log's directory.
        #[arg(long)]
        key: PathBuf,
        /// File for the signed head.
        #[arg(long)]
        out: PathBuf,
        /// Signing time, RFC 3339 in UTC. Defaults to now.
        #[arg(long)]
        ts: Option<String>,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// Checkpoint origin. Defaults to `eb-stack-ledger/<stack>/<year>` from the first record.
        #[arg(long)]
        origin: Option<String>,
    },
    /// Write the tile log beside the ledger, or bring it up to date.
    ///
    /// Appends the lines the tile log lacks. A tile log whose entries
    /// disagree with the ledger is moved to `<tiles>.stale-<time>` and
    /// rebuilt from the ledger.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger tiles --log ledger/2026.06.jsonl\n  eb-stack ledger tiles --log ledger/2026.06.jsonl --tiles /srv/tiles/2026.06"
    )]
    Tiles {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
    },
    /// Find records by key through the tile log's sidecars.
    ///
    /// A record matches when it carries every `--key`. Keys are
    /// `module=NAME`, `pkg=SOFTWARE`, `target=T`, `action=A`, `route=R`,
    /// `actor=WHO`, `id=HEX`, and `job=J` from `build.job`. Each match is
    /// proven in the signed checkpoint before it is printed; matches past
    /// the checkpoint are counted and left out.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger find --log ledger/2026.06.jsonl --public-key ledger.pub --key pkg=PETSc\n  eb-stack ledger find --log ledger/2026.06.jsonl --public-key ledger.pub --key pkg=VASP --key route=kvm --json"
    )]
    Find {
        /// The JSON Lines log; its first line gives the checkpoint origin.
        #[arg(long)]
        log: PathBuf,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// A `field=value` key; repeat to match every one.
        #[arg(long = "key", value_name = "FIELD=VALUE", required = true)]
        key: Vec<String>,
        /// Ed25519 public key the checkpoint is signed by: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: PathBuf,
        /// Checkpoint origin. Defaults to `eb-stack-ledger/<stack>/<year>` from the first record.
        #[arg(long)]
        origin: Option<String>,
        /// Print the records as a JSON array instead of index and line.
        #[arg(long)]
        json: bool,
    },
    /// List records, newest first, or say what provided a module at a time.
    ///
    /// `--provider MODULE` prints, oldest first, the install, rebuild,
    /// retire, unretire, move, remove, forward, unforward and correction
    /// records of that module up to `--at`, and then the provider they end
    /// in: its state, its location, what a forwarded location leads to, the
    /// end condition of that forward, and the index and id of the deciding
    /// record. A `started` record nothing has finished or aborted is
    /// reported as open and is never the provider. A `finished` correction
    /// or unforward voids the record it corrects.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger show --log ledger/2026.06.jsonl\n  eb-stack ledger show --log ledger/2026.06.jsonl --package PETSc/3.25.0-foss-2026.1 --json\n  eb-stack ledger show --log ledger/2026.06.jsonl --provider PETSc/3.25.0-foss-2026.1 --at 2026-11-03T10:00:00Z"
    )]
    Show {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// A module name (`PETSc/3.25.0-foss-2026.1`) or a software name (`PETSc`).
        #[arg(long, conflicts_with = "provider")]
        package: Option<String>,
        /// A full module name: print the chain of records that decide where it is, and its provider.
        #[arg(long, value_name = "MODULE")]
        provider: Option<String>,
        /// With `--provider`: the CPU target (`x86_64/amd/zen4`). Needed when the module has records on several.
        #[arg(long, requires = "provider")]
        target: Option<String>,
        /// With `--provider`: answer for this time, RFC 3339. Defaults to every record.
        #[arg(long, value_name = "RFC3339", requires = "provider")]
        at: Option<String>,
        /// Print JSON instead of a table: the records as an array, or the `--provider` report.
        #[arg(long)]
        json: bool,
    },
    /// Check an inclusion or a consistency proof against signed heads.
    ///
    /// `--record N --head HEAD` checks that record N is in HEAD.
    /// `--from HEAD1 --to HEAD2` checks that HEAD2 extends HEAD1. Every head
    /// must be signed by `--public-key`. The tile log must extend the head
    /// and hold the same lines, and a checkpoint it holds must be signed by
    /// the same key. Exit status 1 when a proof, a signature or the tile
    /// log does not check. `--links` also checks that every `supersedes`,
    /// `superseded_by`, `moved_from`, `moved_to` and `corrects` names an
    /// earlier record of the same module and target, prints each one that
    /// does not, and exits with status 1 when there is one.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger verify --log ledger/2026.06.jsonl --public-key ledger.pub --record 3 --head head.json\n  eb-stack ledger verify --log ledger/2026.06.jsonl --public-key ledger.pub --from anchor-1102.json --to anchor-1103.json\n  eb-stack ledger verify --log ledger/2026.06.jsonl --public-key ledger.pub --from anchor-1102.json --to anchor-1103.json --links",
        group(clap::ArgGroup::new("proof").required(true).args(["record", "from"]))
    )]
    Verify {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// Ed25519 public key heads are signed by: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: PathBuf,
        /// Leaf number of the record to prove.
        #[arg(long, requires = "head", conflicts_with_all = ["from", "to"])]
        record: Option<usize>,
        /// Signed head the record must be in.
        #[arg(long, requires = "record")]
        head: Option<PathBuf>,
        /// The earlier signed head.
        #[arg(long, requires = "to")]
        from: Option<PathBuf>,
        /// The later signed head, which must extend --from.
        #[arg(long, requires = "from")]
        to: Option<PathBuf>,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// Checkpoint origin. Defaults to `eb-stack-ledger/<stack>/<year>` from the first record.
        #[arg(long)]
        origin: Option<String>,
        /// Also check that every link names an earlier record of the same module and target.
        #[arg(long)]
        links: bool,
    },
    /// Export a standalone RFC 9162 inclusion proof packet for one record.
    ///
    /// Writes a self-contained `eb-stack-ledger-proof` JSON packet carrying
    /// the canonical record line, leaf index, Merkle inclusion proof hashes,
    /// and signed tree head so downstream verifiers (such as `eb-local
    /// closure verify --ledger-proof`) can verify inclusion offline without
    /// the full ledger file.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger prove --log ledger/2026.06.jsonl --record 3 --head head.json --public-key ledger.pub --out closure.ledger-proof.json"
    )]
    Prove {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// Leaf number of the record to prove.
        #[arg(long)]
        record: usize,
        /// Signed head covering `--record`.
        #[arg(long)]
        head: PathBuf,
        /// Optional Ed25519 public key to check `--head` against: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// Output file for the JSON proof packet. Prints to stdout when omitted.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Append observed history from a manifest pinned by its SHA-256.
    ///
    /// Each observation in the manifest becomes one `finding` record at the
    /// manifest's `observed_at`, with the manifest id, its SHA-256 and the
    /// observation's provenance in `build`. A rerun appends nothing: the
    /// ledger acknowledges every record as already recorded. A manifest id
    /// backfilled from other bytes, or an event id recorded with other
    /// content, is refused before anything is appended. Every path is
    /// absolute and free of symbolic links. Prints a JSON summary. Exit
    /// status 2 on a refusal, 75 when an append did not finish; run the same
    /// command again.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger backfill --log /srv/ledger/2026.06.jsonl --key /etc/eb-stack/ledger.pem --head /srv/heads/2026.06.json --public-key /etc/eb-stack/ledger.pub --manifest /srv/audit/audit-1.json --manifest-sha256 \"$(sha256sum /srv/audit/audit-1.json | cut -d' ' -f1)\""
    )]
    Backfill {
        /// The JSON Lines log. Created when absent.
        #[arg(long)]
        log: PathBuf,
        /// Ed25519 PKCS#8 PEM key. Refused inside the log's or the head's directory.
        #[arg(long)]
        key: PathBuf,
        /// File for the signed head after each append.
        #[arg(long)]
        head: PathBuf,
        /// Ed25519 public key the head is signed by: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: PathBuf,
        /// The observed-history manifest (schema `eb-staged-rebuild/observed-backfill/1`).
        #[arg(long)]
        manifest: PathBuf,
        /// SHA-256 of the manifest's bytes, 64 lower-case hex characters.
        #[arg(long)]
        manifest_sha256: String,
        /// Checkpoint origin registered for this log. Defaults to the first record's stack and year.
        #[arg(long)]
        origin: Option<String>,
    },
    /// Sign today's head and add it to a directory of immutable daily anchors.
    ///
    /// The head is signed now and published as `<anchors>/<YYYY-MM-DD>.head.json`
    /// (UTC) once `ledger verify` proves it binds to the log and extends the
    /// latest anchor. A file is never replaced: a second run on the same day
    /// proves the day's anchor still extends into the log and reports it
    /// with `"status": "exists"`. An anchor dated after today, a rewritten
    /// or truncated log, and anchors signed by different keys are refused.
    /// Prints a JSON summary. Exit status 2 on a refusal, 75 when signing
    /// did not finish; run the same command again.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger anchor --log /srv/ledger/2026.06.jsonl --key /etc/eb-stack/ledger.pem --public-key /etc/eb-stack/ledger.pub --anchors /srv/ledger-anchors"
    )]
    Anchor {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// Ed25519 PKCS#8 PEM key. Refused inside the log's or the anchors' directory.
        #[arg(long)]
        key: PathBuf,
        /// Ed25519 public key every anchor is signed by: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: PathBuf,
        /// Directory of daily anchors, outside the log's directory.
        #[arg(long)]
        anchors: PathBuf,
        /// Checkpoint origin registered for this log. Defaults to the first record's stack and year.
        #[arg(long)]
        origin: Option<String>,
    },
    /// Prove the chain of daily anchors against the log.
    ///
    /// Every anchor must extend the one before it, and the latest must bind
    /// to the log. Prints a JSON summary. Exit status 2 when a proof does
    /// not check.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger verify-anchors --log /srv/ledger/2026.06.jsonl --public-key /etc/eb-stack/ledger.pub --anchors /srv/ledger-anchors"
    )]
    VerifyAnchors {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// Ed25519 public key every anchor is signed by: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: PathBuf,
        /// Directory of daily anchors.
        #[arg(long)]
        anchors: PathBuf,
    },
    /// Write JSON and Markdown history of every package in a verified log.
    ///
    /// The head must be signed by `--public-key` and cover every record. The
    /// output directory gets `index.json`, `index.md`, and
    /// `packages/<name>.json` and `packages/<name>.md` for every package
    /// (the part of a module name before the first `/`). The same log and
    /// head always give the same bytes. Prints a JSON summary. Exit status 2
    /// on a refusal, including a head that covers fewer records than the log.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger project --log /srv/ledger/2026.06.jsonl --head /srv/heads/2026.06.json --public-key /etc/eb-stack/ledger.pub --out /srv/www/ledger-history"
    )]
    Project {
        /// The JSON Lines log.
        #[arg(long)]
        log: PathBuf,
        /// A signed head that covers every record.
        #[arg(long)]
        head: PathBuf,
        /// Ed25519 public key the head is signed by: PEM, or 64 hex characters.
        #[arg(long)]
        public_key: PathBuf,
        /// Output directory. Holds nothing but a projection.
        #[arg(long)]
        out: PathBuf,
    },
    /// Ingest an EESSI bot build tarball (or unpacked directory) into the ledger.
    ///
    /// Scans `modules/all/<Name>/<Version>.lua` and `software/<Name>/<Version>/easybuild/*.eb`
    /// inside `--tarball`, merges optional `.meta.txt` / JSON provenance from `--meta`,
    /// and appends one `install` record per module with a deterministic `build.event_id`.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger ingest-bot --log ledger/2026.06.jsonl --tarball eessi-2026.06-software-linux-x86_64-amd-zen4.tar.gz --meta eessi-2026.06.meta.txt --stack 2026.06 --prefix /cvmfs/software.example.org"
    )]
    IngestBot {
        /// The JSON Lines log. Created when absent.
        #[arg(long)]
        log: PathBuf,
        /// EESSI bot tarball (`.tar.gz`, `.tgz`, `.tar.zst`, `.tar`) or unpacked directory.
        #[arg(long)]
        tarball: PathBuf,
        /// Optional `.meta.txt` or JSON metadata file alongside the tarball.
        #[arg(long)]
        meta: Option<PathBuf>,
        /// Stack identifier (`2026.06`).
        #[arg(long)]
        stack: String,
        /// Microarchitecture target (`x86_64/amd/zen4`). Inferred from tarball paths when omitted.
        #[arg(long)]
        target: Option<String>,
        /// Actor writing the record.
        #[arg(long, default_value = "eessi-bot-software-layer")]
        actor: String,
        /// CVMFS mount prefix (`/cvmfs/software.example.org`, `/cvmfs/software.eessi.io`).
        #[arg(long, default_value = "/cvmfs/software.eessi.io")]
        prefix: String,
        /// Optional execution route (`native`, `cpuid`, `kvm`, `tcg`, `qemu`).
        #[arg(long)]
        route: Option<String>,
        /// Optional reason text.
        #[arg(long)]
        reason: Option<String>,
        /// Optional RFC 3339 UTC timestamp override.
        #[arg(long)]
        ts: Option<String>,
        /// Refuse the append unless the log is still at this head's size and root.
        #[arg(long)]
        expect_head: Option<PathBuf>,
        /// Ed25519 PKCS#8 PEM key that signs the new head. Refused inside the log's directory.
        #[arg(long, requires = "head_out")]
        key: Option<PathBuf>,
        /// File for the signed head after the append.
        #[arg(long, requires = "key")]
        head_out: Option<PathBuf>,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// Checkpoint origin for the tile log. Defaults to `eb-stack-ledger/<stack>/<year>`.
        #[arg(long, requires = "key")]
        origin: Option<String>,
        /// Print the appended records as a JSON array.
        #[arg(long)]
        json: bool,
    },
    /// Record a closure archive from its export receipt and write its inclusion proof.
    ///
    /// Reads the JSON that `eb-local closure export --json` printed, appends one
    /// `closure` record for the archive, signs the new head, and writes the
    /// record's RFC 9162 inclusion proof packet beside the archive. Recording the
    /// same archive again acknowledges the existing record.
    #[command(
        after_long_help = "Examples:\n  eb-local closure export MyApp/2.0-foss-2026.1 -o myapp.tar.zst --json > myapp.tar.zst.json\n  eb-stack ledger ingest-closure --log ledger/2026.06.jsonl --export myapp.tar.zst.json --module MyApp/2.0-foss-2026.1 --stack 2026.06 --target x86_64/amd/zen2 --actor your-team --location ~/eessi-workflow-installs/0123 --key keys/ledger.pem --head-out ledger/2026.06.head.json --public-key keys/ledger.pub"
    )]
    IngestClosure {
        /// The JSON Lines log. Created when absent.
        #[arg(long)]
        log: PathBuf,
        /// The receipt `eb-local closure export --json` printed.
        #[arg(long)]
        export: PathBuf,
        /// The root module the closure was exported for.
        #[arg(long)]
        module: String,
        /// Stack identifier, such as 2026.06.
        #[arg(long)]
        stack: String,
        /// Microarchitecture target, such as x86_64/amd/zen2.
        #[arg(long)]
        target: String,
        /// Actor writing the record.
        #[arg(long)]
        actor: String,
        /// The prefix the closure was exported from.
        #[arg(long)]
        location: String,
        /// Refuse the append unless the log is still at this head's size and root.
        #[arg(long)]
        expect_head: Option<PathBuf>,
        /// Ed25519 PKCS#8 PEM key that signs the new head. Refused inside the log's directory.
        #[arg(long)]
        key: PathBuf,
        /// File for the signed head after the append.
        #[arg(long)]
        head_out: PathBuf,
        /// Check the signed head against this Ed25519 public key before writing the proof.
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// The proof packet. Defaults to the archive's path with `.ledger-proof.json`.
        #[arg(long)]
        proof_out: Option<PathBuf>,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// Checkpoint origin for the tile log. Defaults to `eb-stack-ledger/<stack>/<year>`.
        #[arg(long)]
        origin: Option<String>,
    },
    /// Record a module migration from a site GPFS tree to a CVMFS repository.
    ///
    /// Verifies that any given `--moved-from` or `--moved-to` record id exists in `--log`.
    /// When `--from-location` is passed without `--moved-from`, appends the `retire` record
    /// for `--from-location` first and links its id as `moved_from` on the `move` record.
    #[command(
        after_long_help = "Examples:\n  eb-stack ledger move --log ledger/2026.06.jsonl --stack 2026.06 --target x86_64/amd/zen4 --module QuantumESPRESSO/7.5-foss-2026.1 --actor site-maintainer --from-location /opt/site/software/QuantumESPRESSO/7.5-foss-2026.1 --location /cvmfs/software.example.org/2026.06/software/linux/x86_64/amd/zen4/software/QuantumESPRESSO/7.5-foss-2026.1 --moved-to 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )]
    Move {
        /// The JSON Lines log. Created when absent.
        #[arg(long)]
        log: PathBuf,
        /// Stack identifier (`2026.06`).
        #[arg(long)]
        stack: String,
        /// Microarchitecture target (`x86_64/amd/zen4`).
        #[arg(long)]
        target: String,
        /// Module identifier (`QuantumESPRESSO/7.5-foss-2026.1`).
        #[arg(long)]
        module: String,
        /// Actor writing the record.
        #[arg(long)]
        actor: String,
        /// New CVMFS location of the module.
        #[arg(long)]
        location: String,
        /// Old site GPFS location; when given without `--moved-from`, a `retire` record is appended first.
        #[arg(long)]
        from_location: Option<String>,
        /// Existing `retire` or prior `install` record id (64-hex) in `--log`.
        #[arg(long)]
        moved_from: Option<String>,
        /// Existing destination `install` record id (64-hex) in `--log`.
        #[arg(long)]
        moved_to: Option<String>,
        /// Optional reason text.
        #[arg(long)]
        reason: Option<String>,
        /// Optional execution route (`native`, `cpuid`, `kvm`, `tcg`, `qemu`).
        #[arg(long)]
        route: Option<String>,
        /// Optional RFC 3339 UTC timestamp override.
        #[arg(long)]
        ts: Option<String>,
        /// Refuse the append unless the log is still at this head's size and root.
        #[arg(long)]
        expect_head: Option<PathBuf>,
        /// Ed25519 PKCS#8 PEM key that signs the new head. Refused inside the log's directory.
        #[arg(long, requires = "head_out")]
        key: Option<PathBuf>,
        /// File for the signed head after the append.
        #[arg(long, requires = "key")]
        head_out: Option<PathBuf>,
        /// The tile log directory. Defaults to the log's path with `.tiles`.
        #[arg(long)]
        tiles: Option<PathBuf>,
        /// Checkpoint origin for the tile log. Defaults to `eb-stack-ledger/<stack>/<year>`.
        #[arg(long, requires = "key")]
        origin: Option<String>,
        /// Print the appended records as a JSON array.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum PackageCommand {
    /// Parse a foreign recipe into a canonical build manifest and planned SBOM.
    #[command(
        after_long_help = "Examples:\n  eb-stack package inspect --source recipe.yaml --format conda-forge --toolchain foss/2026.1 --out-dir bundle"
    )]
    Inspect(PackageInspectArgs),
    /// Resolve every declared profile and emit a canonical artifact bundle.
    #[command(
        after_long_help = "Examples:\n  eb-stack package plan --source recipe.yaml --format conda-forge --toolchain foss/2026.1 --easyconfigs easyconfigs/ --stack-policy stack.toml --out-dir bundle"
    )]
    Plan(PackagePlanArgs),
    /// Retarget an existing EasyBuild recipe using hierarchy + Resolvo selection.
    #[command(
        after_long_help = "Examples:\n  eb-stack package bump --source zlib-1.3.1-foss-2023b.eb --toolchain foss/2024a --easyconfigs easyconfigs/ --out-dir bundle\n  eb-stack package bump --source tqdm-4.67.3-GCCcore-14.3.0.eb --toolchain GCCcore/15.2.0 --latest --fetch-checksums --easyconfigs easyconfigs/ --out-dir bundle"
    )]
    Bump(PackageBumpArgs),
    /// Report the newest stable upstream release of EasyBuild recipes.
    ///
    /// The backend comes from each recipe's `source_urls` (PyPI, GitHub,
    /// GitLab, CRAN, crates.io, or the HTTP directory). Every listed version
    /// is printed as kept, or dropped with the reason: drafts, pre-releases,
    /// yanked releases, and the per-package override. GitHub requests send
    /// `GITHUB_TOKEN` or `GH_TOKEN` when set.
    #[command(
        after_long_help = "Examples:\n  eb-stack package latest --source easyconfigs/t/tqdm/tqdm-4.67.3-GCCcore-15.2.0.eb\n  eb-stack package latest --source a.eb --source b.eb --overrides site-overrides.toml --json"
    )]
    Latest(PackageLatestArgs),
}

#[derive(clap::Args, Debug)]
struct PackageLatestArgs {
    /// Easyconfig to check. Repeatable.
    #[arg(long = "source", required = true)]
    sources: Vec<PathBuf>,
    /// Overrides TOML, applied after the ones eb-stack ships. Repeatable.
    #[arg(long = "overrides")]
    overrides: Vec<PathBuf>,
    /// Print one JSON array instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct PackageInspectArgs {
    /// Foreign recipe file, or a registry name when `--format` is `pypi`, `cran`, or `cargo`.
    #[arg(long)]
    source: PathBuf,
    /// Recipe language. `auto` detects a file. `conda`, `crates`, `crates.io`, `lua`, and `perl6` are accepted spellings.
    #[arg(long, default_value = "auto")]
    format: String,
    /// Accepted for compatibility. Hidden. Prefer `--toolchain name/version`.
    #[arg(long, hide = true)]
    toolchain_name: Option<String>,
    /// Accepted for compatibility. Hidden. Prefer `--toolchain name/version`.
    ///
    /// An empty version is kept.
    #[arg(long, hide = true)]
    toolchain_version: Option<String>,
    /// Target toolchain as `name/version` (`foss/2026.1`) or `system`.
    ///
    /// `system` and `SYSTEM` select the SYSTEM toolchain. Its version is
    /// empty. `system/` is the same value. Same spelling as `stack solve
    /// --toolchain`.
    #[arg(
        long = "toolchain",
        value_name = "NAME/VERSION",
        required_unless_present_any = ["toolchain_name", "toolchain_version"],
        conflicts_with_all = ["toolchain_name", "toolchain_version"]
    )]
    toolchain_spec: Option<String>,
    /// Package-config TOML. Repeatable. Later layers override earlier ones.
    #[arg(long = "package-config")]
    package_configs: Vec<PathBuf>,
    /// Directory for `package.plan.json` and `package.sbom.cdx.json`.
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(clap::Args, Debug)]
struct PackagePlanArgs {
    #[command(flatten)]
    inspect: PackageInspectArgs,
    /// Easyconfig tree used as the robot. Repeatable; later trees win on one identity.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Stack policy TOML, or JSON when the path ends in `.json`.
    #[arg(long)]
    stack_policy: PathBuf,
    /// Positional SHA-256 override; repeat once for every source artifact.
    #[arg(long = "source-checksum", value_name = "SHA256")]
    source_checksums: Vec<String>,
    /// Repository index giving versions for dependencies that state none.
    ///
    /// A file that contains a `Package:` field is the index CRAN publishes
    /// as `PACKAGES`: stanzas of `Field: value` separated by blank lines.
    /// A file with no `Package:` field is a `name==version` list, one pin
    /// per line, the spelling `pip freeze` writes. A range is not a version
    /// and supplies nothing. A bare dependency name is normal in CRAN and
    /// on PyPI, and an `exts_list` entry still needs one concrete version.
    #[arg(long = "package-index", value_name = "FILE")]
    package_index: Option<PathBuf>,
    /// Optional package-source catalog layers for recursive robot-hole closure.
    ///
    /// Explicit catalog entries are ordered overrides. Argument order is layer
    /// order. Closure also activates when `--package-sources` or per-kind
    /// source roots are configured.
    #[arg(long = "package-catalog", value_name = "CATALOG.toml")]
    package_catalogs: Vec<PathBuf>,
    /// Optional package-neutral source-root TOML layers (EasyBuild / conda-forge / Spack / Cargo).
    #[arg(long = "package-sources", value_name = "SOURCES.toml")]
    package_sources: Vec<PathBuf>,
    /// Ordered EasyBuild easyconfig trees used to discover cross-generation recipes.
    #[arg(long = "easybuild-source", value_name = "DIR")]
    easybuild_sources: Vec<PathBuf>,
    /// Ordered conda-forge recipe or feedstock trees for foreign discovery.
    #[arg(long = "conda-source", value_name = "DIR")]
    conda_sources: Vec<PathBuf>,
    /// Ordered Spack package trees for foreign discovery.
    #[arg(long = "spack-source", value_name = "DIR")]
    spack_sources: Vec<PathBuf>,
    /// Ordered Cargo.toml / crates.io trees for PyO3 leftover discovery.
    #[arg(long = "cargo-source", value_name = "DIR")]
    cargo_sources: Vec<PathBuf>,
    /// Render an easyblock skeleton for the package into the bundle.
    ///
    /// Writes `easyblocks/<letter>/<module>.py`, ships it with the recipes,
    /// names the derived class as the easyblock, and moves the variant
    /// options it sets out of the emitted recipes. Without the flag a package
    /// that owes an easyblock gets a `missing-easyblock` residual instead.
    #[arg(long = "emit-easyblock")]
    emit_easyblock: bool,
}

#[derive(clap::Args, Debug)]
struct PackageBumpArgs {
    /// Easyconfig to retarget.
    #[arg(long)]
    source: PathBuf,
    /// Accepted for compatibility. Hidden. Prefer `--toolchain name/version`.
    #[arg(long, hide = true)]
    toolchain_name: Option<String>,
    /// Accepted for compatibility. Hidden. Prefer `--toolchain name/version`.
    ///
    /// An empty version is kept.
    #[arg(long, hide = true)]
    toolchain_version: Option<String>,
    /// Target toolchain as `name/version` (`foss/2024a`) or `system`.
    ///
    /// `system` and `SYSTEM` select the SYSTEM toolchain. Its version is
    /// empty. `system/` is the same value. Same spelling as `stack solve
    /// --toolchain`.
    #[arg(
        long = "toolchain",
        value_name = "NAME/VERSION",
        required_unless_present_any = ["toolchain_name", "toolchain_version"],
        conflicts_with_all = ["toolchain_name", "toolchain_version"]
    )]
    toolchain_spec: Option<String>,
    /// Package version to write. Absent, the recipe version is kept.
    #[arg(long, conflicts_with = "latest")]
    version: Option<String>,
    /// Move to the newest stable upstream release, as `package latest`
    /// decides it from the recipe's `source_urls` and the overrides.
    #[arg(long)]
    latest: bool,
    /// Overrides TOML for `--latest` and `--latest-secondary`, applied after
    /// the ones eb-stack ships. Repeatable. A later source is keyed by the
    /// component its file name starts with (`libatomic_ops`).
    #[arg(long = "overrides")]
    overrides: Vec<PathBuf>,
    /// Move every later source whose version a `local_*` variable holds
    /// (gc's `libatomic_ops-%s.tar.gz` % `local_libatomic_version`) to its
    /// newest stable upstream release, read as `--latest` reads the
    /// package's own, and write its digest. Each move is recorded as a
    /// `secondary-source` residual.
    #[arg(long = "latest-secondary", requires = "fetch_checksums")]
    latest_secondary: bool,
    /// Drop a patch the operator decided against, as `NAME=REASON`.
    /// Repeatable. The reason is recorded in the patch decision beside what
    /// the new source alone said. A name the recipe or its own extension
    /// does not list fails the bump.
    #[arg(
        long = "drop-patch",
        value_name = "NAME=REASON",
        requires = "fetch_checksums"
    )]
    drop_patches: Vec<String>,
    /// SHA-256 of the new source. One value. `package plan` repeats this flag, once per artifact.
    #[arg(long)]
    source_checksum: Option<String>,
    /// Locked dependency pin, `NAME=VERSION`. Repeatable. A name the recipe does not depend on stays out of the recipe.
    #[arg(long = "dep", value_name = "NAME=VERSION")]
    dependencies: Vec<String>,
    /// Easyconfig tree used as the robot. Repeatable; later trees win on one identity.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Toolchain hierarchy JSON, instead of the hierarchies this build knows.
    #[arg(long)]
    hierarchy_fixture: Option<PathBuf>,
    /// Stack policy TOML, or JSON when the path ends in `.json`. Absent, the toolchain is unconstrained.
    #[arg(long)]
    stack_policy: Option<PathBuf>,
    /// Fail when a patch's fate across the version bump cannot be decided
    /// from tree evidence or, with `--fetch-checksums`, from the new source,
    /// instead of carrying it with a review flag.
    #[arg(long)]
    strict_patches: bool,
    /// Package-config TOML applied after the source recipe is parsed. Repeatable.
    #[arg(long = "package-config")]
    package_configs: Vec<PathBuf>,
    /// Spack `package.py` or conda-forge recipe, inspected for deps the
    /// source `.eb` never declared. Repeatable.
    #[arg(long = "foreign")]
    foreign_sources: Vec<PathBuf>,
    /// Render an easyblock skeleton for the package into the bundle, as
    /// `package plan --emit-easyblock` does.
    #[arg(long = "emit-easyblock")]
    emit_easyblock: bool,
    /// On a version bump without `--source-checksum`, download the new
    /// source from the recipe's `source_urls` and write its SHA-256, as
    /// `eb --inject-checksums` does. Anything that cannot be fetched is left
    /// empty and reported in `sources.fetch.json` and as a residual. Patches
    /// the tree cannot decide are then tried against the unpacked source:
    /// carried when they apply, dropped when they reverse-apply or their
    /// files are gone.
    #[arg(long = "fetch-checksums")]
    fetch_checksums: bool,
    /// Leave a dependency the recipe derives from its own version, such as
    /// `('Boost', version)`, unbumped when the tree lacks it at the new
    /// version. By default that dependency is bumped too, from the tree's
    /// recipe of the same name in the target hierarchy, into the same
    /// overlay, and listed in `companions.json`.
    #[arg(long = "no-companions")]
    no_companions: bool,
    /// Directory for the manifest, planned SBOM, locks, and recipes.
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(Subcommand, Debug)]
enum RecipeCommand {
    /// Print the easyblock class name EasyBuild derives for a software name.
    ///
    /// An easyconfig that names no `easyblock` is claiming a software-specific
    /// one exists, because there is no default: EasyBuild derives this name,
    /// tries to import it, and stops when it cannot. So this answers whether a
    /// recipe is relying on something that has to be there.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe easyblock zlib\n  eb-stack recipe easyblock --charmap"
    )]
    Easyblock {
        /// Software name, spelled as the easyconfig's `name`.
        ///
        /// Hyphen-leading values are allowed: a software name is not a flag,
        /// and the encoding exists precisely because names carry punctuation.
        #[arg(required_unless_present = "charmap", allow_hyphen_values = true)]
        name: Option<String>,
        /// Emit the encoding table as JSON instead, for consumers that apply
        /// the substitution themselves rather than shelling out per name.
        #[arg(long)]
        charmap: bool,
    },
    /// Emit template constants, derived-key rules, or resolved values.
    ///
    /// `--export` prints the constant table and the derived-key rules.
    /// `--name` and `--version` together print the values those rules produce
    /// for that pair. A consumer that cannot run the parser still resolves
    /// `%(version)s` and friends by applying these rules, which is why the
    /// rule vocabulary is closed.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe templates --export\n  eb-stack recipe templates --name zlib --version 1.3.1"
    )]
    Templates {
        /// Software name, as the easyconfig spells `name`.
        #[arg(long, allow_hyphen_values = true)]
        name: Option<String>,
        /// Version, as the easyconfig spells `version`.
        #[arg(long)]
        version: Option<String>,
        /// Emit the spec rather than resolved values.
        #[arg(long)]
        export: bool,
    },
    /// Emit the known toolchain hierarchies as JSON, parent and members.
    ///
    /// Without `--export` this is the fixture generations. `--export` prints
    /// the whole table, including the synthetic GCC-family rule. `members`
    /// keeps the framework's order, most minimal subtoolchain first, so a
    /// consumer reads it rather than sorting it.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe hierarchy\n  eb-stack recipe hierarchy --export"
    )]
    Hierarchy {
        /// Emit the whole table, including the synthetic GCC-family rule.
        #[arg(long)]
        export: bool,
    },
    /// Resolve a recipe and verify package metadata plus robot dependencies.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe check --recipe recipe.eb --easyconfigs easyconfigs/ --metadata-only"
    )]
    Check {
        /// Easyconfig to check.
        #[arg(long)]
        recipe: PathBuf,
        /// Easyconfig tree used as the robot. Repeatable; later trees win. A `.eb` file stands for the directory it sits in.
        #[arg(long, required = true)]
        easyconfigs: Vec<PathBuf>,
        /// Easyblock modules, as directories or files, to resolve the recipe's
        /// class against. A bundle's own `easyblocks/` is searched first
        /// without being named. Naming any root asserts the set is complete:
        /// a software-specific class found in none of them fails the check.
        #[arg(long = "easyblocks")]
        easyblock_roots: Vec<PathBuf>,
        /// A configopts flag the recipe must contain.
        ///
        /// Hyphen-leading values are allowed: the flag is written the way it
        /// appears in the recipe, dashes included, and is not itself an
        /// eb-stack option.
        #[arg(long = "require-configopt", allow_hyphen_values = true)]
        require_configopts: Vec<String>,
        /// Stop after metadata, checksums, and required config flags. Do not walk the robot.
        #[arg(long)]
        metadata_only: bool,
        /// Classify the source URLs and verify a seeded checksum came from the
        /// same artifact class. Fails the check on a class conflict.
        #[arg(long)]
        verify_sources: bool,
        /// Ecosystem a checksum was copied from, e.g. conda-forge or spack.
        #[arg(long, requires = "verify_sources")]
        seeded_from: Option<String>,
        /// The source URL that seeded checksum was computed over.
        #[arg(long, requires = "seeded_from")]
        seeded_source_url: Option<String>,
        /// An unpacked source tree for the commit the recipe pins. The version
        /// its build system declares is compared against the recipe version,
        /// which is the one question a checksum cannot answer.
        #[arg(long, requires = "verify_sources")]
        source_tree: Option<PathBuf>,
        /// A git remote, when the seeding recipe built from a checkout.
        #[arg(long, requires = "seeded_from")]
        seeded_git: Option<String>,
        /// Report every statement that failed to parse, with its line, and
        /// fail if there are any. Control-flow blocks stay unreported: they
        /// are the tolerant skip, and listing them would bury the statements
        /// that actually failed. The parse itself is unchanged.
        #[arg(long)]
        strict: bool,
    },
    /// Report the upstream CI, test-suite, and review rules for easyconfigs, and merge
    /// `eb --check-contrib` when `eb` is installed. Fails on error-severity findings.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe lint recipe.eb\n  eb-stack recipe lint recipe.eb --base recipe.eb.orig"
    )]
    Lint {
        /// Easyconfig files to lint.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// The version the change started from; reports templates replaced by
        /// Python expressions (EB_FMT_TEMPLATE_REMOVED).
        #[arg(long)]
        base: Option<PathBuf>,
    },
    /// Show an easyconfig the way a maintainer's `eb --review-pr` does.
    ///
    /// The framework selects the easyconfigs already in the repository for the
    /// same software, in `find_related_easyconfigs` order, and diffs the pull
    /// request's file against them. This command selects the same files, prints
    /// the diff against the closest, and sorts each differing line into
    /// expected (version, versionsuffix, toolchain version, checksums,
    /// dependency versions), structural (a parameter or dependency added or
    /// removed, changed configopts), and gratuitous (parameter order,
    /// whitespace or quoting, reworded description or homepage, comment-only
    /// changes). Gratuitous lines come with the sibling's form to copy. The
    /// related files are chosen by name; nothing is built and `eb` is not run.
    ///
    /// A software with no easyconfig in the tree has no sibling: that is the
    /// normal case for a new package, and the command says so. Status 1 only
    /// with `--strict` and at least one gratuitous difference.
    #[command(
        group(clap::ArgGroup::new("trees").required(true).multiple(true).args(["easyconfigs_repo", "easyconfigs"])),
        after_long_help = "Examples:\n  eb-stack recipe review zlib-1.3.2-GCCcore-15.2.0.eb --easyconfigs-repo ~/src/easybuild-easyconfigs\n  eb-stack recipe review new.eb --easyconfigs easybuild/easyconfigs --json\n  eb-stack recipe review new.eb --easyconfigs-repo ~/src/easybuild-easyconfigs --strict"
    )]
    Review {
        /// Easyconfig files to review.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// An easybuild-easyconfigs checkout. Its `easybuild/easyconfigs`
        /// directory is searched when it has one, else the directory itself.
        #[arg(long)]
        easyconfigs_repo: Option<PathBuf>,
        /// Easyconfig tree to search, as the robot path. Repeatable. A `.eb`
        /// file stands for the directory it sits in.
        #[arg(long)]
        easyconfigs: Vec<PathBuf>,
        /// Print the review as JSON.
        #[arg(long)]
        json: bool,
        /// Exit with status 1 when any difference is gratuitous.
        #[arg(long)]
        strict: bool,
    },
    /// Mechanically format EasyBuild E501 findings.
    #[command(
        after_long_help = "Examples:\n  eb-stack recipe format recipe.eb\n  eb-stack recipe format recipe.eb --out formatted.eb\n  eb-stack recipe format recipe.eb --dry-run"
    )]
    Format {
        /// Easyconfig files to format. With `--out`, exactly one path.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Write the formatted recipe here instead of replacing the input. Requires one path.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print what would change and do not write.
        #[arg(long)]
        dry_run: bool,
    },
    /// Hidden helper: export parsed recipe metadata and nearest-hierarchy deps as JSON.
    #[command(hide = true)]
    ParityAudit {
        /// Easyconfig tree root.
        #[arg(long)]
        easyconfigs: PathBuf,
        /// Optional file of newline-separated recipe paths (relative to `--easyconfigs` or absolute).
        #[arg(long)]
        recipes_file: Option<PathBuf>,
    },
}

#[derive(clap::Args, Debug)]
struct SolveArgs {
    /// Easyconfig tree to solve. Repeatable; later trees win on one identity.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Stack policy TOML or JSON. The same file `package plan --stack-policy` reads.
    ///
    /// Omit it and pass `--toolchain` and `--root` instead.
    #[arg(
        long = "stack-policy",
        alias = "policy",
        value_name = "FILE",
        conflicts_with_all = ["toolchain", "roots"]
    )]
    policy: Option<PathBuf>,
    /// Target toolchain as `name/version` (`foss/2026.1`) or `system`.
    ///
    /// `system` and `SYSTEM` select the SYSTEM toolchain. Used with --root
    /// in place of a policy file.
    #[arg(long)]
    toolchain: Option<String>,
    /// Application the stack exists to provide. Repeatable. Used with
    /// --toolchain in place of a policy file.
    #[arg(long = "root", requires = "toolchain")]
    roots: Vec<String>,
    /// Take roots from a Jenkins build list as well: the package name of
    /// every non-comment line. Repeatable. Used with --toolchain.
    #[arg(long = "roots-from-build-list", requires = "toolchain")]
    roots_from_build_list: Vec<PathBuf>,
    /// Previous-generation easyconfig tree. Absent, the first `--easyconfigs` tree is the baseline.
    #[arg(long)]
    baseline_easyconfigs: Option<PathBuf>,
    /// Toolchain version to treat as the baseline inside that tree. Absent, the newest generation below the target.
    #[arg(long)]
    baseline_toolchain_version: Option<String>,
    /// Compare against what these easystacks install instead of a previous
    /// generation: each entry and its pinned closure, read from the
    /// --easyconfigs trees. Repeatable; pass every file of a software
    /// layer version so `Unchanged` in the stack diff means "provided".
    #[arg(long = "baseline-easystack", conflicts_with_all = ["baseline_easyconfigs", "baseline_toolchain_version"])]
    baseline_easystacks: Vec<PathBuf>,
    /// easybuild-easyconfigs checkout to read `from-commit` entries of the
    /// baseline easystacks from. Without it they match by filename.
    #[arg(long, requires = "baseline_easystacks")]
    baseline_commits_from: Option<PathBuf>,
    /// Dependency names to drop from every recipe, as EasyBuild's
    /// --filter-deps (comma-separated). EESSI-extend sets this list.
    #[arg(long, value_delimiter = ',')]
    filter_deps: Vec<String>,
    /// Another toolchain family to keep in the easystack baseline, as
    /// `name/version` (e.g. `lfoss/2026.1`). Repeatable.
    #[arg(long = "baseline-also-toolchain", requires = "baseline_easystacks")]
    baseline_also_toolchains: Vec<String>,
    /// Lock file to write. A single file, so this is `--lock-out` rather than `--out-dir`.
    #[arg(long, default_value = "stack.lock.json")]
    lock_out: PathBuf,
    /// CycloneDX file to write beside the lock. Absent, no SBOM is written.
    #[arg(long)]
    sbom_out: Option<PathBuf>,
    /// Build list to write, one module per line, in dependency order.
    #[arg(long)]
    build_list_out: Option<PathBuf>,
    /// Leave out of the build list every module the baseline provides
    /// (same name, version, toolchain and versionsuffix). With an easystack
    /// baseline this is the site layer.
    #[arg(long)]
    build_list_excludes_baseline: bool,
    /// Also write the build list in the Jenkins build-list format:
    /// filenames with per-line `eb` flags.
    #[arg(long)]
    jenkins_build_list_out: Option<PathBuf>,
    /// Previous Jenkins build list whose per-package site flags (hooks,
    /// site easyblocks, EULA acceptances) carry over. Repeatable.
    #[arg(long = "jenkins-flags-from", requires = "jenkins_build_list_out")]
    jenkins_flags_from: Vec<PathBuf>,
    /// Systems CUDA modules are restricted to, comma-separated, written as
    /// `--include-systems` on their lines.
    #[arg(long, requires = "jenkins_build_list_out", value_delimiter = ',')]
    jenkins_gpu_systems: Vec<String>,
    /// Write only the roots to the Jenkins list, one line per application.
    /// The pipeline's `eb --robot` builds their dependencies.
    #[arg(long, requires = "jenkins_build_list_out")]
    jenkins_roots_only: bool,
    /// Markdown diff of this solve against the baseline.
    #[arg(long)]
    stack_diff_out: Option<PathBuf>,
    /// Graphviz drawing of the solved dependency DAG.
    ///
    /// A node is `name/version` plus the toolchain, and the versionsuffix
    /// when the recipe has one. An edge points from a package to a
    /// dependency it selected and is labelled with that requirement; a
    /// builddependency is dashed. A `.svg` or `.png` path is rendered with
    /// `dot`. Any other suffix is the DOT source.
    #[arg(long)]
    dot_out: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct BatchArgs {
    /// Root easyconfig file name. Repeatable.
    #[arg(long = "root")]
    roots: Vec<String>,
    /// File with one root easyconfig file name per line.
    #[arg(long)]
    roots_file: Option<PathBuf>,
    /// Robot-path easyconfig tree. Repeatable; later trees win.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Commit and directory for an open pull request's from-commit pin,
    /// as `COMMIT=DIR`. Repeatable.
    #[arg(long = "commit-tree")]
    commit_trees: Vec<String>,
    /// Installed modules, one `Name/VersionFull` per line.
    #[arg(long)]
    installed: PathBuf,
    /// Lmod `.modulerc.lua` file with `module_version` aliases, or a module
    /// tree to scan for them. Repeatable.
    #[arg(long = "installed-modulerc")]
    installed_modulerc: Vec<PathBuf>,
    /// Open software-layer pull requests, `pr-overlap --pr` JSON. Repeatable.
    #[arg(long = "open-prs")]
    open_prs: Vec<PathBuf>,
    /// Also read the open pull requests of `OWNER/NAME` over HTTPS, as
    /// `EESSI/software-layer`. `GITHUB_TOKEN` or `GH_TOKEN` is sent to
    /// api.github.com when set.
    #[arg(long)]
    open_repo: Option<String>,
    /// EESSI version, `2026.06`.
    #[arg(long)]
    eessi_version: String,
    /// EasyBuild release the entries are built with, `5.4.1`.
    #[arg(long)]
    easybuild_version: String,
    /// Toolchain generation, `2026.1`.
    #[arg(long)]
    generation: String,
    /// `--filter-deps` as EESSI-extend sets it. Absent, `EASYBUILD_FILTER_DEPS` is read.
    #[arg(long, value_delimiter = ',')]
    filter_deps: Vec<String>,
    /// Accept a second version of `NAME`, or of `NAME@GENERATION`, in the
    /// second-version check `stack generation` runs over each batch.
    /// Repeatable.
    #[arg(long = "allow-versions")]
    allow_versions: Vec<String>,
    /// Most roots per pull request.
    #[arg(long, default_value_t = 3)]
    size: usize,
    /// Architecture to judge the plan against, `riscv64` or
    /// `aarch64/generic`. Repeatable. Absent checks every architecture
    /// in the unsupported list, because a shared easystack is built on
    /// each of them.
    #[arg(long = "arch")]
    arch: Vec<String>,
    /// Replace the bundled per-architecture unsupported list.
    #[arg(long)]
    unsupported: Option<PathBuf>,
    /// Replace the bundled known-failure table whose warnings go into each
    /// pull-request body.
    #[arg(long)]
    known_failures: Option<PathBuf>,
    /// Replace the bundled build-memory profile table used by `stack oom`
    /// when `stack batch` writes OOM warnings.
    #[arg(long = "oom-profile")]
    oom_profile: Option<PathBuf>,
    /// Replace the bundled bot-resource table used by `stack oom` when
    /// `stack batch` writes OOM warnings.
    #[arg(long = "oom-resources")]
    oom_resources: Option<PathBuf>,
    /// easybuild-easyconfigs checkout with release tags: a root the
    /// release lacks gets a `from-commit` pin.
    #[arg(long)]
    easyconfigs_repo: Option<PathBuf>,
    /// RFC 3339 time written into the plan. Absent is now.
    #[arg(long)]
    generated_at: Option<String>,
    /// Output directory.
    #[arg(long)]
    out_dir: PathBuf,
}

#[derive(clap::Args, Debug)]
struct CapacityArgs {
    /// Captured normalized capacity snapshot; no scheduler calls are made.
    #[arg(long)]
    snapshot: PathBuf,
    /// Exact partition whose inventory must be complete.
    #[arg(long)]
    partition: String,
    /// Physical host target, independent of the compiler target.
    #[arg(long = "target")]
    host_target: String,
    /// Literal required feature; repeated features are combined with AND.
    #[arg(long = "feature")]
    features: Vec<String>,
    /// CPUs required on one node.
    #[arg(long)]
    cpus: u64,
    /// Scheduler memory required on one node, in MiB.
    #[arg(long)]
    memory_mib: u64,
    /// GPUs required on one node.
    #[arg(long, default_value_t = 0)]
    gpus: u64,
    /// Required GPU type.
    #[arg(long)]
    gpu_type: Option<String>,
    /// Resolved partition/job exclusivity: true or false; absent is unknown.
    #[arg(long, action = clap::ArgAction::Set)]
    exclusive_node: Option<bool>,
    /// Positive explicit per-node slot cap.
    #[arg(long)]
    max_slots_per_node: Option<u64>,
    /// RFC3339 evaluation time for deterministic replay; absent is now.
    #[arg(long)]
    generated_at: Option<String>,
    /// Maximum age of the observation, in seconds.
    #[arg(long, default_value_t = 300)]
    max_age_seconds: u64,
}

#[derive(clap::Args, Debug)]
struct ScheduleArgs {
    /// Directory `stack shard` wrote: `plan.json` and `schedule.json`.
    #[arg(long)]
    plan_dir: PathBuf,
    /// Workers that build at once.
    #[arg(long)]
    workers: usize,
    /// Cores of each worker's node. Adds the run in which every worker is a
    /// node that `stack fill` answers.
    #[arg(long)]
    cores: Option<u32>,
    /// Memory of each node in MiB, with `--cores`.
    #[arg(long, requires = "cores")]
    mem_mb: Option<u64>,
    /// File of scaling profiles for `--cores`, as `stack fill` reads it.
    #[arg(long, requires = "cores")]
    profiles: Option<PathBuf>,
    /// Print the report as JSON, with every task's worker, start and end.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct ProgressArgs {
    /// Directory `stack shard` wrote: `schedule.json` and, once a run began, `schedule-state.json`.
    #[arg(long)]
    plan_dir: PathBuf,
    /// Print the report as one JSON line.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct NextArgs {
    /// Directory `stack shard` wrote, holding `schedule.json`.
    #[arg(long)]
    plan_dir: PathBuf,
    /// This worker's name: letters, digits, `.`, `_` and `-`.
    #[arg(long)]
    worker: String,
    /// Workers that may hold a task at once.
    #[arg(long)]
    workers: usize,
    /// The task this worker built since it last asked.
    #[arg(long, conflicts_with = "failed")]
    done: Option<String>,
    /// Seconds the `--done` task took.
    #[arg(long, requires = "done")]
    seconds: Option<u64>,
    /// The task this worker failed to build since it last asked.
    #[arg(long)]
    failed: Option<String>,
    /// A failed task to return to the ready set. Repeatable.
    #[arg(long)]
    retry: Vec<String>,
    /// Report only and take no new task.
    #[arg(long)]
    stop: bool,
    /// The lock taken on the state: `flock`, `posix`, or `auto` for what
    /// every node sees on this file system. All workers need the same one.
    #[arg(long, default_value = "auto")]
    lock_kind: String,
    /// Seconds to wait for the lock; 0 waits without limit.
    #[arg(long, default_value_t = 60)]
    lock_wait: u64,
    /// RFC 3339 time written as the hand-out time. Absent is now.
    #[arg(long)]
    now: Option<String>,
    /// Print the answer as one JSON line in place of the task line.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct FillArgs {
    /// Directory `stack shard` wrote, holding `schedule.json`.
    #[arg(long)]
    plan_dir: PathBuf,
    /// This node's name: letters, digits, `.`, `_` and `-`.
    #[arg(long)]
    worker: String,
    /// Cores of this node's allocation.
    #[arg(long)]
    cores: u32,
    /// Memory of the allocation in MiB. Absent is no memory limit.
    #[arg(long)]
    mem_mb: Option<u64>,
    /// Seconds the allocation has left. A task expected to take longer is
    /// not started. Absent is no time limit.
    #[arg(long)]
    seconds_left: Option<u64>,
    /// JSON file of scaling profiles: how build time and memory change with
    /// the core count, by software name. Absent uses the default profile.
    #[arg(long)]
    profiles: Option<PathBuf>,
    /// A task this node built since it last asked, as `ID` or `ID=SECONDS`.
    /// Repeatable.
    #[arg(long)]
    done: Vec<String>,
    /// A task this node failed to build since it last asked. Repeatable.
    #[arg(long)]
    failed: Vec<String>,
    /// A failed task to return to the ready set. Repeatable.
    #[arg(long)]
    retry: Vec<String>,
    /// Report and renew the lease only; take no new task.
    #[arg(long)]
    stop: bool,
    /// Seconds from now after which this node's tasks count as lost and are
    /// handed out again. Each call renews it. Absent is never.
    #[arg(long)]
    lease: Option<u64>,
    /// The lock taken on the state: `flock`, `posix`, or `auto` for what
    /// every node sees on this file system. All nodes need the same one.
    #[arg(long, default_value = "auto")]
    lock_kind: String,
    /// Seconds to wait for the lock; 0 waits without limit.
    #[arg(long, default_value_t = 60)]
    lock_wait: u64,
    /// RFC 3339 time of the call. Absent is now.
    #[arg(long)]
    now: Option<String>,
    /// Print the answer as one JSON line in place of the task lines.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args, Debug)]
struct ShardArgs {
    /// Jenkins build list of one node type: `Name-version-toolchain.eb
    /// [eb options]` per line, `#` comments skipped.
    #[arg(long)]
    build_list: PathBuf,
    /// Robot-path easyconfig tree. Repeatable; later trees take precedence.
    #[arg(long, required = true)]
    easyconfigs: Vec<PathBuf>,
    /// Easyconfigs of one `--from-commit` pin, as `COMMIT=DIR`. A line with
    /// that pin takes the easyconfig it names from DIR; its dependencies come
    /// from the robot path first and DIR second. Repeatable; an abbreviated
    /// commit matches.
    #[arg(long = "commit-tree")]
    commit_trees: Vec<String>,
    /// Easyconfigs one `--from-pr` pull request changes, at its head, as
    /// `N=DIR`. Repeatable.
    #[arg(long = "pr-tree")]
    pr_trees: Vec<String>,
    /// Directory holding the trees of `--from-commit` and `--from-pr` lines
    /// that no `--commit-tree` or `--pr-tree` names. A missing commit is
    /// downloaded from codeload.github.com (easybuilders/easybuild-easyconfigs,
    /// its `.eb` files only); a pull request's changed easyconfigs from
    /// api.github.com at its head. `GITHUB_TOKEN` or `GH_TOKEN` is sent to
    /// api.github.com when set.
    #[arg(long)]
    commit_cache: Option<PathBuf>,
    /// easybuild-easyconfigs git repository (a checkout, a bare repository,
    /// or a blobless clone) holding the commits of `--from-commit` lines.
    /// A commit found there is read in place, without writing its tree to
    /// disk; `--commit-cache` serves only a commit it lacks. A
    /// `--commit-tree` for the same commit comes first.
    #[arg(long)]
    easyconfigs_repo: Option<PathBuf>,
    /// Also write `sources/v1/<commit>/`, the files the planned closures
    /// read from each commit, with a SHA-256 manifest `sources/v1/<commit>.json`,
    /// and `prelude.local.list` and `shard-NN.local.list`. Their
    /// `--from-commit` lines read that directory instead of fetching the
    /// commit again. A line that cannot run that way is copied unchanged.
    #[arg(long)]
    materialize: bool,
    /// One robot path EasyBuild uses on the build host, in EasyBuild's
    /// order, as `eb --show-config` lists `robot-paths`. Repeatable;
    /// required by `--materialize`. A written line passes these, then its
    /// sources directory, as `--robot-paths`, because an empty element there
    /// stands for EasyBuild's built-in default, not a configured value.
    #[arg(long = "build-robot-path", requires = "materialize")]
    build_robot_paths: Vec<String>,
    /// Installed modules, one `Name/VersionFull` per line. Repeatable.
    #[arg(long)]
    installed: Vec<PathBuf>,
    /// Lmod `modules/all` tree whose modules count as installed, for
    /// example EESSI's tree for the CPU target and the site tree. Repeatable.
    #[arg(long = "installed-modules-dir")]
    installed_modules_dirs: Vec<PathBuf>,
    /// Most shards to write. Fewer are written when fewer groups exist.
    #[arg(long)]
    shards: usize,
    /// Build time per module, `Name/VersionFull<TAB>seconds` (or the
    /// easyconfig filename in place of the module) per line.
    #[arg(long)]
    weights: Option<PathBuf>,
    /// Weight of a module `--weights` does not list.
    #[arg(long, default_value_t = 1)]
    default_weight: u64,
    /// Dependencies to drop the way EasyBuild's `--filter-deps` drops them.
    /// Comma-separated. When omitted, `EASYBUILD_FILTER_DEPS` is used if set.
    #[arg(long, value_delimiter = ',')]
    filter_deps: Vec<String>,
    /// RFC 3339 time written into the plan. Absent is now.
    #[arg(long)]
    generated_at: Option<String>,
    /// Output directory for `prelude.list`, `shard-NN.list`, `plan.json`,
    /// and `schedule.json`.
    #[arg(long)]
    out_dir: PathBuf,
    /// Scratch inode quota the shards share. Caps `max_concurrent_shards`
    /// in `plan.json` so the shards that run at once fit under it minus
    /// `--inode-margin`. A shard that does not fit on its own fails the run.
    #[arg(long)]
    inode_quota: Option<u64>,
    /// `footprints.json` from `stack footprints`: peak build-tree inodes
    /// per software name. Absent is the built-in class table.
    #[arg(long)]
    inode_footprints: Option<PathBuf>,
    /// Captured capacity and live shared-budget policy; admission stays unchanged.
    #[arg(long, conflicts_with = "inode_quota")]
    storage_policy: Option<PathBuf>,
    /// Inodes kept free under `--inode-quota`.
    #[arg(long, default_value_t = eb_stack::inode_budget::DEFAULT_MARGIN)]
    inode_margin: u64,
    /// Inodes each build-list line keeps on scratch beside its build tree:
    /// tarballs, the EasyBuild tmpdir, and logs.
    #[arg(long, default_value_t = eb_stack::inode_budget::DEFAULT_LINE_OVERHEAD)]
    inode_line_overhead: u64,
    /// Emit CPU-only prerequisites into `cpu-prerequisites.list` (built under
    /// the CPU prefix) even when only one accelerator root needs them. Shared
    /// accelerator packages stay in `prelude.list` under accelerator settings.
    /// Off by default: only modules two or more shards share go to the
    /// prelude (legacy). EESSI refuses to install a CPU-only package into an
    /// `/accel/` prefix.
    #[arg(long)]
    lift_cpu_prerequisites: bool,
}

#[derive(clap::Args, Debug)]
struct FootprintsArgs {
    /// A ledger JSON Lines file whose records may carry `build.inodes_peak`.
    /// Repeatable.
    #[arg(long)]
    ledger: Vec<PathBuf>,
    /// A static table, `Name<TAB>inodes` per line, for packages the ledger
    /// has not seen. Repeatable; a later file wins a name.
    #[arg(long)]
    table: Vec<PathBuf>,
    /// RFC 3339 time written into the file. Absent is now.
    #[arg(long)]
    generated_at: Option<String>,
    /// The `footprints.json` to write.
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args, Debug)]
struct AdmitArgs {
    /// The quota as JSON: `inodes_available`, or `inodes_soft` and
    /// `inodes_used` (and `inodes_hard`). `-` reads stdin. Either this or
    /// `--quota-gpfs` is required.
    #[arg(
        long,
        required_unless_present = "quota_gpfs",
        conflicts_with = "quota_gpfs"
    )]
    quota_json: Option<PathBuf>,
    /// Read the user quota on this GPFS file system: `MMLSQUOTA -u USER -Y
    /// FILESYSTEM`, run without a shell under `--lock` so the observation
    /// and the decision are one step. The record of `--quota-user` there
    /// gives used (`filesUsage` plus `filesInDoubt`), soft (`filesQuota`),
    /// hard (`filesLimit`), and grace (`filesGrace`). A failure, no such
    /// record, or a non-numeric count refuses the job.
    #[arg(
        long,
        value_name = "FILESYSTEM",
        requires = "quota_user",
        requires = "mmlsquota"
    )]
    quota_gpfs: Option<String>,
    /// The account whose quota `--quota-gpfs` reads. It is passed to
    /// mmlsquota as given and not looked up.
    #[arg(long, value_name = "USER", requires = "quota_gpfs")]
    quota_user: Option<String>,
    /// The mmlsquota program `--quota-gpfs` runs. Required with
    /// `--quota-gpfs`; no path is assumed.
    #[arg(long, value_name = "PATH", requires = "quota_gpfs")]
    mmlsquota: Option<PathBuf>,
    /// Removed: eb-stack runs no shell.
    #[arg(long, hide = true, allow_hyphen_values = true, value_parser = removed_quota_cmd)]
    quota_cmd: Option<String>,
    /// A lock file held from the quota observation to the reservation
    /// write, shared by every controller of the same quota. It is created
    /// with mode 600, a symbolic link is not followed, and it must belong
    /// to the account that runs the command unless `--shared-reservations`
    /// is given.
    #[arg(long)]
    lock: Option<PathBuf>,
    /// The lock `--lock` takes: `flock`, `posix` (an fcntl record lock, what
    /// Python's lockf takes), or `auto` for what every node sees on its file
    /// system. It must match the other holders.
    #[arg(long, default_value = "flock", value_parser = ["flock", "posix", "auto"])]
    lock_kind: String,
    /// Seconds to wait for `--lock` before the job is refused with status
    /// 78. 0 waits without limit.
    #[arg(long, default_value_t = eb_stack::inode_budget::DEFAULT_LOCK_TIMEOUT_S)]
    lock_timeout_s: u64,
    /// Inodes counted for each live job that has no reservation.
    #[arg(long, default_value_t = 0)]
    unknown_reserve: u64,
    /// Remove the files of stale reservations; otherwise they are kept and
    /// ignored.
    #[arg(long)]
    drop_stale: bool,
    /// This job's inode footprint, `inode_footprint` of its shard in `plan.json`.
    #[arg(long)]
    footprint: u64,
    /// This job's id, the reservation's file name under `--reservations`.
    #[arg(long)]
    job: String,
    /// Directory of reservations, one `<job>.json` per admitted job. It
    /// must belong to the account that runs the command and be writable by
    /// no one else, unless `--shared-reservations` is given.
    #[arg(long)]
    reservations: PathBuf,
    /// Accept a `--reservations` directory that belongs to another account
    /// or is writable by its group or by others, for controllers that run
    /// as several accounts. Every account that can write there decides
    /// admission.
    #[arg(long)]
    shared_reservations: bool,
    /// Inodes kept free under the quota.
    #[arg(long, default_value_t = eb_stack::inode_budget::DEFAULT_MARGIN)]
    margin: u64,
    /// Jobs still running, comma-separated, as the scheduler lists them
    /// (`squeue --all`, hidden partitions included). A reservation of a job
    /// not listed is stale and ignored. Absent, every other reservation
    /// counts.
    #[arg(long, value_delimiter = ',', num_args = 0..)]
    live_jobs: Option<Vec<String>>,
    /// Read the running jobs of this account inside `--lock`, after the
    /// quota: `SQUEUE --all -h -t RUNNING -u USER -o %i:%j`, run without a
    /// shell. A list expanded before the lock can miss a job that reserved
    /// in between. A failure refuses the job.
    #[arg(
        long,
        value_name = "USER",
        conflicts_with = "live_jobs",
        requires = "squeue"
    )]
    live_jobs_user: Option<String>,
    /// Leave out a running job of `--live-jobs-user` whose name starts with
    /// PREFIX, such as a test job that writes no build tree. Repeatable.
    #[arg(long, value_name = "PREFIX", requires = "live_jobs_user")]
    live_jobs_skip: Vec<String>,
    /// The squeue program `--live-jobs-user` runs. Required with
    /// `--live-jobs-user`; `PATH` is not searched for it.
    #[arg(long, value_name = "PATH", requires = "live_jobs_user")]
    squeue: Option<PathBuf>,
    /// Removed: eb-stack runs no shell.
    #[arg(long, hide = true, allow_hyphen_values = true, value_parser = removed_live_jobs_cmd)]
    live_jobs_cmd: Option<String>,
    /// RFC 3339 time written into the reservation. Absent is now.
    #[arg(long)]
    ts: Option<String>,
}

const REMOVED_QUOTA_CMD: &str = "--quota-cmd was removed because eb-stack runs no shell; \
     pass --quota-gpfs FS --quota-user USER, or --quota-json";

const REMOVED_LIVE_JOBS_CMD: &str = "--live-jobs-cmd was removed because eb-stack runs no shell; \
     pass --live-jobs-user USER --live-jobs-skip PREFIX, or --live-jobs";

/// `--quota-cmd` is refused whatever its value, before any other check.
fn removed_quota_cmd(_: &str) -> Result<String, String> {
    Err(REMOVED_QUOTA_CMD.to_string())
}

/// `--live-jobs-cmd` is refused whatever its value, before any other check.
fn removed_live_jobs_cmd(_: &str) -> Result<String, String> {
    Err(REMOVED_LIVE_JOBS_CMD.to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ProvidedFormatArg {
    /// The provided lines, then any further findings, then a count.
    Text,
    /// GitHub Actions workflow commands.
    Github,
    /// One JSON document.
    Json,
}

impl ProvidedFormatArg {
    fn to_lib(self) -> eb_stack::provided::ProvidedFormat {
        match self {
            Self::Text => eb_stack::provided::ProvidedFormat::Text,
            Self::Github => eb_stack::provided::ProvidedFormat::Github,
            Self::Json => eb_stack::provided::ProvidedFormat::Json,
        }
    }
}

#[derive(Subcommand, Debug)]
enum StackCommand {
    /// Parse EasyBuild trees and solve a jointly consistent stack.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack solve --easyconfigs easyconfigs/ --toolchain foss/2026.1 --root zlib --lock-out stack.lock.json\n  eb-stack stack solve --easyconfigs easyconfigs/ --stack-policy stack.toml"
    )]
    Solve(Box<SolveArgs>),
    /// Emit CycloneDX from an existing stack lock.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack sbom --lock stack.lock.json --out stack.cdx.json\n  eb-stack stack sbom --lock stack.lock.json --backport-list backport.md --osv-cache osv/ --reachability reach.txt"
    )]
    Sbom {
        /// Stack lock JSON written by `stack solve`.
        #[arg(long)]
        lock: PathBuf,
        /// CycloneDX file to write. A single file, so this is `--out` rather than `--out-dir`.
        #[arg(long, default_value = "stack.cdx.json")]
        out: PathBuf,
        /// Markdown backport list for this lock. A path ending in `.md` also
        /// writes the sibling `.json`.
        #[arg(long)]
        backport_list: Option<PathBuf>,
        /// Advisory id to resolve through OSV. Repeatable. Needs `--backport-list`.
        #[arg(long)]
        cve: Vec<String>,
        /// Directory of recorded OSV responses (`queries.json` and the bodies
        /// it names). Needs `--backport-list`. Without `--cve`, every id in
        /// that file is resolved.
        #[arg(long)]
        osv_cache: Option<PathBuf>,
        /// Site reachability file, one `name class` per line. Needs
        /// `--backport-list`. The classes are `cross-user`, `network-facing`,
        /// `local-only`, and `not-reachable`.
        #[arg(long)]
        reachability: Option<PathBuf>,
    },
    /// Order the builds a set of roots needs, as a graph rather than a stack.
    ///
    /// Two builds of one name stay when EasyBuild installs them side by side:
    /// different toolchains, a system bootstrap pair, or a build-only tool.
    /// A runtime dependency has to agree on one version per toolchain. When
    /// no version satisfies every such requirement, the command exits 1 and
    /// names each requester and version. It does not repin a recipe.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack order --easyconfigs easyconfigs/ --root 'zlib==1.3.1'"
    )]
    Order {
        /// Easyconfig tree the roots are closed over. Repeatable; later trees win.
        #[arg(long, required = true)]
        easyconfigs: Vec<PathBuf>,
        /// Package to build, optionally pinned as `name==version`. Repeatable.
        #[arg(long = "root", required = true)]
        roots: Vec<String>,
        /// Build-order file to write, one module per line.
        #[arg(long, default_value = "build-order.txt")]
        out: PathBuf,
        /// Take the oldest admissible version of an unpinned requirement
        /// instead of the newest, for reproducing what an older tree built.
        #[arg(long)]
        oldest: bool,
        /// Also write the order as an easystack for `eb --easystack`.
        #[arg(long)]
        easystack_out: Option<PathBuf>,
        /// Also write the order as a build list: one easyconfig file name
        /// per line, the form `stack shard --build-list` reads.
        #[arg(long)]
        build_list_out: Option<PathBuf>,
        /// Write one input hash per module: a digest over the easyconfig's own
        /// bytes and the hashes of everything it needs. Two plans with the same
        /// hashes are the same plan, and a changed hash is a rebuild.
        #[arg(long)]
        hashes_out: Option<PathBuf>,
        /// Dependency names to drop from every recipe, as EasyBuild's
        /// --filter-deps (comma-separated). EESSI-extend sets this list.
        /// Absent, `EASYBUILD_FILTER_DEPS` is read, the same way `stack solve`
        /// reads it.
        #[arg(long, value_delimiter = ',')]
        filter_deps: Vec<String>,
        /// Installed modules. A file is `module -t avail`, `module spider -t`,
        /// or `Name/version`. A directory is an Lmod tree, read the same way
        /// as `stack gap --installed`. The version is the full module version
        /// (`1.3.1-GCCcore-15.2.0`). A listed module is left out of the order,
        /// and so are the dependencies that were installed with it. Repeatable.
        #[arg(long = "installed")]
        installed: Vec<PathBuf>,
    },
    /// What a site provides that a stack lacks, and the recipe that closes it.
    ///
    /// Every package in the `--site` and `--older` module trees is
    /// `in-stack` (a `--installed` tree has it, matched without regard to
    /// case), `recipe` (an easyconfig on the generation's toolchains, on a
    /// toolchain of that version, or on the system toolchain exists; the
    /// newest is named), `no-recipe` (the newest easyconfig on any toolchain
    /// is named as the bump source), `filtered` (`--filter-deps`),
    /// `open-layer` (an open software-layer pull request adds it),
    /// `open-easyconfigs` (an open easyconfigs pull request adds a recipe at
    /// this generation), or `excluded`. A directory is an Lmod tree. A file
    /// is `module -t avail`, `module spider -t`, or `Name/version`. Writes
    /// `gap.tsv`, one TSV per route, `roots.txt` for `stack batch
    /// --roots-file`, `bump-sources.txt`, and `version-change.tsv` with old
    /// versions moved to EESSI, gone, or kept site-only.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack gap --site tests/rebuild_set_fixtures/installed.txt --installed tests/pr_overlap_layer/installed.txt --easyconfigs tests/rebuild_set_fixtures/release --generation 2026.1 --out-dir gap\n\nThose paths are files in this repository. A missing --site file exits 1 and names the path."
    )]
    Gap {
        /// Site module tree or listing. A directory is walked. Repeatable.
        #[arg(long = "site")]
        site: Vec<PathBuf>,
        /// Older EESSI module tree or listing users load beside the site.
        /// Repeatable.
        #[arg(long = "older")]
        older: Vec<PathBuf>,
        /// Target module tree or listing. Repeat for the CPU tree and an
        /// accelerator compute-capability tree. A directory is walked.
        #[arg(long = "installed", required = true)]
        installed: Vec<PathBuf>,
        /// Easyconfig tree to find recipes in. Repeatable.
        #[arg(long, required = true)]
        easyconfigs: Vec<PathBuf>,
        /// Toolchain generation, `2026.1`.
        #[arg(long)]
        generation: String,
        /// `name<TAB>reason` lines for names the stack does not carry
        /// (licensed, vendor, site portal).
        #[arg(long)]
        exclude_file: Option<PathBuf>,
        /// Names filtered to the compatibility layer. Absent, `EASYBUILD_FILTER_DEPS` is read.
        #[arg(long, value_delimiter = ',')]
        filter_deps: Vec<String>,
        /// Open software-layer pull requests, `pr-overlap --pr` JSON.
        /// A name one of them adds is `open-layer`. Repeatable.
        #[arg(long = "open-layer")]
        open_layer: Vec<PathBuf>,
        /// Open easybuild-easyconfigs pull requests, `pr-overlap --pr` JSON.
        /// A name one of them adds at `--generation` is `open-easyconfigs`
        /// when the trees have no recipe for it there. Repeatable.
        #[arg(long = "open-easyconfigs")]
        open_easyconfigs: Vec<PathBuf>,
        /// Keep `--open-layer` easystacks of this EESSI version, `2026.06`.
        /// Absent, every easystack version counts.
        #[arg(long)]
        eessi_version: Option<String>,
        /// Output directory.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Name the toolchains of a build list that have no `buildenv` module.
    ///
    /// A program compiled by hand links correctly only through the build
    /// environment of its toolchain. Every toolchain a line builds with is
    /// reported as installed (an `--installed` listing has
    /// `buildenv/default-<toolchain>`), listed (a line of the lists builds
    /// it) or missing, with the easyconfig that would add it. System recipes
    /// and comment lines are not counted. Exits 0; with `--strict`, exits 1
    /// while a toolchain is missing its build environment.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack buildenv --build-list site.list --installed modules.txt\n  eb-stack stack buildenv --build-list site.list --strict --json"
    )]
    Buildenv {
        /// Build list, one easyconfig per line, with optional `eb` flags.
        /// Repeatable.
        #[arg(long = "build-list", required = true)]
        build_lists: Vec<PathBuf>,
        /// Installed modules, `Name/Version` per line; a trailing `.lua`
        /// is dropped, so a directory listing works. Repeatable.
        #[arg(long = "installed")]
        installed: Vec<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Exit 1 while a toolchain has no build environment.
        #[arg(long)]
        strict: bool,
    },
    /// Fail when a build list names software a baseline already provides.
    ///
    /// The comparison is the package name, ignoring version and toolchain,
    /// so a line cannot drift back into a module EESSI installs. `--allow`
    /// keeps a second version the site was asked for. A line also fails when
    /// its toolchain is not 2026.1 or GCCcore-15.2.0 below it, when it sets
    /// `--hooks` or `--hook`, or when its name is only in `--family-lock`.
    /// `--licensed` and `--licensed-file` warn. Comment lines are not
    /// checked. Exits 1 when any line hits, names no package, uses a wrong
    /// toolchain, sets hooks, or belongs in a family lock.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack provided --build-list site.list --installed eessi-2026.06.txt --baseline-lock eessi.lock.json --allow App"
    )]
    Provided {
        /// Build list, one easyconfig per line, with optional `eb` flags.
        /// A path-style list is read the same way. Repeatable.
        #[arg(long = "build-list", required = true)]
        build_lists: Vec<PathBuf>,
        /// Installed modules, `Name/Version` or a bare name per line. Repeatable.
        #[arg(long = "installed")]
        installed: Vec<PathBuf>,
        /// Stack lock. Every package name in it counts as provided.
        #[arg(long)]
        baseline_lock: Option<PathBuf>,
        /// Package name that may stay on the list even when the baseline
        /// provides it. Repeatable. Matched without regard to case.
        /// Does not waive a wrong toolchain or a `--hooks` flag.
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Stack lock of a toolchain family the foss baseline cannot see,
        /// such as lfoss. A name only this lock has is reported against
        /// this lock, not left as site layer. Repeatable.
        #[arg(long = "family-lock")]
        family_lock: Vec<PathBuf>,
        /// Extra group-restricted name. Repeatable. Combined with
        /// `--licensed-file`. Absent, and with no `--licensed-file`, no
        /// such warning is printed.
        #[arg(long = "licensed")]
        licensed: Vec<String>,
        /// Group-restricted names, one per line. `#` starts a comment.
        /// `data/site-licensed.txt` is the list for VASP, MATLAB, ANSYS,
        /// ORCA, and Gurobi.
        #[arg(long)]
        licensed_file: Option<PathBuf>,
        /// Optional ledger NDJSON log used to verify `# moved: <ledger-record-id>` annotations.
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Require every active line that is not licensed, noarch, or `# keep:` to carry
        /// `# blocker: <ticket> <reason>`.
        #[arg(long)]
        require_route: bool,
        /// Target toolchain generation to allow on the site layer
        /// (default `foss-2026.1`; accepts e.g. `2025b` or `foss-2025b`).
        #[arg(long)]
        generation: Option<String>,
        /// Print the report as JSON. Same as `--format json`.
        #[arg(long, conflicts_with = "format")]
        json: bool,
        /// `text` (default), `github` for workflow commands, or `json`.
        #[arg(long, value_enum, default_value = "text")]
        format: ProvidedFormatArg,
        /// Exit 1 when a group-restricted warning remains. Without it a
        /// warning is printed and the command exits 0.
        #[arg(long)]
        strict: bool,
    },
    /// Report site-layer recipes that shadow a module the EESSI base stack provides.
    ///
    /// `--base` is an Lmod tree or a module listing, loaded the same way
    /// `stack gap` loads `--installed`. A recipe whose software version is
    /// already in that inventory is `same`. Another version of a base name
    /// is `different`. A base name with no recorded version is `unversioned`.
    /// A name the base does not have is the site layer and is not reported.
    /// Exits 1 when any recipe shadows. A recipe that does not parse exits 1
    /// and names the file.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack shadow --easyconfigs tests/shadow_fixtures/easyconfigs --base tests/shadow_fixtures/base --base tests/shadow_fixtures/bare.txt"
    )]
    Shadow {
        /// Site-layer easyconfig tree, or one `.eb` file. Repeatable.
        #[arg(long, required = true)]
        easyconfigs: Vec<PathBuf>,
        /// EESSI base module tree or listing. A directory is walked. A file
        /// is `module -t avail`, `module spider -t`, or `Name/version`.
        /// Repeatable.
        #[arg(long, required = true)]
        base: Vec<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Plan software-layer pull requests whose builds do not overlap.
    ///
    /// Each root's new-module set is its closure over the robot path minus the
    /// installed modules, as `pr-overlap` computes it for one easystack line.
    /// Roots whose sets meet ship in one pull request; a root whose set meets
    /// an open pull request's waits for it. The rest are packed `--size` per
    /// pull request. Each batch directory gets the EESSI easystacks, a lock, a
    /// CycloneDX SBOM, `reproduce.sh` with this exact command and the
    /// `eb --dry-run` lines, `batch.json`, and a pull-request body.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack batch --roots-file roots.txt --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --installed installed-zen4.txt --open-prs open-prs.json --eessi-version 2026.06 --easybuild-version 5.4.1 --generation 2026.1 --easyconfigs-repo easybuild-easyconfigs --out-dir batches"
    )]
    Batch(Box<BatchArgs>),
    /// Split one Jenkins build list into shards that can build at once.
    ///
    /// Each line's closure is computed over the robot path minus the
    /// installed modules, as `pr-overlap` computes a root's set. A line with
    /// `--from-commit` or `--from-pr` takes the easyconfig it names from that
    /// tree, and its dependencies from the robot path first and that tree
    /// second, as EasyBuild appends the fetched files to its robot path; the
    /// trees come from `--commit-tree`, `--easyconfigs-repo`, `--pr-tree`, or
    /// `--commit-cache`. Lines whose own
    /// easyconfig another line needs share a shard; any other module the
    /// closures of two or more shards need goes to `prelude.list`, which
    /// builds first. Groups are packed into at most `--shards` shards by
    /// weight. Writes `prelude.list`, `shard-NN.list` (input lines verbatim,
    /// dependencies first), `plan.json`, and `schedule.json`.
    /// A fetched line that still cannot be resolved, or a robot-path
    /// easyconfig that does not parse, is planned on its own without a
    /// closure and reported on stderr.
    /// Any other line whose easyconfig or dependency cannot be resolved
    /// fails the run and nothing is written.
    /// An easyconfig file name found for a prelude line that is not one
    /// plain word (whitespace, a control character, a quote character, or
    /// a leading `-` or `#`) is a usage error, and nothing is written.
    /// With `--inode-quota`, `plan.json` also carries each shard's
    /// `inode_footprint` and `max_concurrent_shards`, the most shards that
    /// fit under the quota minus `--inode-margin` at once.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack shard --build-list zen2.list --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --easyconfigs site-easyconfigs --installed-modules-dir /cvmfs/software.eessi.io/versions/2026.06/software/linux/x86_64/amd/zen2/modules/all --installed-modules-dir site-modules/all --shards 4 --weights build-seconds.tsv --out-dir shards\n  eb-stack stack shard --build-list zen2.list --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --commit-cache $SCRATCH/eb-stack-commit-trees --shards 4 --out-dir shards\n  eb-stack stack shard --build-list zen2.list --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --easyconfigs-repo easybuild-easyconfigs --materialize --build-robot-path /sw/easybuild/easyconfigs --shards 4 --out-dir shards"
    )]
    Shard(Box<ShardArgs>),
    /// Inspect timestamped advisory scheduler capacity without placing jobs.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack capacity --snapshot capacity.json --partition compute --target example/host --feature local-disk --cpus 4 --memory-mib 4096 --exclusive-node true --max-slots-per-node 1 --generated-at 2026-01-01T12:00:10Z --max-age-seconds 60"
    )]
    Capacity(Box<CapacityArgs>),
    /// Write the peak build-tree inode footprint per software name.
    ///
    /// The peak of `build.inodes_peak` over the records of each `--ledger`,
    /// then each `--table` line (the larger when both name a package), then
    /// the bundled class table (data/inode-footprint-classes.toml: codes
    /// with a large regression-test tree, GPU codes and vendor toolchains),
    /// over a default of 60000. `stack shard
    /// --inode-footprints` and `stack admit --footprint` read the result.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack footprints --ledger ledger/2025.jsonl --table site-footprints.tsv --out footprints.json"
    )]
    Footprints(Box<FootprintsArgs>),
    /// Compare the fixed shards of a plan with workers that pull tasks.
    ///
    /// Reads `plan.json` and `schedule.json` from a `stack shard` output
    /// directory. `static` is the time of the fixed plan in the plan's
    /// weight unit: the CPU prerequisites and the prelude wave by wave, then
    /// the shards, at most `max_concurrent_shards` at once. `pulled` is the
    /// time when `--workers` workers take tasks from the graph as they come
    /// free, under the plan's inode budget. `bound` is the time no schedule
    /// on that many workers beats: the heaviest dependency chain, or the
    /// whole weight shared evenly.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack schedule --plan-dir shards --workers 4\n  eb-stack stack schedule --plan-dir shards --workers 4 --json"
    )]
    Schedule(Box<ScheduleArgs>),
    /// Hand one worker its next task from a plan's task graph.
    ///
    /// A worker calls this in a loop: the first call takes a task, each
    /// later call reports the task it ended with `--done` or `--failed` and
    /// takes the next. `--retry ID` returns a failed task to the ready set.
    /// On a task, prints `<id><TAB><eb arguments>` and exits
    /// 0. Exits 75 when nothing can start yet (ask again), 76 when every
    /// task built, and 77 when the tasks left all wait on a failed task.
    /// The task is the ready one with the heaviest chain of work behind it;
    /// when the plan's inode budget cannot hold the heaviest ready tasks
    /// together, a mixed-integer program picks the set that fits. The state
    /// is `schedule-state.json` in the plan directory, changed under
    /// `schedule-state.lock`. A worker that asks while it holds a task is
    /// told the same task.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack next --plan-dir shards --worker node1 --workers 4\n  eb-stack stack next --plan-dir shards --worker node1 --workers 4 --done L12 --seconds 840\n  eb-stack stack next --plan-dir shards --worker node1 --workers 4 --failed M:zlib/1.3.1 --stop\n  eb-stack stack next --plan-dir shards --worker node1 --workers 4 --retry M:zlib/1.3.1"
    )]
    Next(Box<NextArgs>),
    /// Fill one node with tasks from a plan's task graph, each at a core
    /// count.
    ///
    /// A node agent calls this in a loop with the cores, the memory and the
    /// time its allocation has. Each call reports the tasks that ended with
    /// `--done` and `--failed` and takes the tasks that fit what is free.
    /// `--retry ID` returns a failed task to the ready set. A ready task
    /// is offered at several core counts; a scaling profile gives
    /// the build time and the peak memory at each, and a mixed-integer
    /// program picks at most one count per task so that the cores, the
    /// memory and the plan's inode budget hold. Many ready tasks get narrow
    /// builds, few get wide ones, and a task with a long chain of work
    /// behind it is widened first. Prints one line per task to start: the
    /// task id, the cores, the memory in MiB and the `eb` arguments,
    /// tab-separated. Exits 0 with tasks, 75 when nothing more fits now (ask
    /// again), 76 when every task built, and 77 when no task left can start.
    /// With `--lease`, a node that stops calling loses its tasks after that
    /// many seconds and they are handed out again. The state is the
    /// `schedule-state.json` that `stack next` uses.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack fill --plan-dir shards --worker node1 --cores 64 --mem-mb 240000 --seconds-left 14000 --lease 600\n  eb-stack stack fill --plan-dir shards --worker node1 --cores 64 --done L12=840 --failed M:zlib/1.3.1 --lease 600\n  eb-stack stack fill --plan-dir shards --worker node1 --cores 64 --profiles profiles.json --stop\n  eb-stack stack fill --plan-dir shards --worker node1 --cores 64 --retry M:zlib/1.3.1"
    )]
    Fill(Box<FillArgs>),
    /// Report where each task of a plan's task graph stands.
    ///
    /// Reads `schedule.json` and `schedule-state.json` in the plan directory.
    /// Prints one tab-separated line per task: the task id, the status, the
    /// worker, the retries and the recorded seconds. The status is `done`,
    /// `running`, `failed`, `ready`, `waiting` or `blocked`. The counts go to
    /// standard error. The command takes no task and writes nothing.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack progress --plan-dir shards\n  eb-stack stack progress --plan-dir shards --json"
    )]
    Progress(Box<ProgressArgs>),
    /// Decide whether one build job fits under the scratch inode quota.
    ///
    /// Admits when the inodes the quota still allows, minus the reservations
    /// of the jobs in `--live-jobs`, cover `--footprint` plus `--margin`.
    /// On admit, writes `<job>.json` under `--reservations`. A reservation
    /// of a job not in `--live-jobs` is not counted, and its file is removed
    /// only under `--drop-stale`; this job's own earlier
    /// reservation is never counted. Prints one JSON line. Exits 0 when
    /// admitted, 78 when refused.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack admit --quota-json quota.json --footprint 351000 --job 4411 --reservations reservations --live-jobs 4401,4402\n  eb-stack stack admit --lock reservations/admission.lock --quota-gpfs scratch --quota-user builder --mmlsquota /usr/local/bin/mmlsquota --footprint 61000 --job 4412 --reservations reservations --live-jobs-user builder --live-jobs-skip test- --squeue /usr/local/bin/squeue"
    )]
    Admit(Box<AdmitArgs>),
    /// Refuse a plan an architecture cannot build, and flag shared entries
    /// that architecture has never installed.
    ///
    /// An entry in `data/arch-unsupported.toml` fails the plan when the
    /// easystack names it or a dependency closes over it. The message names
    /// the easyconfig and the architecture. With `--installed`, an entry the
    /// architecture has never installed, and that is not in `--additional-arch`,
    /// is flagged.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack arch --arch riscv64 --easystack eessi-2026.06-eb-5.4.0-2026.1.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs\n  eb-stack stack arch --arch riscv64 --easystack eessi-2026.06-eb-5.4.0-2026.1.yml --installed installed-riscv64.txt --additional-arch additional_arch/riscv64"
    )]
    Arch {
        /// Architecture family, `riscv64`, or a target such as
        /// `riscv64/generic`. Repeatable. Absent checks every architecture
        /// in the unsupported list.
        #[arg(long = "arch")]
        arch: Vec<String>,
        /// Easystack whose entries are the plan. Repeatable.
        #[arg(long, required = true)]
        easystack: Vec<PathBuf>,
        /// Robot tree the dependency closure is read from. Repeatable.
        /// Absent checks only the filenames the easystack names.
        #[arg(long)]
        easyconfigs: Vec<PathBuf>,
        /// Installed modules for the cheap check, one `Name/VersionFull` per
        /// line. A bare path applies to the sole `--arch`. `riscv64=path`
        /// binds the file to that architecture. Repeatable.
        #[arg(long = "installed")]
        installed: Vec<String>,
        /// That architecture's `additional_arch` easystack, or a directory of
        /// them. A bare path applies to the sole `--arch`. `riscv64=path`
        /// binds it. Repeatable.
        #[arg(long = "additional-arch")]
        additional_arch: Vec<String>,
        /// Replace the bundled unsupported list.
        #[arg(long)]
        unsupported: Option<PathBuf>,
        /// Probe source URLs on each `--arch` family before build. Absent
        /// `--arch` probes x86_64, aarch64, and riscv64.
        ///
        /// This is opt-in because it performs network requests (HEAD plus
        /// ranged GET fallback) against every resolved source URL in the plan.
        /// A source no probed family can fetch is `unreachable`. A source
        /// another probed family can fetch is `arch-missing`, so one
        /// `--arch` reports a missing source as `unreachable`. Two
        /// `--arch` values compare only that pair.
        #[arg(long = "probe-sources")]
        probe_sources: bool,
        /// Extra attempts after the first source probe request.
        #[arg(
            long = "probe-retries",
            default_value_t = 2,
            requires = "probe_sources"
        )]
        probe_retries: u32,
        /// Timeout in seconds for one source probe request.
        #[arg(
            long = "probe-timeout-s",
            default_value_t = 8,
            requires = "probe_sources"
        )]
        probe_timeout_s: u64,
    },
    /// Find the patch and source files an easystack's easyconfigs need
    /// before the bot looks for them.
    ///
    /// Patches of the recipe, its extensions and its components, sources no
    /// URL downloads, and patch files named only in `checksums` are looked
    /// up the way EasyBuild does: beside the easyconfig, then under
    /// `<letter>/<name>/` on the robot path. A `from-commit` pin puts that
    /// commit's tree on the robot path. A patch or easyconfig found nowhere
    /// fails the command, and the line names the easyconfig, the file, and
    /// where it was looked for. A source with no download URL is printed as
    /// a `no_url` line and does not fail it.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack files --easystack easystacks/software.eessi.io/2023.06/rebuilds/20261022-eb-5.4.1-2022b-emSign-cert.yml --easyconfigs easybuild-easyconfigs-5.4.1/easybuild/easyconfigs --easyconfigs-repo easybuild-easyconfigs\n  eb-stack stack files --easystack eessi-2025.06-eb-5.2.0-2025b.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --commit-tree 7e74f85c3268=pr-25365/easybuild/easyconfigs"
    )]
    Files {
        /// Easystack whose entries are checked. Repeatable.
        #[arg(long, required = true)]
        easystack: Vec<PathBuf>,
        /// Robot-path easyconfig tree of the EasyBuild release the bot runs.
        /// Repeatable.
        #[arg(long)]
        easyconfigs: Vec<PathBuf>,
        /// Easyconfigs for one `from-commit` pin, as `<commit>=<dir>`.
        /// Repeatable.
        #[arg(long = "commit-tree")]
        commit_trees: Vec<String>,
        /// easybuild-easyconfigs git checkout a `from-commit` pin is read
        /// from with `git ls-tree` and `git show`, when no `--commit-tree`
        /// names it. The commit has to be fetched.
        #[arg(long)]
        easyconfigs_repo: Option<PathBuf>,
        /// Source directory EasyBuild also searches. Repeatable.
        #[arg(long)]
        sourcepath: Vec<PathBuf>,
        /// Read an easystack path that starts with `FROM` from `TO`, as
        /// `FROM=TO`. Repeatable.
        #[arg(long = "path-map")]
        path_map: Vec<String>,
    },
    /// Refuse easystack entries outside their EESSI version's toolchain
    /// generations, easystacks for two EESSI versions in one pull request,
    /// and a second version of a software in one generation.
    ///
    /// `data/eessi-generations.toml` maps each EESSI version to its
    /// generations: 2023.06 to 2022b, 2023a and 2023b, 2025.06 to 2024a,
    /// 2025a and 2025b, and 2026.06 to 2026.1. The EESSI version comes from
    /// the easystack path. With `--pr`, only the lines each pull request adds
    /// are checked, and the rest of the file counts as already in the stack.
    /// Exits 1 on any finding.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack generation --easystack easystacks/software.eessi.io/2025.06/eessi-2025.06-eb-5.4.1-2025b.yml\n  eb-stack stack generation --pr pr-1472.json\n  eb-stack stack generation --pr pr.json --deployed easystacks/software.eessi.io/2025.06 --allow-versions CMake@2025b"
    )]
    Generation {
        /// Easystack whose entries are the plan. Repeatable.
        #[arg(long)]
        easystack: Vec<PathBuf>,
        /// Pull-request JSON, the `pr-overlap --pr` shape. Each pull request
        /// is checked on its own. Repeatable.
        #[arg(long)]
        pr: Vec<PathBuf>,
        /// EESSI version, `2025.06`, for an easystack path that names none.
        /// A path that names another version is a finding.
        #[arg(long)]
        eessi_version: Option<String>,
        /// Easystacks already deployed, or a directory of them, for the
        /// second-version check. Repeatable.
        #[arg(long)]
        deployed: Vec<PathBuf>,
        /// Name allowed more than one version, as `NAME` or
        /// `NAME@GENERATION`. Repeatable.
        #[arg(long = "allow-versions")]
        allow_versions: Vec<String>,
        /// Replace the bundled generation table.
        #[arg(long)]
        generations: Option<PathBuf>,
    },
    /// Validate CUDA compute-capability requests in CUDA-dependent entries.
    ///
    /// For each CUDA-dependent easyconfig in the easystack closure, compares
    /// `cuda_compute_capabilities` against the selected CUDA version, bundled
    /// EESSI accelerator targets, and known easyblock map limits.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack cuda-cc --easystack eessi-2026.06-eb-5.4.0-2026.1.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs\n  eb-stack stack cuda-cc --easystack eessi-2026.06-eb-5.4.0-2026.1.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --target zen4-cc90 --target grace-cc90"
    )]
    CudaCc {
        /// Easystack whose entries are the plan. Repeatable.
        #[arg(long, required = true)]
        easystack: Vec<PathBuf>,
        /// Robot tree the dependency closure is read from. Repeatable.
        #[arg(long, required = true)]
        easyconfigs: Vec<PathBuf>,
        /// EESSI accelerator target to check. Repeatable. Absent checks all
        /// bundled targets.
        #[arg(long = "target")]
        target: Vec<String>,
        /// Replace the bundled CUDA support table.
        #[arg(long = "cuda-table")]
        cuda_table: Option<PathBuf>,
        /// Replace the bundled accelerator target table.
        #[arg(long = "accelerator-targets")]
        accelerator_targets: Option<PathBuf>,
        /// Replace the bundled easyblock capability-map table.
        #[arg(long = "easyblock-map")]
        easyblock_map: Option<PathBuf>,
    },
    /// Warn about known per-architecture failures a plan includes or
    /// depends on, and print the established easyconfig remedy.
    ///
    /// An entry in `data/arch-known-failures.toml` builds, but a bot run on
    /// one target has failed its fetch, build, tests, or sanity check. Each
    /// warning names the easyconfig, the architectures, the symptom, the
    /// remedy as easyconfig text, and the EESSI hook that applies it, if
    /// one does. A from-commit or include-easyblocks-from-commit pin that
    /// carries the fix, or an easyconfig that already has it, is reported
    /// as remedied. The command exits 0 either way, unless `--strict` is
    /// given, when a remaining warning makes it exit 1. Remedied hits never
    /// count against `--strict`.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack known-failures --arch aarch64/a64fx --easystack eessi-2026.06-eb-5.4.1-2026.1.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs\n  eb-stack stack known-failures --easystack eessi-2025.06-eb-5.4.0-2025b.yml --installed installed-zen4.txt --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs\n  eb-stack stack known-failures --strict --arch aarch64/a64fx --easystack eessi-2026.06-eb-5.4.1-2026.1.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs"
    )]
    KnownFailures {
        /// Target, `aarch64/a64fx`, or family, `aarch64`. Repeatable.
        /// Absent checks every architecture in the table.
        #[arg(long = "arch")]
        arch: Vec<String>,
        /// Easystack whose entries are the plan. Repeatable.
        #[arg(long, required = true)]
        easystack: Vec<PathBuf>,
        /// Robot tree the dependency closure is read from. Repeatable.
        /// Absent checks only the filenames the easystack names.
        #[arg(long)]
        easyconfigs: Vec<PathBuf>,
        /// Installed modules, one `Name/VersionFull` per line. An installed
        /// module is not rebuilt, so it is not warned about.
        #[arg(long)]
        installed: Option<PathBuf>,
        /// Replace the bundled known-failure table.
        #[arg(long)]
        known_failures: Option<PathBuf>,
        /// EESSI version, `2025.06`. Overrides `eessi-YYYY.MM` in each
        /// easystack file name.
        #[arg(long)]
        eessi_version: Option<String>,
        /// EasyBuild release `X.Y.Z`. Overrides `eb-X.Y.Z` in each
        /// easystack file name.
        #[arg(long)]
        easybuild_version: Option<String>,
        /// Exit 1 when a warning remains after the report. Remedied hits
        /// never count. Without it the command exits 0 either way.
        #[arg(long)]
        strict: bool,
    },
    /// Warn about plan entries likely to run out of memory in a bot job.
    ///
    /// Each build's peak is estimated from `data/build-memory.toml` at the
    /// parallel level the bot job gives it: the node's cores, EasyBuild's
    /// max-parallel, the EESSI `PARALLELISM_LIMITS`, and `maxparallel` in
    /// the easyconfig. An estimate that reaches the job's memory in
    /// `data/eessi-bot-resources.toml` is a warning with remedies. A
    /// `divide_by_factor` that is not an integer is a warning too: Python's
    /// `//` then returns a float (`16 // 2.5` is `6.0`). `--hooks` reads
    /// the limits from an `eb_hooks.py` and also warns on a statement such
    /// as `msg+ "..."` that drops its sum. `--node` prints the hook
    /// parallelism beside `limit_by_memory` for a core count and a memory,
    /// and with an `mib_per_job` the memory cap
    /// `min(current, memory // mib_per_job)`.
    /// The command does not fail on a warning. Pass `--easystack`,
    /// `--node`, `--hooks`, or a mix.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack oom --easystack eessi-2026.06-eb-5.4.0-2026.1.yml\n  eb-stack stack oom --arch x86_64/amd/zen4 --easystack eessi-2026.06-eb-5.4.0-2026.1.yml --easyconfigs easybuild-easyconfigs/easybuild/easyconfigs --installed installed-zen4.txt\n  eb-stack stack oom --node 16:32768:x86_64/amd/zen4 --node 48:30016:aarch64/a64fx\n  eb-stack stack oom --hooks software-layer-scripts/eb_hooks.py --node 16:32768:x86_64/amd/zen4"
    )]
    Oom {
        /// CPU target, `x86_64/amd/zen4`, or a prefix such as `aarch64`.
        /// Repeatable. Absent checks every target in the bot resource table.
        #[arg(long = "arch")]
        arch: Vec<String>,
        /// Easystack whose entries are the plan. Repeatable. Required
        /// unless `--node` or `--hooks` is passed.
        #[arg(long)]
        easystack: Vec<PathBuf>,
        /// Robot tree the dependency closure and `maxparallel` are read
        /// from. Repeatable. Absent checks only the filenames the easystack
        /// names.
        #[arg(long)]
        easyconfigs: Vec<PathBuf>,
        /// Installed modules, one `Name/VersionFull` per line. These are not
        /// built, so they are not checked.
        #[arg(long)]
        installed: Option<PathBuf>,
        /// Replace the bundled build memory table.
        #[arg(long)]
        profile: Option<PathBuf>,
        /// Replace the bundled bot resource table.
        #[arg(long)]
        resources: Option<PathBuf>,
        /// Node size `CORES:MEMORY_MIB` or `CORES:MEMORY_MIB:TARGET`.
        /// Repeatable. Memory is MiB. Prints the hook parallelism, its
        /// memory cap when the package has an `mib_per_job`, and
        /// `limit_by_memory` for each size. With no `--easystack`, this
        /// report is the whole output.
        #[arg(long)]
        node: Vec<String>,
        /// Replace the bundled per-package `mib_per_job` table,
        /// `data/job-memory.toml`. For a package with a number, `--node`
        /// prints the memory cap `min(current, memory // mib_per_job)`
        /// beside the hook's level.
        #[arg(long, visible_alias = "mib-per-job")]
        job_memory: Option<PathBuf>,
        /// EESSI `eb_hooks.py` to read `PARALLELISM_LIMITS` from, in place
        /// of the hook rows of the bot resource table. The nodes and
        /// EasyBuild's max-parallel still come from the table. The file is
        /// parsed, not run. An op other than `divide_by_factor` or
        /// `set_maximum` is refused with its line. A statement that adds to
        /// a name and drops the sum, such as `msg+ "..."`, is a warning.
        #[arg(long)]
        hooks: Option<PathBuf>,
        /// EasyBuild's `--parallel` for the job, as `EASYBUILD_PARALLEL`
        /// would set it. EasyBuild then uses it in place of the cores,
        /// capped at max-parallel. The hook still applies its op to the
        /// node's cores and keeps the result only when it is lower. The bot
        /// sets none.
        #[arg(long)]
        parallel: Option<u32>,
        /// EasyBuild's `--max-parallel` for the job, in place of
        /// `max_parallel` in the bot resource table, EasyBuild's default.
        /// The hook does not read it.
        #[arg(long)]
        max_parallel: Option<u32>,
    },
    /// Say what an EESSI bot job's FAILURE was: a real failure, ERROR-only
    /// noise, an empty tarball, infra, success, or unclassified.
    ///
    /// Each file is a saved bot comment, a `_bot_job<id>.result` file, or a
    /// job output file (`slurm-<id>.out`). Files that name the same job id
    /// are read as one job. A real failure gets its cause from the same
    /// table campaign findings use; without the job output the cause is
    /// `unknown`. A job that matches no known shape is `unclassified`. The
    /// command exits 0 whatever the classes.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack bot-classify comment-6447925862.md\n  eb-stack stack bot-classify comment.md slurm-329698.out --json\n  eb-stack stack bot-classify _bot_job217265.result slurm-217265.out"
    )]
    BotClassify {
        /// Bot comment, `_bot_job<id>.result`, or job output files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Print the jobs and the class counts as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Write the lock as an EasyBuild easystack, the format `eb --easystack`
    /// consumes and EESSI's software layer is built from.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack easystack --lock stack.lock.json --out stack.yml\n  eb-stack stack easystack --lock stack.lock.json --eessi-version 2026.06 --easybuild-version 5.4.1 --generation 2026.1 --out-dir software-layer\n  eb-stack stack easystack --build-list Site-2026.eb --route cvmfs --exclude-site-only --eessi-version 2026.06 --easybuild-version 5.4.1 --generation 2026.1 --repository software.example.org --out-dir software-layer"
    )]
    Easystack {
        /// Stack lock JSON written by `stack solve` (mutually exclusive with `--build-list`).
        #[arg(long, conflicts_with = "build_lists")]
        lock: Option<PathBuf>,
        /// Jenkins build list to convert directly into an easystack, preserving EasyBuild
        /// flags (`--from-commit`, `--from-pr`, `--include-easyblocks-from-*`, `--accept-eula-for`, ...)
        /// under `options:`. Repeatable.
        #[arg(long = "build-list")]
        build_lists: Vec<PathBuf>,
        /// Easystack YAML to write.
        #[arg(long, default_value = "stack.yml")]
        out: PathBuf,
        /// Per-easyconfig `eb` option, as `<file.eb>:<option>=<value>`, with
        /// the option spelled as on the command line without its dashes:
        /// `--option CUDA-12.8.0.eb:accept-eula-for=CUDA`. Repeatable.
        #[arg(long = "option")]
        options: Vec<String>,
        /// Filter `--build-list` entries by `# route: <value>` (`cvmfs`, `eessi`, `software.example.org`, `software.eessi.io`).
        #[arg(long)]
        route: Option<String>,
        /// Exclude site/GPFS-only entries (`# keep:`, `# route: gpfs|noarch`, `--installpath*`, `--hook*`) when reading `--build-list`.
        #[arg(long)]
        exclude_site_only: bool,
        /// Extra group-restricted package name to exclude when reading `--build-list`. Repeatable.
        #[arg(long = "licensed")]
        licensed: Vec<String>,
        /// File of group-restricted package names to exclude when reading `--build-list`.
        #[arg(long)]
        licensed_file: Option<PathBuf>,
        /// Write EESSI/site software-layer easystacks for this EESSI version
        /// instead of one `--out` file: one file per EasyBuild release and
        /// generation, `001-system` for toolchain-free recipes, `accel/nvidia/`
        /// for CUDA builds. Needs `--easybuild-version`, `--generation`, `--out-dir`.
        #[arg(long, requires_all = ["easybuild_version", "generation", "out_dir"])]
        eessi_version: Option<String>,
        /// EasyBuild release the EESSI entries are built with, `5.4.1`.
        #[arg(long, requires = "eessi_version")]
        easybuild_version: Option<String>,
        /// Toolchain generation of the entries, `2026.1`.
        #[arg(long, requires = "eessi_version")]
        generation: Option<String>,
        /// CVMFS repository directory under `easystacks/` (`software.eessi.io`, `software.example.org`).
        #[arg(long, default_value = "software.eessi.io", requires = "eessi_version")]
        repository: String,
        /// Software-layer root to write the EESSI easystacks under.
        #[arg(long, requires = "eessi_version")]
        out_dir: Option<PathBuf>,
    },
    /// Regroup a Jenkins build list under the section headers of a previous
    /// one, so each package sits in the category the site already files it
    /// under. Entries keep their flags and whether they are commented out.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack sections next.list --from previous.list --out grouped.list"
    )]
    Sections {
        /// The build list to regroup.
        list: PathBuf,
        /// Previous build list whose `#### Title ####` headers, and the
        /// packages under them, decide where each entry goes.
        #[arg(long = "from", required = true)]
        from: PathBuf,
        /// Header for entries no section of the previous list names.
        #[arg(long, default_value = "New in this generation")]
        unfiled: String,
        /// Grouped build list to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Report from-commit pins already contained in an EasyBuild release.
    ///
    /// A `from-commit` pin is checked in `--easyconfigs-repo` against the tag
    /// `easybuild-easyconfigs-vX.Y.Z`. An `include-easyblocks-from-commit` pin
    /// is checked in `--easyblocks-repo` against `easybuild-easyblocks-vX.Y.Z`.
    /// The release is `--easybuild-version`, or the `eb-X.Y.Z` in the easystack
    /// file name when that flag is omitted. The flag wins when both are set.
    /// Exits 1 when any pin is `released`. With `--rewrite`, the pins whose
    /// released file is the same are dropped from the easystacks in place,
    /// a pin whose released file differs is kept, and the exit status is 0.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack from-commit --easystack 20261011-eb-5.4.0-UCX.yml --easyconfigs-repo ~/src/easybuild-easyconfigs\n  eb-stack stack from-commit --easystack rebuild.yml --easybuild-version 5.4.0 --easyconfigs-repo ~/src/easybuild-easyconfigs --json\n  eb-stack stack from-commit --easystack rebuild.yml --easyconfigs-repo ~/src/easybuild-easyconfigs --rewrite"
    )]
    FromCommit {
        /// Easystack YAML to read. Repeat for more than one file.
        #[arg(long = "easystack", required = true)]
        easystacks: Vec<PathBuf>,
        /// easybuild-easyconfigs checkout. Required when an entry sets `from-commit`.
        #[arg(long)]
        easyconfigs_repo: Option<PathBuf>,
        /// easybuild-easyblocks checkout. Required when an entry sets
        /// `include-easyblocks-from-commit`.
        #[arg(long)]
        easyblocks_repo: Option<PathBuf>,
        /// EasyBuild release `X.Y.Z`. Overrides `eb-X.Y.Z` in the easystack file name.
        #[arg(long)]
        easybuild_version: Option<String>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Drop each released pin whose file is the same in the release,
        /// editing the easystacks in place. A pin whose released file differs
        /// is kept.
        #[arg(long)]
        rewrite: bool,
    },
    /// Scan installed Lmod modulefiles for one build shard and write a signed,
    /// world-readable (`0644`) shard inventory under `<out-dir>/shards/<target>/<shard>.json`.
    ///
    /// Accelerates via the static Zig `eb-where` companion binary when present
    /// beside this program or named by `EB_WHERE_BIN`; `--key` uses the Rust engine.
    #[command(
        after_long_help = "Examples:\n  eb-stack stack inventory --target x86_64-zen4 --shard shard-01 --modules-dir /sw/arch/zen4/modules/all --out-dir /sw/noarch/inventory --key /etc/eb-stack/inventory.pem\n  eb-stack stack inventory --target noarch --shard full --modules-dir /sw/noarch/modules/all --out-dir /sw/noarch/inventory"
    )]
    Inventory(Box<InventoryEmitArgs>),
}

#[derive(Subcommand, Debug)]
enum TargetCommand {
    /// List targets from layered public TOML configuration.
    #[command(
        after_long_help = "Examples:\n  eb-stack target list --config base.toml --config site.toml"
    )]
    List {
        /// Target-config TOML. Repeatable. Later files override earlier ones.
        #[arg(long = "config", required = true)]
        configs: Vec<PathBuf>,
    },
    /// Validate transport, executor, runtime, and EasyBuild workload routing.
    #[command(
        after_long_help = "Examples:\n  eb-stack target doctor --config target.toml --target local"
    )]
    Doctor {
        /// Target-config TOML. Repeatable. Later files override earlier ones.
        #[arg(long = "config", required = true)]
        configs: Vec<PathBuf>,
        /// Target name to probe, as declared in the config.
        #[arg(long)]
        target: String,
    },
}

#[derive(Subcommand, Debug)]
enum CampaignCommand {
    /// Start or resume a persisted package build campaign.
    #[command(
        after_long_help = "Examples:\n  eb-stack campaign run --bundle bundle/ --config target.toml --target local --state campaign.json"
    )]
    Run {
        /// Package bundle directory written by `package plan` or `package bump`.
        #[arg(long)]
        bundle: PathBuf,
        /// Target-config TOML. Repeatable. Later files override earlier ones.
        #[arg(long = "config", required = true)]
        configs: Vec<PathBuf>,
        /// Target name to build on, as declared in the config.
        #[arg(long)]
        target: String,
        /// Campaign state JSON. Created on the first run and resumed after that.
        #[arg(long)]
        state: PathBuf,
    },
    /// Print persisted campaign state and claim ladder.
    #[command(after_long_help = "Examples:\n  eb-stack campaign status --state campaign.json")]
    Status {
        /// Campaign state JSON written by `campaign run`.
        #[arg(long)]
        state: PathBuf,
    },
    /// Coordinate typed finding repair across campaign workers.
    #[command(
        after_long_help = "Examples:\n  eb-stack campaign finding claim --state campaign.json --id FINDING --owner worker-a"
    )]
    Finding {
        #[command(subcommand)]
        command: CampaignFindingCommand,
    },
}

#[derive(Subcommand, Debug)]
enum CampaignFindingCommand {
    /// Claim an open finding for one worker.
    #[command(
        after_long_help = "Examples:\n  eb-stack campaign finding claim --state campaign.json --id FINDING --owner worker-a"
    )]
    Claim {
        /// Campaign state JSON written by `campaign run`.
        #[arg(long)]
        state: PathBuf,
        /// Finding identifier, as stored in the state file.
        #[arg(long)]
        id: String,
        /// Worker name that will own the claim.
        #[arg(long)]
        owner: String,
    },
    /// Resolve a claimed finding with durable evidence.
    #[command(
        after_long_help = "Examples:\n  eb-stack campaign finding resolve --state campaign.json --id FINDING --owner worker-a --action 'pinned the dep' --evidence 'lock updated' --change recipe.eb"
    )]
    Resolve {
        /// Campaign state JSON written by `campaign run`.
        #[arg(long)]
        state: PathBuf,
        /// Finding identifier, as stored in the state file.
        #[arg(long)]
        id: String,
        /// Worker name that owns the claim.
        #[arg(long)]
        owner: String,
        /// What was done to the recipe or the target.
        #[arg(long)]
        action: String,
        /// Why that action is enough to close the finding.
        #[arg(long)]
        evidence: String,
        /// File the action changed. Repeatable.
        #[arg(long = "change")]
        changes: Vec<String>,
    },
}

fn main() {
    // A rejected command line exits in clap, before any compatibility
    // warning. The warning is only for a spelling this subcommand accepts.
    let matches = <Cli as clap::CommandFactory>::command().get_matches();
    warn_retired_spellings(&matches);
    if let Err(error) = dispatch() {
        // Display, not Debug: Debug appends a stack backtrace, which is a
        // compiler trace and not the reason the command failed.
        eprintln!("error: {error:#}");
        // A ledger maintenance command is 2 when refused and 75 when a write
        // did not finish and the same command can be run again.
        #[cfg(unix)]
        if let Some(code) = eb_stack::ledger_maintenance::exit_code(&error) {
            std::process::exit(code);
        }
        // 2 is a rejected command line. 1 is work that was attempted and failed.
        let code = if is_usage(&error) { 2 } else { 1 };
        std::process::exit(code);
    }
}

/// Warn when a hidden compatibility spelling was the one clap accepted.
fn warn_retired_spellings(matches: &clap::ArgMatches) {
    if let Some(("package", package)) = matches.subcommand() {
        if let Some((name, args)) = package.subcommand() {
            if (name == "inspect" || name == "plan" || name == "bump")
                && split_toolchain_resolves(args, name != "bump")
            {
                warn_toolchain_flag(args, "toolchain_name", "--toolchain-name");
                warn_toolchain_flag(args, "toolchain_version", "--toolchain-version");
            }
        }
    }
    if let Some(("stack", stack)) = matches.subcommand() {
        if stack.subcommand().is_some_and(|(name, _)| name == "solve") {
            warn_policy_alias();
        }
    }
}

/// A split pair the command will reject is not accepted, so it is not warned.
fn split_toolchain_resolves(args: &clap::ArgMatches, default_name: bool) -> bool {
    let name = args.get_one::<String>("toolchain_name").map(String::as_str);
    let version = args
        .get_one::<String>("toolchain_version")
        .map(String::as_str);
    eb_stack::cli_parse::resolve_toolchain(name, version, None, default_name, "--toolchain").is_ok()
}

fn warn_toolchain_flag(args: &clap::ArgMatches, id: &str, flag: &str) {
    if args.value_source(id) == Some(clap::parser::ValueSource::CommandLine) {
        eprintln!("warning: {flag} is accepted for compatibility. Use --toolchain name/version.");
    }
}

fn warn_policy_alias() {
    let mut seen_stack = false;
    let mut seen_solve = false;
    for argument in std::env::args().skip(1) {
        if argument == "--" {
            break;
        }
        if !seen_stack {
            if argument == "stack" {
                seen_stack = true;
            }
            continue;
        }
        if !seen_solve {
            if argument == "solve" {
                seen_solve = true;
            }
            continue;
        }
        let flag = argument
            .split_once('=')
            .map_or(argument.as_str(), |(name, _)| name);
        if flag == "--policy" {
            eprintln!("warning: --policy is accepted for compatibility. Use --stack-policy.");
        }
    }
}

fn dispatch() -> Result<()> {
    match Cli::parse().command {
        Command::Package { command } => run_package(*command),
        Command::Recipe { command } => run_recipe(command),
        Command::Stack { command } => run_stack(*command),
        Command::Target { command } => run_target(command),
        Command::Campaign { command } => run_campaign(command),
        Command::Repro { command } => run_repro(command),
        Command::Ledger { command } => run_ledger(*command),
        Command::Mcp {
            workspace,
            config,
            read_root,
        } => {
            if let Some(workspace) = workspace {
                std::env::set_var("EB_STACK_WORKSPACE", &workspace);
            }
            if !config.is_empty() {
                let joined = std::env::join_paths(&config)
                    .context("--config: a path contains the list separator")?;
                std::env::set_var(eb_stack::mcp::TARGET_CONFIGS_ENV, joined);
            }
            if !read_root.is_empty() {
                let mut roots = std::env::var_os(eb_stack::mcp::READ_ROOTS_ENV)
                    .map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
                    .unwrap_or_default();
                roots.extend(read_root);
                let joined = std::env::join_paths(&roots)
                    .context("--read-root: a path contains the list separator")?;
                std::env::set_var(eb_stack::mcp::READ_ROOTS_ENV, joined);
            }
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            eb_stack::mcp::run_server(stdin.lock(), stdout.lock()).context("MCP stdio server")?;
            Ok(())
        }
        Command::EasyblockReach(args) => run_easyblock_reach(*args),
        Command::PrOverlap(args) => run_pr_overlap(*args),
        Command::RebuildSet(args) => run_rebuild_set(*args),
        Command::ComponentReach(args) => run_component_reach(*args),
        Command::Where(args) => run_where(*args),
    }
}

fn run_ledger(command: LedgerCommand) -> Result<()> {
    use eb_stack::ledger;
    match command {
        #[cfg(unix)]
        LedgerCommand::SignEvidence(args) => println!("{}", args.evidence.run(Some(&args.key))?),
        #[cfg(unix)]
        LedgerCommand::VerifyEvidence(args) => println!("{}", args.run(None)?),
        LedgerCommand::Append {
            record,
            log,
            expect_head,
            key,
            head_out,
            tiles,
            origin,
        } => {
            let report = ledger::append(&ledger::AppendRequest {
                log,
                record,
                expect_head,
                key,
                head_out,
                tiles,
                origin,
            })?;
            println!("{}", report.summary());
            println!("{}", report.tiles.summary());
            if let Some(checkpoint) = &report.checkpoint {
                println!("{}", checkpoint.summary());
            }
            if let Some(warning) = report.tiles.warning() {
                eprintln!("{warning}");
            }
        }
        LedgerCommand::Head {
            log,
            key,
            out,
            ts,
            tiles,
            origin,
        } => {
            let report = ledger::sign_head(&ledger::HeadRequest {
                log,
                key,
                out: out.clone(),
                ts,
                tiles,
                origin,
            })?;
            println!(
                "signed head size {} root {} at {} to {}",
                report.head.size,
                report.head.root,
                report.head.ts,
                out.display()
            );
            if let Some(checkpoint) = &report.checkpoint {
                println!("{}", checkpoint.summary());
            }
            if let Some(warning) = report.tiles.warning() {
                eprintln!("{warning}");
            }
        }
        LedgerCommand::Tiles { log, tiles } => {
            let entries = ledger::read_log(&log)?;
            let dir = eb_stack::ledger_tiles::tiles_dir(&log, tiles.as_deref());
            let report = eb_stack::ledger_tiles::sync(&entries, &dir)?;
            println!("{}", report.summary());
            if let Some(warning) = report.warning() {
                eprintln!("{warning}");
            }
        }
        LedgerCommand::Find {
            log,
            tiles,
            key,
            public_key,
            origin,
            json,
        } => {
            let report = eb_stack::ledger_tiles::find(&eb_stack::ledger_tiles::FindRequest {
                log,
                tiles,
                keys: key,
                public_key,
                origin,
                json,
            })?;
            print!("{}", report.stdout);
        }
        LedgerCommand::Show {
            log,
            package,
            provider,
            target,
            at,
            json,
        } => {
            if let Some(module) = provider {
                let report = eb_stack::ledger_provider::provider(
                    &eb_stack::ledger_provider::ProviderRequest {
                        log,
                        module,
                        target,
                        at,
                        json,
                    },
                )?;
                print!("{}", report.stdout);
            } else {
                let report = ledger::show(&ledger::ShowRequest { log, package, json })?;
                print!("{}", report.stdout);
            }
        }
        LedgerCommand::Verify {
            log,
            public_key,
            record,
            head,
            from,
            to,
            tiles,
            origin,
            links,
        } => {
            let mode = match (record, head, from, to) {
                (Some(record), Some(head), None, None) => {
                    ledger::VerifyMode::Inclusion { record, head }
                }
                (None, None, Some(from), Some(to)) => ledger::VerifyMode::Consistency { from, to },
                _ => {
                    return Err(usage(
                        "pass --record N --head HEAD, or --from HEAD1 --to HEAD2",
                    ))
                }
            };
            let report = ledger::verify(&ledger::VerifyRequest {
                log,
                public_key,
                mode,
                tiles,
                origin,
            })?;
            print!("{}", report.stdout);
            if links {
                for problem in &report.links {
                    println!("link problem: {}", problem.summary());
                }
                if report.links.is_empty() {
                    println!("every link names an earlier record of the same module and target");
                } else {
                    bail!(
                        "{} ledger links do not name an earlier record of the same module and target",
                        report.links.len()
                    );
                }
            }
        }
        LedgerCommand::Prove {
            log,
            record,
            head,
            public_key,
            out,
        } => {
            let report = ledger::prove(&ledger::ProveRequest {
                log,
                record,
                head,
                public_key,
                out,
            })?;
            print!("{}", report.stdout);
        }
        LedgerCommand::IngestBot {
            log,
            tarball,
            meta,
            stack,
            target,
            actor,
            prefix,
            route,
            reason,
            ts,
            expect_head,
            key,
            head_out,
            tiles,
            origin,
            json,
        } => {
            let report = ledger::ingest_bot(&ledger::IngestBotRequest {
                log,
                tarball,
                meta,
                stack,
                target,
                actor,
                prefix,
                route,
                reason,
                ts,
                expect_head,
                key,
                head_out,
                tiles,
                origin,
                json,
            })?;
            print!("{}", report.stdout);
        }
        LedgerCommand::IngestClosure {
            log,
            export,
            module,
            stack,
            target,
            actor,
            location,
            expect_head,
            key,
            head_out,
            public_key,
            proof_out,
            tiles,
            origin,
        } => {
            let report = ledger::ingest_closure(&ledger::IngestClosureRequest {
                log,
                export,
                module,
                stack,
                target,
                actor,
                location,
                expect_head,
                key,
                head_out,
                public_key,
                proof_out,
                tiles,
                origin,
            })?;
            println!("{}", report.append.summary());
            println!("{}", report.append.tiles.summary());
            if let Some(checkpoint) = &report.append.checkpoint {
                println!("{}", checkpoint.summary());
            }
            if let Some(warning) = report.append.tiles.warning() {
                eprintln!("{warning}");
            }
            print!("{}", report.proof.stdout);
        }
        LedgerCommand::Move {
            log,
            stack,
            target,
            module,
            actor,
            location,
            from_location,
            moved_from,
            moved_to,
            reason,
            route,
            ts,
            expect_head,
            key,
            head_out,
            tiles,
            origin,
            json,
        } => {
            let report = ledger::move_module(&ledger::MoveRequest {
                log,
                stack,
                target,
                module,
                actor,
                location,
                from_location,
                moved_from,
                moved_to,
                reason,
                route,
                ts,
                expect_head,
                key,
                head_out,
                tiles,
                origin,
                json,
            })?;
            print!("{}", report.stdout);
        }
        maintenance => run_ledger_maintenance(maintenance)?,
    }
    Ok(())
}

/// `ledger backfill`, `anchor`, `verify-anchors` and `project`: print the
/// JSON summary, or fail with status 2 (refused) or 75 (run it again).
#[cfg(unix)]
fn run_ledger_maintenance(command: LedgerCommand) -> Result<()> {
    use eb_stack::ledger_maintenance as maintenance;
    let result = match command {
        LedgerCommand::Backfill {
            log,
            key,
            head,
            public_key,
            manifest,
            manifest_sha256,
            origin,
        } => maintenance::backfill_with_origin(
            &maintenance::BackfillRequest {
                log,
                key,
                head,
                public_key,
                manifest,
                manifest_sha256,
                now: maintenance::now_seconds(),
            },
            origin.as_deref(),
        ),
        LedgerCommand::Anchor {
            log,
            key,
            public_key,
            anchors,
            origin,
        } => maintenance::anchor_with_origin(
            &maintenance::AnchorRequest {
                log,
                key,
                public_key,
                anchors,
                now: maintenance::now_seconds(),
            },
            origin.as_deref(),
        ),
        LedgerCommand::VerifyAnchors {
            log,
            public_key,
            anchors,
        } => maintenance::verify_anchors(&log, &public_key, &anchors),
        LedgerCommand::Project {
            log,
            head,
            public_key,
            out,
        } => maintenance::project(&maintenance::ProjectRequest {
            log,
            head,
            public_key,
            out,
        }),
        other => unreachable!("{other:?} is not a maintenance command"),
    };
    let value = result.map_err(maintenance::as_maintenance_error)?;
    println!("{}", maintenance::dumps(&value, None));
    Ok(())
}

#[cfg(not(unix))]
fn run_ledger_maintenance(_command: LedgerCommand) -> Result<()> {
    anyhow::bail!("ledger backfill, anchor, verify-anchors and project need a Unix system")
}

#[derive(clap::Args, Debug)]
struct EasyblockReachArgs {
    /// Easyblock trees. Earlier roots win a class name.
    #[arg(long)]
    easyblocks: Vec<PathBuf>,
    /// Framework trees, indexed the same way as easyblocks.
    #[arg(long)]
    framework: Vec<PathBuf>,
    /// Easyconfig files or trees.
    #[arg(long)]
    easyconfigs: Vec<PathBuf>,
    /// A changed Python file. Repeat for each file.
    #[arg(long)]
    file: Vec<PathBuf>,
    /// Commit range passed to `git diff --name-only`, for example `base..HEAD`.
    #[arg(long)]
    range: Option<String>,
    /// Pull request number. Fetched as `refs/pull/N/head`.
    #[arg(long)]
    pr: Option<u64>,
    /// Remote to fetch the pull request from.
    #[arg(long, default_value = "origin")]
    remote: String,
    /// Base branch for the pull request merge-base.
    #[arg(long, default_value = "develop")]
    base: String,
    /// Clone `git` reads. Defaults to the first `--easyblocks` path.
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Installed module names, one per line.
    #[arg(long)]
    installed: Option<PathBuf>,
    /// Also list modules that depend on a reached module.
    #[arg(long)]
    reverse: bool,
    /// RFC 3339 timestamp stored in the report. Defaults to now.
    #[arg(long)]
    generated_at: Option<String>,
    /// Directory for `reach.toml`, `reach.json`, and `reach.md`.
    #[arg(long, default_value = "easyblock-reach")]
    out_dir: PathBuf,
}

fn run_easyblock_reach(args: EasyblockReachArgs) -> Result<()> {
    let report = eb_stack::site_commands::run_easyblock_reach(
        &eb_stack::site_commands::EasyblockReachRequest {
            easyblocks: args.easyblocks,
            framework: args.framework,
            easyconfigs: args.easyconfigs,
            file: args.file,
            range: args.range,
            pr: args.pr,
            remote: args.remote,
            base: args.base,
            repo: args.repo,
            installed: args.installed,
            reverse: args.reverse,
            generated_at: args.generated_at,
            out_dir: args.out_dir,
        },
    )?;
    println!("{}", report.summary());
    Ok(())
}

fn run_pr_overlap(args: PrOverlapArgs) -> Result<()> {
    let report =
        match eb_stack::site_commands::run_pr_overlap(&eb_stack::site_commands::PrOverlapRequest {
            prs: args.prs,
            kind: match args.kind {
                OverlapKind::SoftwareLayer => eb_stack::site_commands::OverlapKind::SoftwareLayer,
                OverlapKind::Easyconfigs => eb_stack::site_commands::OverlapKind::Easyconfigs,
            },
            easyconfigs: args.easyconfigs,
            commit_trees: args.commit_trees,
            installed: args.installed,
            eessi_version: args.eessi_version,
            installed_label: args.installed_label,
            exclude_paths: args.exclude_paths,
            include_paths: args.include_paths,
            filter_deps: args.filter_deps,
            installed_modulerc: args.installed_modulerc,
            easyblocks: args.easyblocks,
            easyblocks_commits: args.easyblocks_commits,
            generated_at: args.generated_at,
            merge_order: args.merge_order,
            merged: args.merged,
            impact: args.impact,
            repo_url: args.repo_url,
            out_dir: args.out_dir,
            open_repo: args.open,
            base_ref: args.base_ref,
            bot_build_set: args.bot_build_set,
            arch_installed: args.arch_installed,
        }) {
            Ok(report) => report,
            Err(eb_stack::site_commands::PrOverlapError::InstalledRequired) => {
                eprint!("{INSTALLED_REQUIRED}");
                std::process::exit(2);
            }
            Err(eb_stack::site_commands::PrOverlapError::Failed(error)) => return Err(error),
        };
    println!("{}", report.summary());
    Ok(())
}

fn run_rebuild_set(args: RebuildSetArgs) -> Result<()> {
    let report =
        eb_stack::site_commands::run_rebuild_set(&eb_stack::site_commands::RebuildSetRequest {
            changed: args.changed,
            easystacks: args.easystacks,
            findings: args.findings,
            reachability: args.reachability,
            easyconfigs: args.easyconfigs,
            commit_trees: args.commit_trees,
            installed: args.installed,
            installed_label: args.installed_label,
            filter_deps: args.filter_deps,
            installed_modulerc: args.installed_modulerc,
            easyblocks: args.easyblocks,
            easyblocks_commits: args.easyblocks_commits,
            generated_at: args.generated_at,
            prefix: args.prefix,
            check_static: args.check_static,
            bindings: args.bindings,
            out_dir: args.out_dir,
        })?;
    println!("{}", report.summary());
    Ok(())
}

fn run_component_reach(args: ComponentReachArgs) -> Result<()> {
    let report = eb_stack::site_commands::run_component_reach(
        &eb_stack::site_commands::ComponentReachRequest {
            component: args.component,
            version: args.version,
            purl: args.purl,
            cve: args.cve,
            generation: args.generation,
            easyconfigs: args.easyconfigs,
            installed: args.installed,
            easystacks: args.easystacks,
            easystack_urls: args.easystack_urls,
            compat_layer: args.compat_layer,
            filter_deps: args.filter_deps,
            bindings: args.bindings,
            generated_at: args.generated_at,
            out_dir: args.out_dir,
            osv_cache: args.osv_cache,
        },
    )?;
    println!("{}", report.summary());
    Ok(())
}

fn run_package(command: PackageCommand) -> Result<()> {
    match command {
        PackageCommand::Inspect(args) => {
            let toolchain = resolve_toolchain(
                args.toolchain_name.as_deref(),
                args.toolchain_version.as_deref(),
                args.toolchain_spec.as_deref(),
                true,
            )?;
            let layers = load_package_layers(&args.package_configs)?;
            let format = parse_format(&args.format)?;
            let source = resolve_ingest_source(&args.source, format, &args.out_dir)?;
            let (plan, sbom) = inspect_new_package(&source, format, &toolchain, &layers)?;
            let written = write_package_bundle(
                &PackageBundle {
                    plan,
                    sbom,
                    locks: Vec::new(),
                    easyconfigs: Vec::new(),
                },
                &args.out_dir,
            )?;
            println!("manifest={}", written.manifest.display());
            println!("sbom={}", written.sbom.display());
            Ok(())
        }
        PackageCommand::Plan(args) => {
            let toolchain = resolve_toolchain(
                args.inspect.toolchain_name.as_deref(),
                args.inspect.toolchain_version.as_deref(),
                args.inspect.toolchain_spec.as_deref(),
                true,
            )?;
            let stack_policy = load_stack_policy(&args.stack_policy)?;
            let source_roots = load_package_source_roots(&args)?;
            let use_closure =
                !args.package_catalogs.is_empty() || !source_roots.source_roots.is_empty();
            let format = parse_format(&args.inspect.format)?;
            let source =
                resolve_ingest_source(&args.inspect.source, format, &args.inspect.out_dir)?;
            let request = NewPackageRequest {
                source,
                format,
                toolchain,
                source_checksums: args.source_checksums,
                package_layers: load_package_layers(&args.inspect.package_configs)?,
                package_index: load_package_index(args.package_index.as_deref())?,
                easyconfig_roots: args.easyconfigs,
                stack_policy,
            };
            let options = PackageEmitOptions {
                easyblock_skeleton_root: args.emit_easyblock.then(|| args.inspect.out_dir.clone()),
                ..Default::default()
            };
            if !use_closure {
                let bundle = plan_new_package_with(&request, &options)?;
                let written = write_package_bundle(&bundle, &args.inspect.out_dir)?;
                println!("manifest={}", written.manifest.display());
                println!("sbom={}", written.sbom.display());
                for path in written.locks {
                    println!("lock={}", path.display());
                }
                for path in written.easyconfigs {
                    println!("easyconfig={}", path.display());
                }
                for path in written.patches {
                    println!("patch={}", path.display());
                }
                for path in written.easyblocks {
                    println!("easyblock={}", path.display());
                }
                return Ok(());
            }

            let mut layers = Vec::with_capacity(args.package_catalogs.len());
            for path in &args.package_catalogs {
                layers.push(
                    PackageCatalogLayer::from_path(path)
                        .with_context(|| format!("load package catalog {}", path.display()))?,
                );
            }
            let catalog = resolve_package_catalog_layers(&layers)
                .context("resolve package-source catalog layers")?;
            let closure =
                plan_package_closure_with_options(&request, &catalog, &source_roots, &options)?;
            let written = write_package_closure(&closure, &args.inspect.out_dir)?;
            println!("closure_plan={}", written.closure_plan.display());
            println!("closure_sbom={}", written.closure_sbom.display());
            println!("build_order={}", written.build_order.display());
            println!("manifest={}", written.root.manifest.display());
            println!("sbom={}", written.root.sbom.display());
            for path in &written.root.locks {
                println!("lock={}", path.display());
            }
            for path in &written.root.easyconfigs {
                println!("easyconfig={}", path.display());
            }
            for path in &written.root.patches {
                println!("patch={}", path.display());
            }
            for path in &written.root.easyblocks {
                println!("easyblock={}", path.display());
            }
            for companion in &written.companions {
                println!("companion_manifest={}", companion.manifest.display());
                println!("companion_sbom={}", companion.sbom.display());
                for path in &companion.locks {
                    println!("companion_lock={}", path.display());
                }
                for path in &companion.easyconfigs {
                    println!("easyconfig={}", path.display());
                }
                for path in &companion.patches {
                    println!("companion_patch={}", path.display());
                }
                for path in &companion.easyblocks {
                    println!("easyblock={}", path.display());
                }
            }
            Ok(())
        }
        PackageCommand::Bump(args) => run_package_bump(args),
        PackageCommand::Latest(args) => run_package_latest(args),
    }
}

fn run_package_latest(args: PackageLatestArgs) -> Result<()> {
    let overrides = eb_stack::upstream::load_overrides(&args.overrides)?;
    let mut reports = Vec::new();
    for source in &args.sources {
        let ec = eb_stack::eb_parse::resolve_easyconfig_file(source)
            .with_context(|| format!("--source {}", source.display()))?;
        reports.push(eb_stack::upstream::latest(&ec, &overrides, &UreqClient)?);
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        for report in &reports {
            print!("{}", eb_stack::upstream::render_text(report));
        }
    }
    Ok(())
}

fn run_package_bump(args: PackageBumpArgs) -> Result<()> {
    let toolchain = resolve_toolchain(
        args.toolchain_name.as_deref(),
        args.toolchain_version.as_deref(),
        args.toolchain_spec.as_deref(),
        false,
    )?;
    // Usage is exit 2. A missing recipe is exit 1, so a bad `--dep` is
    // reported before the source file is read.
    let overrides = parse_dep_overrides(&args.dependencies)?;
    std::fs::metadata(&args.source)
        .with_context(|| format!("--source {}", args.source.display()))?;
    let stack_policy = if let Some(path) = args.stack_policy.as_deref() {
        load_stack_policy(path)?
    } else {
        unconstrained_stack_policy(&toolchain)
    };
    let options = PackageEmitOptions {
        easyblock_skeleton_root: args.emit_easyblock.then(|| args.out_dir.clone()),
        ..Default::default()
    };
    let version = if args.latest {
        let ec = eb_stack::eb_parse::resolve_easyconfig_file(&args.source)
            .with_context(|| format!("--source {}", args.source.display()))?;
        let overrides = eb_stack::upstream::load_overrides(&args.overrides)?;
        let report = eb_stack::upstream::latest(&ec, &overrides, &UreqClient)?;
        print!("{}", eb_stack::upstream::render_text(&report));
        eb_stack::upstream::bump_version(&report)?
    } else {
        args.version
    };
    let request = BumpPackageRequest {
        source: args.source,
        toolchain,
        version,
        source_checksum: args.source_checksum,
        easyconfig_roots: args.easyconfigs,
        hierarchy_fixture: args.hierarchy_fixture,
        overrides,
        stack_policy,
        strict_patches: args.strict_patches,
        package_layers: load_package_layers(&args.package_configs)?,
        foreign_sources: args.foreign_sources,
    };
    let decisions = eb_stack::source_fetch::BumpDecisions {
        drop_patches: parse_patch_drops(&args.drop_patches)?,
        latest_secondary: args.latest_secondary,
        overrides: if args.latest_secondary {
            eb_stack::upstream::load_overrides(&args.overrides)?
        } else {
            Default::default()
        },
    };
    let (bundle, fetched) = if args.no_companions {
        if args.fetch_checksums {
            eb_stack::source_fetch::plan_package_bump_fetching_with(
                &request,
                &options,
                &UreqClient,
                &decisions,
            )?
        } else {
            (plan_package_bump_with(&request, &options)?, Vec::new())
        }
    } else {
        let client: Option<&dyn eb_stack::registry::RegistryClient> =
            args.fetch_checksums.then_some(&UreqClient);
        let planned = eb_stack::bump_companion::plan_package_bump_with_companions_deciding(
            &request, &options, client, &decisions,
        )?;
        if !planned.companions.is_empty() {
            let written = eb_stack::bump_companion::write_companions(
                &planned.root,
                &planned.companions,
                &args.out_dir,
            )?;
            for path in &written.easyconfigs {
                println!("companion={}", path.display());
            }
            println!("companions={}", written.record.display());
            println!("build_order={}", written.build_order.display());
        }
        (planned.root, planned.fetched)
    };
    let written = write_package_bundle(&bundle, &args.out_dir)?;
    if !fetched.is_empty() {
        let path = args.out_dir.join("sources.fetch.json");
        std::fs::write(&path, serde_json::to_string_pretty(&fetched)?)
            .with_context(|| format!("write {}", path.display()))?;
        println!("fetch={}", path.display());
    }
    println!("manifest={}", written.manifest.display());
    println!("sbom={}", written.sbom.display());
    for path in written.locks {
        println!("lock={}", path.display());
    }
    for path in written.easyconfigs {
        println!("easyconfig={}", path.display());
    }
    for path in written.easyblocks {
        println!("easyblock={}", path.display());
    }
    Ok(())
}

/// `--drop-patch NAME=REASON` values, in order. Both sides must be present:
/// a drop without a reason records a decision nobody can review.
fn parse_patch_drops(values: &[String]) -> Result<Vec<(String, String)>> {
    values
        .iter()
        .map(|value| {
            let (name, reason) = value
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("--drop-patch {value}: expected NAME=REASON"))?;
            let (name, reason) = (name.trim(), reason.trim());
            if name.is_empty() || reason.is_empty() {
                anyhow::bail!("--drop-patch {value}: both NAME and REASON are required");
            }
            Ok((name.to_string(), reason.to_string()))
        })
        .collect()
}

/// Say which easyblock class the recipe resolves to and where it is defined.
///
/// The bundle's `easyblocks/` directory, found beside the `easyconfigs/` tree
/// the recipe sits in, is searched before the named roots, matching the
/// precedence `--include-easyblocks` has over the installed package.
fn check_easyblock_resolution(
    recipe: &std::path::Path,
    resolved: &eb_stack::eb_parse::ResolvedEasyconfig,
    explicit_roots: &[PathBuf],
) -> Result<()> {
    let derived = resolved.easyblock.is_none();
    let class = resolved
        .easyblock
        .clone()
        .unwrap_or_else(|| eb_stack::eb_easyblock::encode_class_name(&resolved.name));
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
    let index = eb_stack::eb_easyblock::index_easyblocks(&roots).map_err(anyhow::Error::msg)?;
    let found = index.get(&class);
    println!(
        "easyblock_resolution={}",
        serde_json::to_string_pretty(&serde_json::json!({
            "class": class,
            "derived_from_name": derived,
            "defined_in": found.map(|(path, _)| path.display().to_string()),
            "bases": found.map(|(_, class)| class.bases.clone()),
            "extra_options": found.map(|(_, class)| class.extra_options.clone()),
            "searched": roots.iter().map(|root| root.display().to_string()).collect::<Vec<_>>(),
        }))?
    );
    if found.is_none()
        && !explicit_roots.is_empty()
        && class.starts_with(eb_stack::eb_easyblock::EASYBLOCK_CLASS_PREFIX)
    {
        bail!(
            "No software-specific easyblock '{class}' found for {}: none of the easyblock roots defines it",
            resolved.name
        );
    }
    Ok(())
}

fn run_repro(command: ReproCommand) -> Result<()> {
    match command {
        ReproCommand::Summary {
            scores,
            ratchet,
            json,
        } => {
            let report =
                eb_stack::workflows::repro_summary(&eb_stack::workflows::ReproSummaryRequest {
                    scores,
                    ratchet,
                    json,
                })?;
            print!("{}", report.body);
            if !report.violations.is_empty() {
                for violation in &report.violations {
                    eprintln!("ratchet: {violation}");
                }
                bail!("{} ratchet violation(s)", report.violations.len());
            }
            if let Some(line) = &report.ratchet_line {
                print!("{line}");
            }
            Ok(())
        }
    }
}

fn run_recipe(command: RecipeCommand) -> Result<()> {
    match command {
        RecipeCommand::Easyblock { name, charmap } => {
            let report = eb_stack::workflows::recipe_easyblock(name.as_deref(), charmap)?;
            print!("{}", report.stdout);
            Ok(())
        }
        RecipeCommand::Templates {
            name,
            version,
            export,
        } => {
            let report =
                eb_stack::workflows::recipe_templates(name.as_deref(), version.as_deref(), export)?;
            print!("{}", report.stdout);
            Ok(())
        }
        RecipeCommand::Hierarchy { export } => {
            let report = eb_stack::workflows::recipe_hierarchy(export)?;
            print!("{}", report.stdout);
            Ok(())
        }
        RecipeCommand::Check {
            recipe,
            easyconfigs,
            easyblock_roots,
            require_configopts,
            metadata_only,
            verify_sources: check_sources,
            seeded_from,
            seeded_source_url,
            seeded_git,
            source_tree,
            strict,
        } => {
            let recipe_text = std::fs::read_to_string(&recipe)
                .with_context(|| format!("--recipe {}", recipe.display()))?;
            if let Some((line, column, message)) = eb_stack::python_syntax_error(&recipe_text) {
                bail!(
                    "{}:{line}:{column}: {message}; EasyBuild cannot parse this easyconfig, so fix the syntax before checking it",
                    recipe.display()
                );
            }
            let resolved = if strict {
                let (resolved, skipped) = eb_stack::resolve_easyconfig_file_reporting(&recipe)
                    .map_err(anyhow::Error::msg)?;
                for statement in &skipped {
                    println!("skipped {statement}");
                }
                if !skipped.is_empty() {
                    bail!(
                        "strict: {} statement(s) could not be parsed; \
                         the recipe still resolves without them",
                        skipped.len()
                    );
                }
                println!("strict: every statement parsed");
                resolved
            } else {
                resolve_easyconfig_file(&recipe).map_err(anyhow::Error::msg)?
            };
            if check_sources {
                let seed = seeded_from.map(|origin| eb_stack::SeededChecksum {
                    origin,
                    source_url: seeded_source_url,
                    git: seeded_git,
                    sha256: resolved.checksums.first().cloned(),
                });
                let mut findings = eb_stack::verify_sources(&resolved.source_urls, seed.as_ref());
                if let Some(tree) = source_tree.as_deref() {
                    let declared = eb_stack::declared_version(tree);
                    if let Some(found) = declared.as_ref() {
                        println!("declared_version={} from={}", found.value, found.source);
                    }
                    findings.extend(eb_stack::verify_declared_version(
                        &resolved.version,
                        declared.as_ref(),
                    ));
                }
                for url in &resolved.source_urls {
                    println!("source_class={} url={url}", eb_stack::classify_url(url));
                }
                for finding in &findings {
                    println!("{finding}");
                }
                let conflicts: Vec<&eb_stack::SourceFinding> = findings
                    .iter()
                    .filter(|f| f.level == eb_stack::FindingLevel::Error)
                    .collect();
                if !conflicts.is_empty() {
                    bail!(
                        "source verification failed: {}",
                        conflicts
                            .iter()
                            .map(|f| f.message.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    );
                }
            }
            let source_text = std::fs::read_to_string(&recipe)
                .with_context(|| format!("--recipe {}", recipe.display()))?;
            let required = require_configopts
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let gate = packaging_gate(&resolved, &required);
            let maintainer = check_maintainer_acceptability(&resolved, &source_text);
            println!(
                "maintainer_acceptability={}",
                serde_json::to_string_pretty(&maintainer)?
            );
            if !maintainer.ok_for_upstream() {
                let errors: Vec<_> = maintainer
                    .findings
                    .iter()
                    .filter(|f| f.is_error())
                    .map(|f| format!("{}: {}", f.code, f.message))
                    .collect();
                bail!(
                    "maintainer-acceptability failed (easybuild-easyconfigs #26435 class): {}",
                    errors.join("; ")
                );
            }
            check_easyblock_resolution(&recipe, &resolved, &easyblock_roots)?;
            if metadata_only {
                if let Err(errors) = gate {
                    bail!("packaging gate failed: {}", errors.join("; "));
                }
                println!("recipe metadata resolves");
                return Ok(());
            }
            let roots = easyconfigs
                .iter()
                .map(|path| {
                    if path.is_file()
                        && path.extension().and_then(|extension| extension.to_str()) == Some("eb")
                    {
                        path.parent()
                            .filter(|parent| !parent.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."))
                    } else {
                        path.as_path()
                    }
                })
                .collect::<Vec<_>>();
            let tree = parse_easyconfig_trees(&roots).map_err(|error| {
                let listed = easyconfigs
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::Error::msg(error).context(format!("--easyconfigs {listed}"))
            })?;
            // Needs the robot tree, so it runs here rather than with the
            // text-only maintainer gates above.
            let duplicates = check_duplicate_upstream(&resolved, &tree.candidates);
            if !duplicates.is_empty() {
                println!(
                    "duplicate_upstream={}",
                    serde_json::to_string_pretty(&duplicates)?
                );
            }
            let check = check_recipe_deps(&resolved, &tree.candidates);
            println!("{}", serde_json::to_string_pretty(&check)?);
            if let Some(dup) = duplicates.iter().find(|f| f.is_error()) {
                bail!("{}: {}", dup.code, dup.message);
            }
            if let Err(errors) = gate {
                bail!("packaging gate failed: {}", errors.join("; "));
            }
            if !check.ok() {
                bail!("recipe has {} unresolved dependencies", check.missing.len());
            }
            // A clean `missing` list earns the word "resolves" only when the
            // matches were filtered by a real toolchain hierarchy. Without one
            // they are name-and-version matches that can span generations, so
            // say that instead of claiming a resolve the evidence cannot carry.
            match &check.unverified_toolchain {
                Some(note) => println!("recipe dependencies found, toolchain unverified: {note}"),
                None => println!("recipe resolves"),
            }
            Ok(())
        }
        RecipeCommand::Lint { paths, base } => {
            if let Some(base) = base.as_deref() {
                std::fs::metadata(base).with_context(|| format!("--base {}", base.display()))?;
            }
            for path in &paths {
                std::fs::metadata(path).with_context(|| format!("recipe {}", path.display()))?;
            }
            let path_refs = paths.iter().map(PathBuf::as_path).collect::<Vec<_>>();
            let report = match base.as_deref() {
                Some(base) => lint_recipe_files_against(&path_refs, Some(base))?,
                None => lint_recipe_files(&path_refs)?,
            };
            let mut style = Vec::new();
            let mut maintainer_all = Vec::new();
            for file in &report.files {
                for finding in &file.findings {
                    let mut item = serde_json::json!({
                        "path": file.path.display().to_string(),
                        "line": finding.line,
                        "column": finding.column,
                        "code": finding.code,
                        "message": finding.message,
                        "severity": finding.severity,
                        "mechanical": finding.mechanical,
                    });
                    if !finding.origin.is_empty() {
                        item["origin"] = serde_json::json!(finding.origin);
                    }
                    if finding.info {
                        item["info"] = serde_json::json!(true);
                    }
                    if finding.in_review {
                        item["in_review"] = serde_json::json!(true);
                    }
                    style.push(item);
                }
                let text = std::fs::read_to_string(&file.path)
                    .with_context(|| format!("read {}", file.path.display()))?;
                let maintainer = check_maintainer_acceptability_text(&text);
                for f in maintainer.findings {
                    maintainer_all.push(serde_json::json!({
                        "path": file.path.display().to_string(),
                        "code": f.code,
                        "severity": f.severity,
                        "message": f.message,
                        "evidence": f.evidence,
                    }));
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "clean": report.clean(),
                    "error_free": report.error_free(),
                    "style": style,
                    "check_contrib": report.check_contrib,
                    "maintainer_acceptability": maintainer_all,
                }))?
            );
            let maintainer_errors = maintainer_all
                .iter()
                .filter(|v| v.get("severity").and_then(|s| s.as_str()) == Some("error"))
                .count();
            let style_errors = report
                .files
                .iter()
                .flat_map(|file| file.findings.iter())
                .filter(|finding| finding.severity == eb_stack::Severity::Error)
                .count();
            if style_errors > 0 || maintainer_errors > 0 {
                bail!(
                    "{style_errors} style errors ({} findings in total), {maintainer_errors} maintainer-acceptability errors",
                    style.len(),
                );
            }
            Ok(())
        }
        RecipeCommand::Review {
            paths,
            easyconfigs_repo,
            easyconfigs,
            json,
            strict,
        } => {
            for path in &paths {
                std::fs::metadata(path).with_context(|| format!("recipe {}", path.display()))?;
            }
            let roots = eb_stack::recipe_review::easyconfig_roots(
                easyconfigs_repo.as_deref(),
                &easyconfigs,
            )
            .map_err(usage)?;
            let report = eb_stack::recipe_review::review_recipes(&paths, &roots)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", eb_stack::recipe_review::render_text(&report));
            }
            if strict && report.gratuitous_total > 0 {
                bail!(
                    "{} gratuitous differences from the closest easyconfig",
                    report.gratuitous_total
                );
            }
            Ok(())
        }
        RecipeCommand::Format {
            paths,
            out,
            dry_run,
        } => {
            if out.is_some() && paths.len() != 1 {
                return Err(usage("--out requires exactly one recipe path"));
            }
            for (index, path) in paths.iter().enumerate() {
                std::fs::metadata(path).with_context(|| format!("recipe {}", path.display()))?;
                let destination = out.as_deref().filter(|_| index == 0);
                let result = if dry_run {
                    let text = std::fs::read_to_string(path)
                        .with_context(|| format!("recipe {}", path.display()))?;
                    format_style(&text)
                } else {
                    format_style_file(path, destination)?
                };
                println!(
                    "{}: rewritten={} remaining={}",
                    path.display(),
                    result.lines_rewritten,
                    result.remaining.len()
                );
                for finding in result.remaining {
                    println!(
                        "{}:{}:{}: {} {}",
                        path.display(),
                        finding.line,
                        finding.column,
                        finding.code,
                        finding.message
                    );
                }
            }
            Ok(())
        }
        RecipeCommand::ParityAudit {
            easyconfigs,
            recipes_file,
        } => {
            let tree = parse_easyconfig_trees(&[easyconfigs.as_path()])
                .map_err(|error| anyhow::Error::msg(error).context("--easyconfigs"))?;
            let canon_root =
                std::fs::canonicalize(&easyconfigs).unwrap_or_else(|_| easyconfigs.clone());
            let index = eb_stack::build_order::ParityTreeIndex::new(&tree.candidates);
            let mut by_canon = std::collections::HashMap::new();
            for candidate in &tree.candidates {
                let path = Path::new(&candidate.easyconfig_path);
                let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
                by_canon.insert(canon, candidate);
            }
            let targets: Vec<PathBuf> = match recipes_file {
                Some(file) => {
                    let body = std::fs::read_to_string(&file)
                        .with_context(|| format!("--recipes-file {}", file.display()))?;
                    body.lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(|line| {
                            let p = Path::new(line);
                            if p.is_absolute() {
                                p.to_path_buf()
                            } else {
                                canon_root.join(p)
                            }
                        })
                        .collect()
                }
                None => tree
                    .candidates
                    .iter()
                    .map(|c| PathBuf::from(&c.easyconfig_path))
                    .collect(),
            };
            let mut recipes = Vec::with_capacity(targets.len());
            for target in &targets {
                let canon_target = std::fs::canonicalize(target).unwrap_or_else(|_| target.clone());
                let rel = canon_target
                    .strip_prefix(&canon_root)
                    .unwrap_or(&canon_target)
                    .to_string_lossy()
                    .into_owned();
                let reporting = eb_stack::resolve_easyconfig_file_reporting(&canon_target);
                let (candidate_owned, skipped_statements) = match reporting {
                    Ok((ec, skipped)) => (Some(ec.to_candidate()), skipped),
                    Err(err) => {
                        recipes.push(serde_json::json!({
                            "rel": rel,
                            "ok": false,
                            "error": err.to_string(),
                            "dropped_exts": false,
                            "skipped_statements": [],
                        }));
                        continue;
                    }
                };
                let Some(candidate) = by_canon
                    .get(&canon_target)
                    .copied()
                    .or(candidate_owned.as_ref())
                else {
                    recipes.push(serde_json::json!({
                        "rel": rel,
                        "ok": false,
                        "error": "resolved candidate missing",
                        "dropped_exts": false,
                        "skipped_statements": [],
                    }));
                    continue;
                };
                let dropped_exts = skipped_statements.iter().any(|statement| {
                    statement.text.contains("exts_list") || statement.message.contains("exts_list")
                });
                let skipped_strings: Vec<String> =
                    skipped_statements.iter().map(ToString::to_string).collect();
                let mod_name = eb_stack::build_order::module_name(
                    &eb_stack::build_order::ModuleKey::of(candidate),
                );
                let deps = index.resolve_candidate_deps(candidate);
                recipes.push(serde_json::json!({
                    "rel": rel,
                    "ok": true,
                    "error": serde_json::Value::Null,
                    "name": candidate.name,
                    "version": candidate.version,
                    "versionprefix": candidate.versionprefix.as_deref().unwrap_or(""),
                    "versionsuffix": candidate.versionsuffix.as_deref().unwrap_or(""),
                    "toolchain": {
                        "name": candidate.toolchain.name,
                        "version": candidate.toolchain.version,
                    },
                    "module_name": mod_name,
                    "exts_count": candidate.exts_list.len(),
                    "dropped_exts": dropped_exts,
                    "skipped_statements": skipped_strings,
                    "deps": deps,
                }));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tree_candidates": tree.candidates.len(),
                    "tree_skipped_count": tree.skipped.len(),
                    "recipes": recipes,
                }))?
            );
            Ok(())
        }
    }
}

fn run_stack(command: StackCommand) -> Result<()> {
    match command {
        StackCommand::Solve(args) => {
            let SolveArgs {
                easyconfigs,
                policy,
                toolchain,
                mut roots,
                roots_from_build_list,
                baseline_easyconfigs,
                baseline_toolchain_version,
                baseline_easystacks,
                baseline_commits_from,
                filter_deps,
                baseline_also_toolchains,
                lock_out,
                sbom_out,
                build_list_out,
                build_list_excludes_baseline,
                jenkins_build_list_out,
                jenkins_flags_from,
                jenkins_gpu_systems,
                jenkins_roots_only,
                stack_diff_out,
                dot_out,
            } = *args;
            for path in &roots_from_build_list {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading build list {}", path.display()))?;
                for line in eb_stack::jenkins::parse_build_list(&text) {
                    match eb_stack::jenkins::package_name(&line.file) {
                        Some(name) if !roots.iter().any(|r| r == name) => roots.push(name.into()),
                        Some(_) => {}
                        None => eprintln!("{}: no package name in {}", path.display(), line.file),
                    }
                }
            }
            if toolchain.is_some() && roots.is_empty() {
                return Err(usage(
                    "--toolchain needs at least one --root or --roots-from-build-list",
                ));
            }
            // A policy is a file when there is one to reuse, and a pair of
            // flags when there is not. Writing JSON by hand to answer two
            // questions is a step nobody should need for the common case.
            let generated_policy = policy.is_none();
            let written_policy;
            let policy = match policy {
                Some(path) => {
                    std::fs::metadata(&path)
                        .with_context(|| format!("--stack-policy {}", path.display()))?;
                    path
                }
                None => {
                    let spec = toolchain.as_deref().ok_or_else(|| {
                        usage("--toolchain wants name/version, for example foss/2026.1")
                    })?;
                    let parsed = eb_stack::cli_parse::parse_toolchain_spec(spec, "--toolchain")?;
                    let name = parsed.name.as_str();
                    let version = parsed.version.as_str();
                    let policy = serde_json::json!({
                        "toolchain": {"name": name, "version": version},
                        "roots": roots,
                        "objective": "prefer_newer",
                    });
                    // One file per invocation. Two solves for the same
                    // toolchain must not read each other's roots, including a
                    // second solve in this process while the first still reads.
                    written_policy = eb_stack::workspace_fs::exclusive_temp_path(&format!(
                        "eb-stack-policy-{name}-{version}"
                    ))
                    .context("create generated stack policy")?;
                    std::fs::write(&written_policy, serde_json::to_vec_pretty(&policy)?)?;
                    written_policy
                }
            };
            let stacks = baseline_easystacks
                .iter()
                .map(PathBuf::as_path)
                .collect::<Vec<_>>();
            let also = baseline_also_toolchains
                .iter()
                .map(|t| {
                    t.split_once('/')
                        .map(|(name, version)| Toolchain {
                            name: name.into(),
                            version: version.into(),
                        })
                        .ok_or_else(|| {
                            usage(format!(
                                "--baseline-also-toolchain wants name/version, got {t}"
                            ))
                        })
                })
                .collect::<Result<Vec<_>>>()?;
            let baseline = if stacks.is_empty() {
                match baseline_easyconfigs
                    .as_deref()
                    .or_else(|| easyconfigs.first().map(PathBuf::as_path))
                {
                    Some(root) => eb_stack::BaselineSource::Tree {
                        root,
                        toolchain_version: baseline_toolchain_version.as_deref(),
                    },
                    None => eb_stack::BaselineSource::None,
                }
            } else {
                eb_stack::BaselineSource::Easystacks {
                    files: &stacks,
                    commits_repo: baseline_commits_from.as_deref(),
                    also_toolchains: &also,
                }
            };
            let jenkins_only = if jenkins_roots_only {
                let policy_roots: Vec<String> = match serde_json::from_slice::<serde_json::Value>(
                    &std::fs::read(&policy)
                        .with_context(|| format!("reading policy {}", policy.display()))?,
                )?
                .get("roots")
                .and_then(|r| r.as_array())
                {
                    Some(list) => list
                        .iter()
                        .filter_map(|r| r.as_str().map(str::to_string))
                        .collect(),
                    None => bail!("--jenkins-roots-only needs roots in {}", policy.display()),
                };
                Some(policy_roots)
            } else {
                None
            };
            let mut jenkins_previous = Vec::new();
            for path in &jenkins_flags_from {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading build list {}", path.display()))?;
                jenkins_previous.extend(eb_stack::jenkins::parse_build_list(&text));
            }
            let roots = easyconfigs.iter().map(PathBuf::as_path).collect::<Vec<_>>();
            let solved = eb_stack::solve_with_baseline_source(
                &roots,
                &policy,
                baseline,
                &lock_out,
                sbom_out.as_deref(),
                SolveExtraOut {
                    build_list_out: build_list_out.as_deref(),
                    stack_diff_out: stack_diff_out.as_deref(),
                    build_list_excludes_baseline,
                    filter_deps: &filter_deps,
                    jenkins_build_list_out: jenkins_build_list_out.as_deref(),
                    jenkins: eb_stack::jenkins::JenkinsOptions {
                        previous: jenkins_previous,
                        gpu_systems: jenkins_gpu_systems,
                        only: jenkins_only,
                    },
                },
            );
            if generated_policy {
                let _ = std::fs::remove_file(&policy);
            }
            let lock = solved.map_err(|error| {
                let head = error.to_string();
                if head.starts_with("IO ") || head.starts_with("parse ") {
                    let listed = easyconfigs
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    error.context(format!("--easyconfigs {listed}"))
                } else {
                    error
                }
            })?;
            if let Some(path) = &dot_out {
                eb_stack::write_solved_dependency_graph(&lock, &lock_out, path)
                    .map_err(|error| anyhow::anyhow!(error))?;
            }
            println!(
                "lock={} packages={}",
                lock_out.display(),
                lock.packages.len()
            );
            if let Some(path) = &dot_out {
                println!("dot={}", path.display());
            }
            Ok(())
        }
        StackCommand::Order {
            easyconfigs,
            roots,
            out,
            oldest,
            easystack_out,
            build_list_out,
            hashes_out,
            filter_deps,
            installed,
        } => {
            let report =
                eb_stack::workflows::stack_order(&eb_stack::workflows::StackOrderRequest {
                    easyconfigs,
                    roots,
                    out,
                    oldest,
                    easystack_out,
                    build_list_out,
                    hashes_out,
                    filter_deps,
                    installed,
                })?;
            print!("{}", report.stdout);
            Ok(())
        }
        StackCommand::Sections {
            list,
            from,
            unfiled,
            out,
        } => {
            let report =
                eb_stack::workflows::stack_sections(&eb_stack::workflows::StackSectionsRequest {
                    list,
                    from,
                    unfiled,
                    out,
                })?;
            print!("{}", report.stdout);
            Ok(())
        }
        StackCommand::Gap {
            site,
            older,
            installed,
            easyconfigs,
            generation,
            exclude_file,
            filter_deps,
            open_layer,
            open_easyconfigs,
            eessi_version,
            out_dir,
        } => {
            let run = eb_stack::site_commands::run_stack_gap(
                &eb_stack::site_commands::StackGapRequest {
                    site,
                    older,
                    installed,
                    easyconfigs,
                    generation,
                    exclude_file,
                    filter_deps,
                    open_layer,
                    open_easyconfigs,
                    eessi_version,
                    out_dir,
                },
            )?;
            println!("{}", run.summary());
            Ok(())
        }
        StackCommand::Provided {
            build_lists,
            installed,
            baseline_lock,
            allow,
            family_lock,
            licensed,
            licensed_file,
            ledger,
            require_route,
            generation,
            json,
            format,
            strict,
        } => {
            let report = eb_stack::provided::run_provided(&eb_stack::provided::ProvidedRequest {
                build_lists,
                installed,
                baseline_lock,
                allow,
                family_locks: family_lock,
                licensed,
                licensed_file,
                ledger,
                require_route,
                generation,
                json,
                format: format.to_lib(),
                strict,
            })?;
            print!("{}", report.stdout);
            if let Some(message) = report.failure() {
                bail!(message);
            }
            Ok(())
        }
        StackCommand::Buildenv {
            build_lists,
            installed,
            json,
            strict,
        } => {
            let report = eb_stack::buildenv::run_buildenv(&eb_stack::buildenv::BuildenvRequest {
                build_lists,
                installed,
                json,
                strict,
            })?;
            print!("{}", report.stdout);
            if let Some(message) = report.failure() {
                bail!(message);
            }
            Ok(())
        }
        StackCommand::Shadow {
            easyconfigs,
            base,
            json,
        } => {
            let report = eb_stack::shadow::run(&eb_stack::shadow::ShadowRequest {
                easyconfigs,
                base,
                json,
            })?;
            print!("{}", report.stdout);
            if let Some(message) = report.failure() {
                bail!(message);
            }
            Ok(())
        }
        StackCommand::Batch(args) => {
            let BatchArgs {
                mut roots,
                roots_file,
                easyconfigs,
                commit_trees,
                installed,
                installed_modulerc,
                open_prs,
                open_repo,
                eessi_version,
                easybuild_version,
                generation,
                filter_deps,
                allow_versions,
                size,
                arch,
                unsupported,
                known_failures,
                oom_profile,
                oom_resources,
                easyconfigs_repo,
                generated_at,
                out_dir,
            } = *args;
            if let Some(path) = roots_file {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("--roots-file {}", path.display()))?;
                roots.extend(
                    text.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .map(String::from),
                );
            }
            let command_line = std::env::args()
                .map(|a| eb_stack::target::shell_quote(&a))
                .collect::<Vec<_>>()
                .join(" ");
            let run = eb_stack::site_commands::run_stack_batch(
                &eb_stack::site_commands::StackBatchRequest {
                    roots,
                    easyconfigs,
                    commit_trees,
                    installed,
                    installed_modulerc,
                    open_prs,
                    open_repo,
                    eessi_version,
                    easybuild_version,
                    generation,
                    filter_deps,
                    allow_versions,
                    size,
                    easyconfigs_repo,
                    generated_at,
                    arches: arch,
                    unsupported,
                    known_failures,
                    oom_profile,
                    oom_resources,
                    command_line,
                    out_dir,
                },
            )?;
            println!("{}", run.summary());
            Ok(())
        }
        StackCommand::Capacity(args) => {
            let bytes = std::fs::read(&args.snapshot)
                .with_context(|| format!("--snapshot {}: not readable", args.snapshot.display()))?;
            let evaluated_at = args
                .generated_at
                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
            let request = eb_stack::planning_capacity::CapacityRequest {
                partition: args.partition,
                host_target: args.host_target,
                features: args.features.into_iter().collect(),
                cpus: args.cpus,
                memory_mib: args.memory_mib,
                gpus: args.gpus,
                gpu_type: args.gpu_type,
                exclusive_node: args.exclusive_node,
                max_slots_per_node: args.max_slots_per_node,
            };
            let report = eb_stack::planning_capacity::inspect(
                &bytes,
                &request,
                &evaluated_at,
                args.max_age_seconds,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        StackCommand::Shard(args) => {
            let ShardArgs {
                build_list,
                easyconfigs,
                commit_trees,
                pr_trees,
                commit_cache,
                easyconfigs_repo,
                materialize,
                build_robot_paths,
                installed,
                installed_modules_dirs,
                shards,
                weights,
                default_weight,
                filter_deps,
                generated_at,
                out_dir,
                inode_quota,
                inode_footprints,
                storage_policy,
                inode_margin,
                inode_line_overhead,
                lift_cpu_prerequisites,
            } = *args;
            let run = eb_stack::site_commands::run_stack_shard_sources_storage(
                &eb_stack::site_commands::StackShardRequest {
                    build_list,
                    easyconfigs,
                    commit_trees,
                    pr_trees,
                    commit_cache,
                    installed,
                    installed_modules_dirs,
                    shards,
                    weights,
                    default_weight,
                    filter_deps,
                    generated_at,
                    out_dir,
                    inode_quota,
                    inode_footprints,
                    inode_margin,
                    inode_line_overhead,
                    lift_cpu_prerequisites,
                },
                &eb_stack::site_commands::StackShardSources {
                    easyconfigs_repo,
                    materialize,
                    build_robot_paths,
                },
                storage_policy.as_deref(),
            )?;
            for warning in &run.warnings {
                eprintln!("warning: {warning}");
            }
            println!("{}", run.summary());
            Ok(())
        }
        StackCommand::Schedule(args) => {
            let nodes = args
                .cores
                .map(|cores| eb_stack::schedule_run::ScheduleNodes {
                    cores,
                    mem_mb: args.mem_mb,
                    profiles: args.profiles.clone(),
                });
            let report = eb_stack::schedule_run::run_stack_schedule_on(
                &args.plan_dir,
                args.workers,
                nodes.as_ref(),
            )?;
            if args.json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                println!("{}", report.summary());
            }
            Ok(())
        }
        StackCommand::Next(args) => {
            let report = match (&args.done, &args.failed) {
                (Some(task), _) => Some(eb_stack::schedule_run::Report::Done {
                    task: task.clone(),
                    seconds: args.seconds,
                }),
                (None, Some(task)) => {
                    Some(eb_stack::schedule_run::Report::Failed { task: task.clone() })
                }
                (None, None) => None,
            };
            let run =
                eb_stack::schedule_run::run_stack_next(&eb_stack::schedule_run::NextRequest {
                    plan_dir: args.plan_dir.clone(),
                    worker: args.worker.clone(),
                    workers: args.workers,
                    report,
                    retry: args.retry.clone(),
                    stop: args.stop,
                    lock_kind: eb_stack::inode_budget::LockKind::parse(&args.lock_kind)?,
                    lock_wait_s: args.lock_wait,
                    now: args.now.clone(),
                })?;
            if args.json {
                println!("{}", serde_json::to_string(&run)?);
            } else if let Some(line) = run.line() {
                println!("{line}");
            }
            eprintln!("{}", run.summary());
            let code = run.exit_code();
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        StackCommand::Fill(args) => {
            let mut ended: Vec<eb_stack::schedule_run::Ended> = Vec::new();
            for done in &args.done {
                let (task, seconds) = match done.rsplit_once('=') {
                    Some((task, seconds)) => match seconds.parse::<u64>() {
                        Ok(seconds) => (task, Some(seconds)),
                        Err(_) => (done.as_str(), None),
                    },
                    None => (done.as_str(), None),
                };
                ended.push(eb_stack::schedule_run::Ended {
                    task: task.to_string(),
                    built: true,
                    seconds,
                });
            }
            for failed in &args.failed {
                ended.push(eb_stack::schedule_run::Ended {
                    task: failed.clone(),
                    built: false,
                    seconds: None,
                });
            }
            let run =
                eb_stack::schedule_run::run_stack_fill(&eb_stack::schedule_run::FillRequest {
                    plan_dir: args.plan_dir.clone(),
                    worker: args.worker.clone(),
                    cores: args.cores,
                    mem_mb: args.mem_mb,
                    seconds_left: args.seconds_left,
                    profiles: args.profiles.clone(),
                    ended,
                    retry: args.retry.clone(),
                    stop: args.stop,
                    lease_s: args.lease,
                    lock_kind: eb_stack::inode_budget::LockKind::parse(&args.lock_kind)?,
                    lock_wait_s: args.lock_wait,
                    now: args.now.clone(),
                })?;
            if args.json {
                println!("{}", serde_json::to_string(&run)?);
            } else {
                for line in run.lines() {
                    println!("{line}");
                }
            }
            eprintln!("{}", run.summary());
            let code = run.exit_code();
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        StackCommand::Progress(args) => {
            let report = eb_stack::schedule_run::run_stack_progress(&args.plan_dir)?;
            if args.json {
                println!("{}", serde_json::to_string(&report)?);
            } else {
                for line in report.lines() {
                    println!("{line}");
                }
            }
            eprintln!("{}", report.summary());
            Ok(())
        }
        StackCommand::Footprints(args) => {
            let FootprintsArgs {
                ledger,
                table,
                generated_at,
                out,
            } = *args;
            let run = eb_stack::inode_budget::run_stack_footprints(
                &eb_stack::inode_budget::FootprintsRequest {
                    ledgers: ledger,
                    tables: table,
                    out,
                    generated_at,
                },
            )?;
            println!("{}", run.summary());
            Ok(())
        }
        StackCommand::Admit(args) => {
            let AdmitArgs {
                quota_json,
                quota_gpfs,
                quota_user,
                mmlsquota,
                quota_cmd,
                lock,
                lock_kind,
                lock_timeout_s,
                unknown_reserve,
                drop_stale,
                footprint,
                job,
                reservations,
                shared_reservations,
                margin,
                live_jobs,
                live_jobs_user,
                live_jobs_skip,
                squeue,
                live_jobs_cmd,
                ts,
            } = *args;
            // The value parsers refuse these flags; this covers any path
            // around them.
            if quota_cmd.is_some() {
                return Err(usage(REMOVED_QUOTA_CMD));
            }
            if live_jobs_cmd.is_some() {
                return Err(usage(REMOVED_LIVE_JOBS_CMD));
            }
            let quota_gpfs = match (quota_gpfs, quota_user, mmlsquota) {
                (Some(filesystem), Some(user), Some(mmlsquota)) => {
                    Some(eb_stack::inode_budget::GpfsQuotaSource {
                        filesystem,
                        user,
                        mmlsquota,
                    })
                }
                (None, None, None) => None,
                _ => {
                    return Err(usage(
                        "--quota-gpfs, --quota-user and --mmlsquota go together",
                    ))
                }
            };
            let live_jobs_squeue = match (live_jobs_user, squeue) {
                (Some(user), Some(squeue)) => Some(eb_stack::inode_budget::SqueueSource {
                    user,
                    skip: live_jobs_skip,
                    squeue,
                }),
                (None, None) if live_jobs_skip.is_empty() => None,
                _ => return Err(usage(
                    "--live-jobs-user and --squeue go together, and --live-jobs-skip needs them",
                )),
            };
            let lock_kind = eb_stack::inode_budget::LockKind::parse(&lock_kind)?;
            let report =
                eb_stack::inode_budget::run_stack_admit(&eb_stack::inode_budget::AdmitRequest {
                    quota_json,
                    quota_gpfs,
                    lock,
                    lock_kind,
                    lock_timeout_s,
                    unknown_reserve,
                    drop_stale,
                    footprint,
                    job,
                    reservations,
                    shared_reservations,
                    margin,
                    live_jobs,
                    live_jobs_squeue,
                    ts,
                })?;
            println!("{}", report.line);
            if !report.decision.admitted {
                std::process::exit(eb_stack::inode_budget::REFUSED_EXIT);
            }
            Ok(())
        }
        StackCommand::Arch {
            arch,
            easystack,
            easyconfigs,
            installed,
            additional_arch,
            unsupported,
            probe_sources,
            probe_retries,
            probe_timeout_s,
        } => {
            let report = eb_stack::arch_support::run_arch_check(
                &eb_stack::arch_support::ArchCheckRequest {
                    arches: arch,
                    easystacks: easystack,
                    easyconfigs,
                    installed,
                    additional: additional_arch,
                    unsupported,
                    source_probe: probe_sources.then(|| {
                        eb_stack::arch_support::SourceProbeRequest {
                            retries: probe_retries,
                            timeout: std::time::Duration::from_secs(probe_timeout_s),
                        }
                    }),
                },
            )?;
            print!("{}", report.stdout);
            if !report.parse_failed.is_empty() {
                bail!("{}", report.parse_failed.join("\n"));
            }
            if !report.unsupported.is_empty() {
                bail!("{}", report.unsupported.join("\n"));
            }
            if !report.flagged.is_empty() {
                bail!("{}", report.flagged.join("\n"));
            }
            if !report.source_findings.is_empty() {
                bail!("{}", report.source_findings.join("\n"));
            }
            Ok(())
        }
        StackCommand::Files {
            easystack,
            easyconfigs,
            commit_trees,
            easyconfigs_repo,
            sourcepath,
            path_map,
        } => {
            let report = eb_stack::file_presence::run_file_presence(
                &eb_stack::file_presence::FilePresenceRequest {
                    easystacks: easystack,
                    easyconfigs,
                    commit_trees,
                    easyconfigs_repo,
                    sourcepaths: sourcepath,
                    path_maps: path_map,
                },
            )?;
            print!("{}", report.stdout);
            if !report.missing.is_empty() {
                bail!(
                    "{}",
                    report
                        .missing
                        .iter()
                        .map(|missing| missing.message.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
            Ok(())
        }
        StackCommand::Generation {
            easystack,
            pr,
            eessi_version,
            deployed,
            allow_versions,
            generations,
        } => {
            let report = eb_stack::generation_lint::run_generation_lint(
                &eb_stack::generation_lint::GenerationLintRequest {
                    easystacks: easystack,
                    prs: pr,
                    eessi_version,
                    deployed,
                    allow_versions,
                    generations,
                },
            )?;
            print!("{}", report.stdout);
            if !report.findings.is_empty() {
                bail!(
                    "{}",
                    report
                        .findings
                        .iter()
                        .map(|f| f.message.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
            Ok(())
        }
        StackCommand::CudaCc {
            easystack,
            easyconfigs,
            target,
            cuda_table,
            accelerator_targets,
            easyblock_map,
        } => {
            let report = eb_stack::cuda_cc::run_cuda_cc_check(&eb_stack::cuda_cc::CudaCcRequest {
                easystacks: easystack,
                easyconfigs,
                targets: target,
                cuda_table,
                accelerator_targets,
                easyblock_map,
            })?;
            print!("{}", report.stdout);
            if !report.findings.is_empty() {
                bail!("{}", report.findings.join("\n"));
            }
            Ok(())
        }
        StackCommand::KnownFailures {
            arch,
            easystack,
            easyconfigs,
            installed,
            known_failures,
            eessi_version,
            easybuild_version,
            strict,
        } => {
            let report = eb_stack::arch_known_failures::run_known_failures(
                &eb_stack::arch_known_failures::KnownFailuresRequest {
                    arches: arch,
                    easystacks: easystack,
                    easyconfigs,
                    installed,
                    known_failures,
                    eessi_version,
                    easybuild_version,
                },
            )?;
            print!("{}", report.stdout);
            if strict {
                if let Some(error) = report.strict_error() {
                    bail!("{error}");
                }
            }
            Ok(())
        }
        StackCommand::Oom {
            arch,
            easystack,
            easyconfigs,
            installed,
            profile,
            resources,
            node,
            job_memory,
            hooks,
            parallel,
            max_parallel,
        } => {
            let report =
                eb_stack::oom_profile::run_oom_check(&eb_stack::oom_profile::OomCheckRequest {
                    arches: arch,
                    easystacks: easystack,
                    easyconfigs,
                    installed,
                    profile,
                    resources,
                    nodes: node,
                    job_memory,
                    hooks,
                    parallel,
                    max_parallel,
                })?;
            print!("{}", report.stdout);
            Ok(())
        }
        StackCommand::BotClassify { files, json } => {
            let report = eb_stack::bot_result::run_bot_classify(
                &eb_stack::bot_result::BotClassifyRequest { files },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "jobs": report.jobs,
                        "counts": report.counts(),
                    }))?
                );
            } else {
                print!("{}", report.stdout);
            }
            Ok(())
        }
        StackCommand::Easystack {
            lock,
            build_lists,
            out,
            options,
            route,
            exclude_site_only,
            licensed,
            licensed_file,
            eessi_version,
            easybuild_version,
            generation,
            repository,
            out_dir,
        } => {
            let report = match (eessi_version, easybuild_version, generation, out_dir) {
                (Some(eessi_version), Some(easybuild_version), Some(generation), Some(out_dir)) => {
                    eb_stack::workflows::stack_easystack_eessi(
                        &eb_stack::workflows::StackEasystackEessiRequest {
                            lock,
                            build_lists,
                            out_dir,
                            eessi_version,
                            easybuild_version,
                            generation,
                            repository,
                            options,
                            route,
                            exclude_site_only,
                            licensed,
                            licensed_file,
                        },
                    )?
                }
                _ => eb_stack::workflows::stack_easystack(
                    &eb_stack::workflows::StackEasystackRequest {
                        lock,
                        build_lists,
                        out,
                        options,
                        route,
                        exclude_site_only,
                        licensed,
                        licensed_file,
                    },
                )?,
            };
            print!("{}", report.stdout);
            Ok(())
        }
        StackCommand::FromCommit {
            easystacks,
            easyconfigs_repo,
            easyblocks_repo,
            easybuild_version,
            json,
            rewrite,
        } => {
            let report = eb_stack::from_commit::check(&eb_stack::from_commit::FromCommitRequest {
                easystacks,
                easyconfigs_repo,
                easyblocks_repo,
                easybuild_version,
                json,
                rewrite,
            })?;
            print!("{}", report.stdout);
            if report.released > 0 && !rewrite {
                bail!(
                    "{} from-commit pin(s) already in the EasyBuild release",
                    report.released
                );
            }
            Ok(())
        }
        StackCommand::Sbom {
            lock,
            out,
            backport_list,
            cve,
            osv_cache,
            reachability,
        } => {
            if backport_list.is_none()
                && (!cve.is_empty() || osv_cache.is_some() || reachability.is_some())
            {
                return Err(usage(
                    "--cve, --osv-cache, and --reachability need --backport-list",
                ));
            }
            if backport_list.is_some() && cve.is_empty() && osv_cache.is_none() {
                return Err(usage("--backport-list needs --cve or --osv-cache"));
            }
            let loaded: StackLock = load_lock_file(&lock)?;
            let (sbom, stats) = eb_stack::lock_to_cyclonedx_from_recipes(&loaded, &lock);
            write_json_pretty(&out, &sbom)?;
            println!(
                "sbom={} components={} recipes_read={} recipes_unreadable={} with_artifact_facts={}",
                out.display(),
                loaded.packages.len(),
                stats.recipes_read,
                stats.recipes_unreadable,
                stats.with_artifact_facts
            );
            if let Some(path) = &backport_list {
                let document =
                    eb_stack::backport::backport_list(&eb_stack::backport::BackportRequest {
                        lock: &loaded,
                        lock_path: &lock,
                        cves: &cve,
                        osv_cache: osv_cache.as_deref(),
                        reachability: reachability.as_deref(),
                    })?;
                eb_stack::backport::write_backport(path, &document)?;
                println!(
                    "backport={} recorded={} stack={} out={}",
                    document.listed,
                    document.recorded,
                    document.stack_modules,
                    path.display()
                );
            }
            Ok(())
        }
        StackCommand::Inventory(args) => run_stack_inventory(*args),
    }
}

fn run_stack_inventory(args: InventoryEmitArgs) -> Result<()> {
    use eb_stack::where_inventory::{
        self, find_eb_where_bin, parse_only_list, read_inventory_signing_key, run_zig_eb_where,
        scan_modules_dirs, sign_inventory, write_shard_inventory, ScanOptions, Scope,
    };
    use std::ffi::OsString;

    // A signing run stays in this process: the private key path is not
    // handed to another program.
    if !args.no_zig && args.key.is_none() {
        if let Some(bin) = find_eb_where_bin() {
            let mut zargs: Vec<OsString> = vec![
                OsString::from("emit"),
                OsString::from("--target"),
                OsString::from(&args.target),
                OsString::from("--shard"),
                OsString::from(&args.shard),
                OsString::from("--out-dir"),
                args.out_dir.as_os_str().to_os_string(),
            ];
            for dir in &args.modules_dirs {
                zargs.push(OsString::from("--modules-dir"));
                zargs.push(dir.as_os_str().to_os_string());
            }
            if let Some(scope) = &args.scope {
                zargs.push(OsString::from("--scope"));
                zargs.push(OsString::from(scope));
            }
            if let Some(tree) = &args.tree {
                zargs.push(OsString::from("--tree"));
                zargs.push(OsString::from(tree));
            }
            if let Some(only) = &args.only_list {
                zargs.push(OsString::from("--only-list"));
                zargs.push(only.as_os_str().to_os_string());
            }
            if let Some(ts) = &args.generated_at {
                zargs.push(OsString::from("--generated-at"));
                zargs.push(OsString::from(ts));
            }
            if let Some(prod) = &args.producer {
                zargs.push(OsString::from("--producer"));
                zargs.push(OsString::from(prod));
            }
            if args.json {
                zargs.push(OsString::from("--json"));
            }
            let (code, stdout, stderr) = run_zig_eb_where(&bin, &zargs)?;
            print!("{stdout}");
            eprint!("{stderr}");
            if code == 0 {
                return Ok(());
            }
            std::process::exit(code);
        }
    }

    let scope = match args.scope.as_deref() {
        Some("arch") => Some(Scope::Arch),
        Some("noarch") => Some(Scope::Noarch),
        Some(other) => {
            return Err(usage(format!(
                "--scope expects `arch` or `noarch`, got {other:?}"
            )));
        }
        None => None,
    };

    let only_filter = if let Some(path) = &args.only_list {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read --only-list {}", path.display()))?;
        Some(parse_only_list(&text))
    } else {
        None
    };

    let producer = args
        .producer
        .unwrap_or_else(|| format!("eb-stack/{}", env!("CARGO_PKG_VERSION")));
    let mut inv = scan_modules_dirs(
        &args.modules_dirs,
        &ScanOptions {
            target: args.target,
            shard: args.shard,
            scope,
            tree: args.tree,
            generated_at: args.generated_at,
            producer,
            only_filter,
        },
    )?;

    let signed = if let Some(key_path) = &args.key {
        let signing_key = read_inventory_signing_key(key_path, Some(&args.out_dir))?;
        sign_inventory(&mut inv, &signing_key)?;
        true
    } else {
        false
    };

    let written = write_shard_inventory(&args.out_dir, &inv)?;
    if args.json {
        let summary = serde_json::json!({
            "schema": where_inventory::SCHEMA_VERSION,
            "path": written.display().to_string(),
            "target": inv.target,
            "shard": inv.shard,
            "scope": inv.scope.as_str(),
            "modules": inv.modules.len(),
            "aliases": inv.aliases.len(),
            "signed": signed,
            "generated_at": inv.generated_at,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "wrote {} (target={} shard={} scope={} modules={} aliases={} signed={})",
            written.display(),
            inv.target,
            inv.shard,
            inv.scope.as_str(),
            inv.modules.len(),
            inv.aliases.len(),
            signed
        );
    }
    Ok(())
}

fn run_where(args: WhereArgs) -> Result<()> {
    use eb_stack::where_inventory::{
        find_eb_where_bin, format_query_human, format_query_tsv, load_inventory_dir,
        load_targets_map, query_where, require_signature_needs_key, require_verified_shards,
        resolve_public_key, run_zig_eb_where, summarize_targets, LoadOptions, QueryOptions,
        INVENTORY_DIR_ENV, INVENTORY_PUBKEY_ENV,
    };
    use std::ffi::OsString;

    let inventory_dir = args
        .inventory_dir
        .or_else(|| {
            std::env::var_os(INVENTORY_DIR_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| usage("missing --inventory-dir (or set EB_STACK_INVENTORY_DIR)"))?;

    let public_key = args.public_key.or_else(|| {
        std::env::var_os(INVENTORY_PUBKEY_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    if !args.verify && !args.list_targets && args.query.is_none() {
        return Err(usage(
            "missing module query (pass MODULE[/VERSION], --targets, or --verify)",
        ));
    }

    // Checked before the companion is asked, so both engines refuse it.
    if args.require_signature && public_key.is_none() {
        return Err(require_signature_needs_key());
    }

    // Verify signatures in this process, including queries with a pinned key.
    if !args.no_zig && !args.verify && public_key.is_none() {
        if let Some(bin) = find_eb_where_bin() {
            let mut zargs: Vec<OsString> = Vec::new();
            if args.list_targets {
                zargs.push(OsString::from("targets"));
            } else {
                zargs.push(OsString::from("query"));
                if let Some(q) = &args.query {
                    zargs.push(OsString::from(q));
                }
            }
            zargs.push(OsString::from("--inventory-dir"));
            zargs.push(inventory_dir.as_os_str().to_os_string());
            for t in &args.targets_filter {
                zargs.push(OsString::from("--target"));
                zargs.push(OsString::from(t));
            }
            if let Some(tm) = &args.targets_map {
                zargs.push(OsString::from("--targets-map"));
                zargs.push(tm.as_os_str().to_os_string());
            }
            if args.exact {
                zargs.push(OsString::from("--exact"));
            }
            if args.contains {
                zargs.push(OsString::from("--contains"));
            }
            if args.verbose {
                zargs.push(OsString::from("--verbose"));
            }
            if let Some(h) = args.max_age_hours {
                zargs.push(OsString::from("--max-age-hours"));
                zargs.push(OsString::from(h.to_string()));
            }
            if args.json {
                zargs.push(OsString::from("--json"));
            }
            if args.tsv {
                zargs.push(OsString::from("--tsv"));
            }
            let (code, stdout, stderr) = run_zig_eb_where(&bin, &zargs)?;
            print!("{stdout}");
            eprint!("{stderr}");
            if code == 0 {
                return Ok(());
            }
            std::process::exit(code);
        }
    }

    let trusted_key = resolve_public_key(public_key.as_deref())?;

    let shards = load_inventory_dir(
        &inventory_dir,
        &LoadOptions {
            trusted_key,
            require_signature: args.require_signature,
            targets_filter: args.targets_filter.clone(),
        },
    )?;

    if args.verify {
        require_verified_shards(&shards, &inventory_dir, &args.targets_filter)?;
        let total_modules: usize = shards.iter().map(|s| s.modules.len()).sum();
        let signed_shards = shards.iter().filter(|s| s.signature.is_some()).count();
        if args.json {
            let doc = serde_json::json!({
                "ok": true,
                "shards": shards.len(),
                "signed_shards": signed_shards,
                "total_modules": total_modules,
            });
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            println!(
                "ok: verified {} shard(s) ({} signed, {} module records)",
                shards.len(),
                signed_shards,
                total_modules
            );
        }
        return Ok(());
    }

    let tmap = load_targets_map(args.targets_map.as_deref(), &inventory_dir)?;

    if args.list_targets {
        let summaries = summarize_targets(&shards, &tmap);
        if args.json {
            let doc = serde_json::json!({ "targets": summaries });
            println!("{}", serde_json::to_string_pretty(&doc)?);
        } else {
            for s in &summaries {
                print!(
                    "{}  scope={} shards={} modules={} newest={}",
                    s.target,
                    s.scope.as_str(),
                    s.shards,
                    s.modules,
                    s.newest
                );
                if let Some(info) = tmap.iter().find(|t| t.name == s.target) {
                    if !info.label.is_empty() {
                        print!("  label=\"{}\"", info.label);
                    }
                    if !info.partitions.is_empty() {
                        print!("  partitions=[{}]", info.partitions.join(","));
                    }
                }
                println!();
            }
        }
        return Ok(());
    }

    let query = args.query.unwrap_or_default();
    let result = query_where(
        &inventory_dir,
        &shards,
        &tmap,
        &query,
        QueryOptions {
            exact: args.exact,
            contains: args.contains,
        },
        args.max_age_hours,
    );

    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else if args.tsv {
        print!("{}", format_query_tsv(&result));
    } else {
        print!("{}", format_query_human(&result, &tmap, args.verbose));
    }

    if result.matches.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

fn run_target(command: TargetCommand) -> Result<()> {
    match command {
        TargetCommand::List { configs } => {
            let targets = load_targets(&configs)?;
            println!("{}", serde_json::to_string_pretty(&targets)?);
            Ok(())
        }
        TargetCommand::Doctor { configs, target } => {
            let targets = load_targets(&configs)?;
            let target_config = targets
                .iter()
                .find(|candidate| candidate.name == target)
                .with_context(|| format!("--target {target} is not configured"))?;
            let report = doctor_target(target_config)?;
            let ok = report.ok();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "target": report.target,
                    "ok": ok,
                    "checks": report.checks,
                }))?
            );
            if !ok {
                bail!("target {target} doctor failed");
            }
            Ok(())
        }
    }
}

fn run_campaign(command: CampaignCommand) -> Result<()> {
    match command {
        CampaignCommand::Run {
            bundle,
            configs,
            target,
            state,
        } => {
            let targets = load_targets(&configs)?;
            let target_config = targets
                .into_iter()
                .find(|candidate| candidate.name == target)
                .with_context(|| format!("--target {target} is not configured"))?;
            let campaign = execute_campaign(&CampaignRequest {
                bundle,
                target: target_config,
                state_path: state,
            })?;
            println!("{}", serde_json::to_string_pretty(&campaign)?);
            if campaign.status == CampaignStatus::Failed {
                bail!("campaign build failed with typed findings in its state file");
            }
            Ok(())
        }
        CampaignCommand::Status { state } => {
            let value: serde_json::Value = load_json_file(&state)?;
            println!("{}", serde_json::to_string_pretty(&value)?);
            Ok(())
        }
        CampaignCommand::Finding { command } => {
            let state = match command {
                CampaignFindingCommand::Claim { state, id, owner } => {
                    claim_finding(&state, &id, &owner)?
                }
                CampaignFindingCommand::Resolve {
                    state,
                    id,
                    owner,
                    action,
                    evidence,
                    changes,
                } => resolve_finding(
                    &state,
                    &id,
                    &owner,
                    FindingResolution {
                        action,
                        evidence,
                        changes,
                    },
                )?,
            };
            println!("{}", serde_json::to_string_pretty(&state)?);
            Ok(())
        }
    }
}

/// Read a repository index, when one was given.
///
/// Absent, the map is empty and a dependency that states no version stays an
/// error rather than being installed at a version nobody chose.
fn load_package_index(
    path: Option<&std::path::Path>,
) -> Result<std::collections::BTreeMap<String, eb_stack::ecosystem::IndexEntry>> {
    let Some(path) = path else {
        return Ok(Default::default());
    };
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read package index {}", path.display()))?;
    Ok(eb_stack::parse_package_index(&text))
}

fn load_package_source_roots(args: &PackagePlanArgs) -> Result<PackageSourceRoots> {
    let mut roots = PackageSourceRoots {
        schema_version: 1,
        source_roots: Vec::new(),
    };
    // `--easyconfigs` is both the solve robot and a closure discovery root.
    // A dependency that exists there only at another generation is a hole the
    // closure planner fills with a companion bump, which is what
    // package_plan_reuses_robot_roots_for_cross_generation_bumps pins. Dropping
    // it turns that case into an unsatisfiable solve instead. Separating the
    // two roles is defensible, but it is a contract change: retire the test and
    // say so in the CLI reference in the same commit, or overlay planning
    // silently loses cross-generation companions.
    for path in &args.easyconfigs {
        roots.push(SourceRootKind::EasyBuild, path.clone());
    }
    for path in &args.package_sources {
        let layer = PackageSourceRoots::from_path(path)
            .with_context(|| format!("load package sources {}", path.display()))?;
        roots.extend_from(&layer);
    }
    for path in &args.easybuild_sources {
        roots.push(SourceRootKind::EasyBuild, path.clone());
    }
    for path in &args.conda_sources {
        roots.push(SourceRootKind::CondaForge, path.clone());
    }
    for path in &args.spack_sources {
        roots.push(SourceRootKind::Spack, path.clone());
    }
    for path in &args.cargo_sources {
        roots.push(SourceRootKind::Cargo, path.clone());
    }
    Ok(roots)
}

fn resolve_ingest_source(
    source: &Path,
    format: Option<ForeignFormat>,
    out_dir: &Path,
) -> Result<PathBuf> {
    if source.is_file() {
        return Ok(source.to_path_buf());
    }
    if !is_registry_name(source) {
        bail!(
            "--source {}: not a file or a registry name",
            source.display()
        );
    }
    let format = format.ok_or_else(|| {
        usage("--format pypi, cran, or cargo is required when --source is a registry name")
    })?;
    let name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            usage(format!(
                "--source {}: invalid registry name",
                source.display()
            ))
        })?;
    let ingest = materialize_registry_name(name, format, &UreqClient, &out_dir.join("ingest"))
        .with_context(|| format!("fetch {name} as {}", format.as_str()))?;
    Ok(ingest.dump)
}

fn parse_format(value: &str) -> Result<Option<ForeignFormat>> {
    eb_stack::cli_parse::parse_foreign_format(value, "--format").map_err(anyhow::Error::from)
}

fn load_package_layers(paths: &[PathBuf]) -> Result<Vec<PackageConfigLayer>> {
    paths
        .iter()
        .map(|path| {
            PackageConfigLayer::from_path(path)
                .with_context(|| format!("load package config {}", path.display()))
        })
        .collect()
}

fn load_stack_policy(path: &Path) -> Result<StackPolicy> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("--stack-policy {}", path.display()))?;
    if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
        serde_json::from_str(&text)
            .with_context(|| format!("parse stack policy JSON {}", path.display()))
    } else {
        toml::from_str(&text).with_context(|| format!("parse stack policy TOML {}", path.display()))
    }
}

fn unconstrained_stack_policy(toolchain: &Toolchain) -> StackPolicy {
    StackPolicy {
        schema_version: STACK_POLICY_SCHEMA_VERSION,
        name: "unconstrained".into(),
        toolchain: toolchain.clone(),
        pins: Vec::new(),
        exclusions: Vec::new(),
    }
}

fn load_targets(paths: &[PathBuf]) -> Result<Vec<BuildTarget>> {
    let layers = paths
        .iter()
        .map(|path| {
            TargetConfigLayer::from_path(path)
                .with_context(|| format!("load target config {}", path.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    let listed = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    resolve_target_layers(&layers)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("--config {listed}"))
}

fn parse_dep_overrides(values: &[String]) -> Result<HashMap<String, String>> {
    let mut dependencies = HashMap::new();
    for value in values {
        let Some((name, version)) = value.split_once('=') else {
            return Err(usage(format!("--dep expects NAME=VERSION, got {value:?}")));
        };
        if name.trim().is_empty() || version.trim().is_empty() {
            return Err(usage(format!(
                "--dep expects non-empty NAME=VERSION, got {value:?}"
            )));
        }
        dependencies.insert(name.trim().to_string(), version.trim().to_string());
    }
    Ok(dependencies)
}

/// Read a stack lock. The path is named once, as `--lock`.
fn load_lock_file(path: &Path) -> Result<StackLock> {
    eb_stack::workflows::read_lock(path)
}

fn resolve_toolchain(
    name: Option<&str>,
    version: Option<&str>,
    spec: Option<&str>,
    default_name: bool,
) -> Result<Toolchain> {
    // Clap rejects combining --toolchain with the split flags. Inspect and
    // plan default a missing name to foss. Bump does not, the same as MCP.
    let (name, version) = if spec.is_some() {
        (None, None)
    } else {
        (name, version)
    };
    eb_stack::cli_parse::resolve_toolchain(name, version, spec, default_name, "--toolchain")
        .map_err(anyhow::Error::from)
}
