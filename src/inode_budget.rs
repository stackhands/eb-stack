//! Plan builds around a scratch inode quota.
//!
//! A native EasyBuild job keeps its build tree on the scratch file system
//! while it runs. A regression-test-heavy code unpacks several hundred
//! thousand files; seven such jobs at once put a campaign over a quota of
//! three million inodes, and an admission check that only looks at the
//! free count at start time admits one job too many. This module gives the
//! planner and the controller one footprint model so the cap is decided
//! when the shards are planned, and the check at admission time counts
//! what the running jobs have reserved.
//!
//! Three pieces:
//!
//! - A footprint table, `footprints.json`: per software name, the peak
//!   build-tree inode count. [`derive`] takes the peak over ledger records
//!   whose `build.inodes_peak` names the count a build reached, a static
//!   table for packages the ledger has not seen, and the bundled classes ([`classes`]) for the
//!   rest. [`Footprints::of_module`] answers for a module or an easyconfig
//!   filename.
//! - A shard footprint, [`shard_footprint`]: a shard builds its modules one
//!   after another, so one build tree is on disk at a time, and the shard
//!   costs its largest module footprint plus [`DEFAULT_LINE_OVERHEAD`]
//!   inodes per line for the tarballs, the EasyBuild tmpdir, and the logs
//!   the line leaves on scratch until the job ends. [`max_concurrent`] is
//!   the most shards whose footprints fit under the quota minus a margin
//!   at once, taking the largest first.
//! - An admission decision, [`decide`]: the inodes the quota still allows,
//!   minus what the jobs that are still running have reserved, must cover
//!   this job's footprint and the margin. The reservation is a file per
//!   job under one directory; a reservation whose job the caller does not
//!   list as live is stale: ignored, and removed only on request.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Build-tree inodes assumed for a package no record, table, or class names.
pub const DEFAULT_FOOTPRINT: u64 = 60_000;

/// Inodes one build-list line keeps on scratch beside its build tree: the
/// source tarballs, the EasyBuild tmpdir, and the logs, until the job ends.
pub const DEFAULT_LINE_OVERHEAD: u64 = 1_000;

/// Inodes kept free under the quota by default.
pub const DEFAULT_MARGIN: u64 = 100_000;

/// The largest footprint a reservation may name: 10^12 inodes, far above the
/// inode limit of any file set a build campaign writes to. A reservation
/// above it is an error rather than a number to add, and `stack admit`
/// rejects such a `--footprint`.
pub const MAX_RESERVATION_FOOTPRINT: u64 = 1_000_000_000_000;

/// Seconds `stack admit` waits for `--lock` before it refuses the job.
pub const DEFAULT_LOCK_TIMEOUT_S: u64 = 300;

/// Exit status of `stack admit` when the job is refused.
pub const REFUSED_EXIT: i32 = 78;

/// The bundled footprint classes, `data/inode-footprint-classes.toml`: packages
/// no record or table names, by software name.
pub const BUNDLED_CLASSES: &str = include_str!("../data/inode-footprint-classes.toml");

#[derive(serde::Deserialize)]
struct ClassTable {
    classes: BTreeMap<String, u64>,
}

/// The bundled footprint classes as a map from software name to inodes.
///
/// # Errors
///
/// The bundled table is not valid TOML with a `[classes]` table of integers.
pub fn classes() -> anyhow::Result<BTreeMap<String, u64>> {
    use anyhow::Context as _;
    let table: ClassTable =
        toml::from_str(BUNDLED_CLASSES).context("bundled footprint classes are not valid TOML")?;
    Ok(table.classes)
}

/// Peak build-tree inodes per software name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Footprints {
    /// The footprint of a package `packages` does not name.
    pub default: u64,
    /// Footprint per software name.
    pub packages: BTreeMap<String, u64>,
}

impl Default for Footprints {
    fn default() -> Self {
        Self::builtin()
    }
}

impl Footprints {
    /// The bundled classes over [`DEFAULT_FOOTPRINT`].
    ///
    /// # Panics
    ///
    /// The bundled class table does not parse; a unit test keeps it valid.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            default: DEFAULT_FOOTPRINT,
            packages: classes().unwrap_or_else(|err| panic!("{err:#}")),
        }
    }

    /// The footprint of a software name.
    #[must_use]
    pub fn of_package(&self, name: &str) -> u64 {
        self.packages.get(name).copied().unwrap_or(self.default)
    }

    /// The footprint of a module `Name/VersionFull`, or of an easyconfig
    /// filename `Name-version-toolchain.eb` when the line was planned
    /// opaque. A filename matches the longest table name it starts with,
    /// followed by `-`, so `jupyter-server-2.20.0-GCCcore-15.2.0.eb` is `jupyter-server`.
    #[must_use]
    pub fn of_module(&self, module: &str) -> u64 {
        if let Some((name, _)) = module.split_once('/') {
            return self.of_package(name);
        }
        let file = module.strip_suffix(".eb").unwrap_or(module);
        self.packages
            .iter()
            .filter(|(name, _)| {
                file.strip_prefix(name.as_str())
                    .is_some_and(|rest| rest.starts_with('-'))
            })
            .max_by_key(|(name, _)| name.len())
            .map(|(_, inodes)| *inodes)
            .unwrap_or(self.default)
    }

    /// Read a `footprints.json`: the document `stack footprints` writes
    /// (`footprints` object and `default`), or a flat object of
    /// `name: inodes`, which a hand-kept file is.
    pub fn from_json(value: &Value) -> Result<Self> {
        let Value::Object(top) = value else {
            bail!("footprints is not a JSON object");
        };
        let default = match top.get("default") {
            None | Some(Value::Null) => DEFAULT_FOOTPRINT,
            Some(value) => value
                .as_u64()
                .ok_or_else(|| anyhow!("footprints default is not an integer"))?,
        };
        let (table, flat) = match top.get("footprints") {
            Some(Value::Object(table)) => (table, false),
            Some(_) => bail!("footprints is not a JSON object"),
            None => (top, true),
        };
        let mut packages = BTreeMap::new();
        for (name, inodes) in table {
            if flat && matches!(name.as_str(), "default" | "schema_version" | "generated_at") {
                continue;
            }
            let inodes = if let Value::Object(fields) = inodes {
                if fields
                    .keys()
                    .any(|key| key != "inodes" && key != "requires_real_disk")
                {
                    bail!("unsupported footprint metadata for {name}");
                }
                if fields
                    .get("requires_real_disk")
                    .is_some_and(|value| !value.is_boolean())
                {
                    bail!("requires_real_disk of {name} is not a boolean");
                }
                fields.get("inodes").and_then(Value::as_u64)
            } else {
                inodes.as_u64()
            }
            .ok_or_else(|| anyhow!("footprint of {name} is not an integer"))?;
            packages.insert(name.clone(), inodes);
        }
        Ok(Self { default, packages })
    }
}

/// The software name of a module `Name/VersionFull`.
#[must_use]
pub fn package_of_module(module: &str) -> &str {
    module.split('/').next().unwrap_or(module)
}

/// Where a package's footprint came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The peak `build.inodes_peak` over ledger records, with the module
    /// that reached it and the records counted.
    Ledger {
        /// The module whose record reached the peak.
        module: String,
        /// How many ledger records carried a peak for the package.
        records: usize,
    },
    /// A static table line.
    Table,
    /// Both; the larger won.
    LedgerAndTable {
        /// The module whose record reached the ledger peak.
        module: String,
        /// How many ledger records carried a peak for the package.
        records: usize,
    },
    /// A the bundled classes ([`classes`]) entry.
    Class,
}

impl Source {
    fn label(&self) -> &'static str {
        match self {
            Self::Ledger { .. } => "ledger",
            Self::Table => "table",
            Self::LedgerAndTable { .. } => "ledger+table",
            Self::Class => "class",
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Self::Ledger { module, records } | Self::LedgerAndTable { module, records } => json!({
                "from": self.label(),
                "module": module,
                "records": records,
            }),
            Self::Table | Self::Class => json!({"from": self.label()}),
        }
    }
}

/// `build.inodes_peak` of a record, when `build` is an object carrying an
/// integer of that name.
#[must_use]
pub fn inodes_peak(record: &Map<String, Value>) -> Option<u64> {
    record
        .get("build")
        .and_then(Value::as_object)
        .and_then(|build| build.get("inodes_peak"))
        .and_then(Value::as_u64)
}

/// Peak `build.inodes_peak` per software name over ledger records: the
/// peak, the module that reached it, and the records that carried a value.
#[must_use]
pub fn ledger_peaks(entries: &[crate::ledger::Entry]) -> BTreeMap<String, (u64, String, usize)> {
    let mut peaks: BTreeMap<String, (u64, String, usize)> = BTreeMap::new();
    for entry in entries {
        let Some(peak) = inodes_peak(&entry.record) else {
            continue;
        };
        let module = entry.module();
        let name = package_of_module(module).to_string();
        let slot = peaks.entry(name).or_insert((0, module.to_string(), 0));
        slot.2 += 1;
        if peak > slot.0 || slot.2 == 1 {
            slot.0 = peak;
            slot.1 = module.to_string();
        }
    }
    peaks
}

/// Parse a static footprint table: `Name<TAB>inodes` per line (a space
/// also separates), `#` comments and blank lines skipped. A later line for
/// the same name replaces an earlier one.
pub fn parse_table(text: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut out = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('\t')
            .or_else(|| line.split_once(char::is_whitespace))
            .ok_or_else(|| format!("line {}: want name<TAB>inodes, got {line}", i + 1))?;
        let inodes: u64 = value.trim().parse().map_err(|_| {
            format!(
                "line {}: {} is not a whole number of inodes",
                i + 1,
                value.trim()
            )
        })?;
        out.insert(name.trim().to_string(), inodes);
    }
    Ok(out)
}

/// Derive the footprint table: the ledger peak and the static table where
/// either names a package (the larger when both do), then the bundled classes ([`classes`]) for
/// the rest, over [`DEFAULT_FOOTPRINT`].
#[must_use]
pub fn derive(
    entries: &[crate::ledger::Entry],
    table: &BTreeMap<String, u64>,
) -> (Footprints, BTreeMap<String, Source>) {
    let peaks = ledger_peaks(entries);
    let mut footprints = Footprints::builtin();
    let mut sources: BTreeMap<String, Source> = footprints
        .packages
        .keys()
        .map(|name| (name.clone(), Source::Class))
        .collect();
    for (name, inodes) in table {
        footprints.packages.insert(name.clone(), *inodes);
        sources.insert(name.clone(), Source::Table);
    }
    for (name, (peak, module, records)) in peaks {
        let source = match table.get(&name) {
            Some(tabled) => {
                footprints.packages.insert(name.clone(), peak.max(*tabled));
                Source::LedgerAndTable { module, records }
            }
            None => {
                footprints.packages.insert(name.clone(), peak);
                Source::Ledger { module, records }
            }
        };
        sources.insert(name, source);
    }
    (footprints, sources)
}

/// Arguments for `stack footprints`.
pub struct FootprintsRequest {
    /// Ledger JSON Lines files.
    pub ledgers: Vec<PathBuf>,
    /// Static tables, `Name<TAB>inodes` per line; a later file wins a name.
    pub tables: Vec<PathBuf>,
    /// The `footprints.json` to write.
    pub out: PathBuf,
    /// RFC 3339 time written into the file; absent is now.
    pub generated_at: Option<String>,
}

/// What `stack footprints` wrote.
pub struct FootprintsRun {
    /// Packages in the table.
    pub packages: usize,
    /// Packages whose footprint a ledger record set.
    pub from_ledger: usize,
    /// Packages whose footprint a static table set.
    pub from_table: usize,
    /// Packages taken from the bundled classes ([`classes`]).
    pub from_class: usize,
    /// Ledger records that carried `build.inodes_peak`.
    pub records: usize,
}

impl FootprintsRun {
    /// One line for the CLI.
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "packages={} ledger={} table={} class={} records={}",
            self.packages, self.from_ledger, self.from_table, self.from_class, self.records
        )
    }
}

/// Read ledgers and tables and write `footprints.json`.
pub fn run_stack_footprints(args: &FootprintsRequest) -> Result<FootprintsRun> {
    let mut entries = Vec::new();
    for path in &args.ledgers {
        entries.extend(crate::ledger::read_log(path)?);
    }
    let mut table = BTreeMap::new();
    for path in &args.tables {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("--table {}: not readable", path.display()))?;
        let parsed = parse_table(&text).map_err(|error| {
            crate::cli_parse::usage(format!("--table {}: {error}", path.display()))
        })?;
        table.extend(parsed);
    }
    let stamp = crate::site_commands::generated_at(args.generated_at.clone(), true)?;
    let (footprints, sources) = derive(&entries, &table);
    let records = entries
        .iter()
        .filter(|entry| inodes_peak(&entry.record).is_some())
        .count();
    let count = |want: fn(&Source) -> bool| sources.values().filter(|s| want(s)).count();
    let document = json!({
        "schema_version": 1,
        "generated_at": stamp,
        "default": footprints.default,
        "ledgers": args.ledgers.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "tables": args.tables.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "footprints": footprints.packages,
        "sources": sources
            .iter()
            .map(|(name, source)| (name.clone(), source.to_json()))
            .collect::<Map<String, Value>>(),
    });
    crate::write_json_pretty(&args.out, &document)?;
    Ok(FootprintsRun {
        packages: footprints.packages.len(),
        from_ledger: count(|s| matches!(s, Source::Ledger { .. } | Source::LedgerAndTable { .. })),
        from_table: count(|s| matches!(s, Source::Table)),
        from_class: count(|s| matches!(s, Source::Class)),
        records,
    })
}

/// Read a `footprints.json`.
pub fn read_footprints(path: &Path) -> Result<Footprints> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("--inode-footprints {}: not readable", path.display()))?;
    parse_footprints(&text, path)
}

/// Parse captured footprint text, using the path only for diagnostics.
pub(crate) fn parse_footprints(text: &str, path: &Path) -> Result<Footprints> {
    Ok(parse_footprint_document(text, path)?.footprints)
}

/// Footprint estimates and storage hints captured from the same document.
pub(crate) struct FootprintDocument {
    pub footprints: Footprints,
    pub requires_real_disk: BTreeSet<String>,
}

/// Parse all planning metadata without reopening its diagnostic path.
pub(crate) fn parse_footprint_document(text: &str, path: &Path) -> Result<FootprintDocument> {
    let value: Value = serde_json::from_str(text)
        .with_context(|| format!("--inode-footprints {}: not JSON", path.display()))?;
    let footprints = Footprints::from_json(&value)
        .with_context(|| format!("--inode-footprints {}", path.display()))?;
    let table = value
        .get("footprints")
        .unwrap_or(&value)
        .as_object()
        .ok_or_else(|| {
            anyhow!(
                "--inode-footprints {}: footprint document is not an object",
                path.display()
            )
        })?;
    let requires_real_disk = table
        .iter()
        .filter(|(_, row)| row.get("requires_real_disk").and_then(Value::as_bool) == Some(true))
        .map(|(name, _)| name.clone())
        .collect();
    Ok(FootprintDocument {
        footprints,
        requires_real_disk,
    })
}

/// The inodes one shard holds on scratch while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardFootprint {
    /// `peak + overhead`.
    pub inodes: u64,
    /// The largest module footprint in the shard.
    pub peak: u64,
    /// The module with that footprint, when the shard builds anything.
    pub peak_module: Option<String>,
    /// The line overhead summed over the shard's lines.
    pub overhead: u64,
}

impl ShardFootprint {
    fn to_json(&self) -> Value {
        json!({
            "inodes": self.inodes,
            "peak": self.peak,
            "peak_module": self.peak_module,
            "overhead": self.overhead,
        })
    }
}

/// The footprint of a shard that builds `modules` over `lines` build-list
/// lines: the largest module footprint plus `line_overhead` per line.
/// Modules build one after another, so one build tree is on disk at a time.
#[must_use]
pub fn shard_footprint(
    modules: &[String],
    lines: usize,
    footprints: &Footprints,
    line_overhead: u64,
) -> ShardFootprint {
    let mut peak = 0;
    let mut peak_module = None;
    for module in modules {
        let inodes = footprints.of_module(module);
        if peak_module.is_none() || inodes > peak {
            peak = inodes;
            peak_module = Some(module.clone());
        }
    }
    let overhead = line_overhead.saturating_mul(lines as u64);
    ShardFootprint {
        inodes: peak.saturating_add(overhead),
        peak,
        peak_module,
        overhead,
    }
}

/// The most shards that fit under `budget` at once: the largest `k`
/// footprints sum to at most `budget`.
#[must_use]
pub fn max_concurrent(footprints: &[u64], budget: u64) -> usize {
    let mut sorted = footprints.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let mut sum = 0u64;
    let mut fit = 0;
    for inodes in sorted {
        sum = sum.saturating_add(inodes);
        if sum > budget {
            break;
        }
        fit += 1;
    }
    fit
}

/// The inode budget of a shard plan, for `plan.json`.
pub struct PlanBudget {
    /// `--inode-quota`, when given.
    pub quota: Option<u64>,
    /// `--inode-margin`.
    pub margin: u64,
    /// The footprints file, when given.
    pub footprints_file: Option<PathBuf>,
    /// Its SHA-256, when given.
    pub footprints_sha256: Option<String>,
    /// The footprint table in force.
    pub footprints: Footprints,
    /// `--inode-line-overhead`.
    pub line_overhead: u64,
}

impl PlanBudget {
    /// `quota - margin`, when a quota is given.
    #[must_use]
    pub fn budget(&self) -> Option<u64> {
        self.quota.map(|quota| quota.saturating_sub(self.margin))
    }

    /// The `inode_budget` object of `plan.json`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "quota": self.quota,
            "margin": self.margin,
            "budget": self.budget(),
            "footprints_file": self.footprints_file.as_ref().map(|p| p.display().to_string()),
            "footprints_sha256": self.footprints_sha256,
            "default_footprint": self.footprints.default,
            "line_overhead": self.line_overhead,
        })
    }

    /// The footprint of each shard, the prelude's, and the cap. The cap is
    /// the shard count when no quota is given. An error names a shard that
    /// does not fit under the budget on its own.
    pub fn apply(
        &self,
        shards: &[crate::shard::Shard],
        prelude: &[String],
        shard_name: impl Fn(usize) -> String,
    ) -> Result<(Vec<Value>, Value, usize)> {
        let parts: Vec<(Vec<String>, usize)> = shards
            .iter()
            .map(|shard| (shard.modules.clone(), shard.lines.len()))
            .collect();
        self.apply_parts(&parts, prelude, shard_name)
    }

    /// [`Self::apply`] over shards given as their modules and line counts,
    /// for a planner that has already moved lines between shards.
    ///
    /// # Errors
    ///
    /// A shard that does not fit under the quota minus the margin on its own.
    pub fn apply_parts(
        &self,
        shards: &[(Vec<String>, usize)],
        prelude: &[String],
        shard_name: impl Fn(usize) -> String,
    ) -> Result<(Vec<Value>, Value, usize)> {
        let footprints: Vec<ShardFootprint> = shards
            .iter()
            .map(|(modules, lines)| {
                shard_footprint(modules, *lines, &self.footprints, self.line_overhead)
            })
            .collect();
        let prelude_footprint = shard_footprint(
            prelude,
            usize::from(!prelude.is_empty()),
            &self.footprints,
            self.line_overhead,
        );
        let cap = match self.budget() {
            None => shards.len(),
            Some(budget) => {
                if let Some((s, big)) = footprints
                    .iter()
                    .enumerate()
                    .find(|(_, f)| f.inodes > budget)
                {
                    bail!(
                        "{} needs {} inodes ({} for {} plus {} line overhead); the quota {} minus the margin {} leaves {}; nothing written",
                        shard_name(s),
                        big.inodes,
                        big.peak,
                        big.peak_module.as_deref().unwrap_or("no module"),
                        big.overhead,
                        self.quota.unwrap_or(0),
                        self.margin,
                        budget
                    );
                }
                let sizes: Vec<u64> = footprints.iter().map(|f| f.inodes).collect();
                max_concurrent(&sizes, budget)
            }
        };
        Ok((
            footprints.iter().map(ShardFootprint::to_json).collect(),
            prelude_footprint.to_json(),
            cap,
        ))
    }
}

/// What the quota file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quota {
    /// Inodes the quota still allows.
    pub available: u64,
    /// `inodes_used`, when given.
    pub used: Option<u64>,
    /// `inodes_soft`, when given.
    pub soft: Option<u64>,
    /// `inodes_hard`, when given.
    pub hard: Option<u64>,
    /// `inodes_grace`, when given: GPFS's grace column, `none` below the soft
    /// limit, a remaining time while the grace period runs, `expired` after.
    pub grace: Option<String>,
}

/// Read a quota document: `inodes_available`, or the limit that governs
/// minus `inodes_used`. Which limit governs follows GPFS: below the soft
/// limit (`inodes_grace` absent or `none`) the soft limit is the one to stay
/// under; above it with the grace period running (`inodes_grace` such as
/// `6 days`) writes are allowed up to the hard limit, so `inodes_hard` governs;
/// once the grace has `expired` the soft limit is enforced and nothing is
/// available. `inodes_hard` and `inodes_grace` are carried through.
pub fn parse_quota(value: &Value) -> Result<Quota> {
    let Value::Object(top) = value else {
        bail!("quota is not a JSON object");
    };
    let field = |name: &str| -> Result<Option<u64>> {
        match top.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .map(Some)
                .ok_or_else(|| anyhow!("quota {name} is not a whole number")),
        }
    };
    let used = field("inodes_used")?;
    let soft = field("inodes_soft")?;
    let hard = field("inodes_hard")?;
    let grace = match top.get("inodes_grace") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.trim().to_string()),
        Some(_) => bail!("quota inodes_grace is not a string"),
    };
    let grace_running = grace
        .as_deref()
        .is_some_and(|g| !g.is_empty() && g != "none" && g != "expired");
    let available = match (field("inodes_available")?, soft, hard, used) {
        (Some(available), _, _, _) => available,
        (None, _, Some(hard), Some(used)) if grace_running => hard.saturating_sub(used),
        (None, Some(soft), _, Some(used)) => soft.saturating_sub(used),
        _ => bail!("quota needs inodes_available, or inodes_soft and inodes_used"),
    };
    Ok(Quota {
        available,
        used,
        soft,
        hard,
        grace,
    })
}

/// One job's reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    /// The job id.
    pub job: String,
    /// Inodes reserved.
    pub footprint: u64,
    /// When it was written, RFC 3339.
    pub ts: String,
}

/// A job id is a file name: non-empty, no `/`, not `.` or `..`, and only
/// letters, digits, `.`, `_`, and `-`.
pub fn check_job(job: &str) -> Result<()> {
    if job.is_empty() || job == "." || job == ".." || job.starts_with('.') {
        bail!("--job {job:?} is not a job id");
    }
    if !job
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!("--job {job:?} may hold only letters, digits, '.', '_' and '-'");
    }
    Ok(())
}

/// A forecast describes setup; a waiting candidate performs no build writes.
/// Missing lifecycle metadata denotes an admitted legacy writer.
fn reservation_phase(value: &Value) -> Result<&str> {
    match value.get("phase") {
        None => Ok("admitted"),
        Some(Value::String(phase))
            if matches!(phase.as_str(), "forecast" | "waiting" | "admitted") =>
        {
            Ok(phase)
        }
        _ => bail!("reservation phase must be forecast, waiting, or admitted"),
    }
}

/// The largest reservation file read: a reservation is a few short fields.
const MAX_RESERVATION_BYTES: u64 = 1 << 20;

/// Read one reservation file as JSON. The file is opened without following
/// a symbolic link at its name and must be a regular file, so a link or a
/// FIFO planted in the directory is an error rather than a read of another
/// file or a stalled admission.
fn read_reservation_value(path: &Path) -> Result<Value> {
    let named = std::fs::symlink_metadata(path)
        .with_context(|| format!("read reservation {}", path.display()))?;
    if named.file_type().is_symlink() {
        bail!("reservation {} is a symbolic link", path.display());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW covers a link swapped in after the check above;
        // O_NONBLOCK keeps a FIFO of that name from blocking the open.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("read reservation {}", path.display()))?;
    let info = file
        .metadata()
        .with_context(|| format!("read reservation {}", path.display()))?;
    if !info.is_file() {
        bail!("reservation {} is not a regular file", path.display());
    }
    if info.len() > MAX_RESERVATION_BYTES {
        bail!(
            "reservation {} is {} bytes, more than a reservation holds",
            path.display(),
            info.len()
        );
    }
    let mut text = String::new();
    std::io::Read::read_to_string(&mut file, &mut text)
        .with_context(|| format!("read reservation {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("reservation {} is not JSON", path.display()))
}

/// Write one reservation file: pretty JSON in a new file renamed over
/// `path`, so a reader sees the earlier reservation or this one, and a
/// symbolic link at `path` is refused rather than written through.
fn write_reservation(path: &Path, value: &Value) -> Result<()> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    crate::ledger::replace_file(path, text.as_bytes())
        .with_context(|| format!("write reservation {}", path.display()))
}

/// Refuse a reservations directory that another account can write to. A
/// reservation decides admission, so an account that can add, replace, or
/// remove one decides it too. The directory must belong to the effective
/// user and be writable by no one else, unless `shared` says several
/// accounts keep their reservations in it. A missing directory passes: the
/// command creates it.
#[cfg(unix)]
fn check_reservations_dir(dir: &Path, shared: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let info = match std::fs::metadata(dir) {
        Ok(info) => info,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("--reservations {}", dir.display()))
        }
    };
    if !info.is_dir() {
        bail!("--reservations {} is not a directory", dir.display());
    }
    if shared {
        return Ok(());
    }
    // SAFETY: `geteuid` takes no argument, cannot fail, and touches no memory.
    let user = unsafe { libc::geteuid() };
    if info.uid() != user {
        bail!(
            "--reservations {} belongs to uid {}, not to this account (uid {user}); \
             --shared-reservations accepts a directory several accounts share",
            dir.display(),
            info.uid()
        );
    }
    if info.mode() & 0o022 != 0 {
        bail!(
            "--reservations {} is writable by its group or by others (mode {:o}); \
             remove that permission, or pass --shared-reservations when several accounts share it",
            dir.display(),
            info.mode() & 0o7777
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_reservations_dir(_dir: &Path, _shared: bool) -> Result<()> {
    Ok(())
}

/// Create the reservations directory, for this account alone to write.
fn create_reservations_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o755);
    }
    builder
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))
}

/// Read every `*.json` reservation under `dir`. A missing directory is no
/// reservations. A file that is not a reservation, or names a footprint
/// above [`MAX_RESERVATION_FOOTPRINT`], is an error, because a reservation
/// that cannot be read hides inodes; so is a symbolic link or any other
/// entry that is not a regular file.
pub fn read_reservations(dir: &Path) -> Result<Vec<Reservation>> {
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(error) => return Err(error).with_context(|| format!("read {}", dir.display())),
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let value = read_reservation_value(&path)?;
        reservation_phase(&value)?;
        let job = value
            .get("job")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("reservation {} has no job", path.display()))?;
        let footprint = value
            .get("footprint")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("reservation {} has no footprint", path.display()))?;
        if footprint > MAX_RESERVATION_FOOTPRINT {
            bail!(
                "reservation {} names a footprint of {footprint} inodes, above the limit of {MAX_RESERVATION_FOOTPRINT}",
                path.display()
            );
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if stem != job {
            bail!("reservation {} names job {job}, not {stem}", path.display());
        }
        out.push(Reservation {
            job: job.to_string(),
            footprint,
            ts: value
                .get("ts")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        });
    }
    out.sort_by(|a, b| a.job.cmp(&b.job));
    Ok(out)
}

/// The admission decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Whether the job may start.
    pub admitted: bool,
    /// Inodes the quota still allows.
    pub available: u64,
    /// Inodes the live jobs have reserved, this job's own left out.
    pub reserved: u64,
    /// This job's footprint.
    pub footprint: u64,
    /// The margin kept free.
    pub margin: u64,
    /// `available - reserved - footprint - margin`; negative when refused.
    pub headroom: i64,
    /// Reservations counted, by job.
    pub counted: Vec<Reservation>,
    /// Reservations of jobs not in the live list: stale, not counted.
    pub stale: Vec<Reservation>,
    /// Live jobs with no reservation, this job left out.
    pub unknown: Vec<String>,
    /// Inodes counted for the unknown jobs.
    pub unknown_reserved: u64,
}

/// Decide admission. `live` is the jobs still running, as the caller's
/// scheduler lists them; absent, every reservation but this job's own is
/// counted and none is stale. A live job with no reservation is an unknown
/// writer and counts `unknown_reserve` inodes. This job's own earlier
/// reservation is never counted, so a job that asks again is judged on the
/// others alone.
#[must_use]
pub fn decide(
    available: u64,
    reservations: &[Reservation],
    job: &str,
    live: Option<&[String]>,
    footprint: u64,
    margin: u64,
    unknown_reserve: u64,
) -> Decision {
    decide_with_waiting(
        available,
        (reservations, &BTreeSet::new()),
        job,
        live,
        footprint,
        margin,
        unknown_reserve,
    )
}

fn decide_with_waiting(
    available: u64,
    (reservations, waiting): (&[Reservation], &BTreeSet<String>),
    job: &str,
    live: Option<&[String]>,
    footprint: u64,
    margin: u64,
    unknown_reserve: u64,
) -> Decision {
    let mut counted = Vec::new();
    let mut stale = Vec::new();
    for reservation in reservations {
        if reservation.job == job {
            continue;
        }
        match live {
            Some(live) if !live.iter().any(|id| id == &reservation.job) => {
                stale.push(reservation.clone());
            }
            _ if waiting.contains(&reservation.job) => {}
            _ => counted.push(reservation.clone()),
        }
    }
    let unknown: Vec<String> = live
        .map(|live| {
            live.iter()
                .filter(|id| id.as_str() != job && !reservations.iter().any(|r| &r.job == *id))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let unknown_reserved = unknown_reserve.saturating_mul(unknown.len() as u64);
    // The sum saturates: a wrapped total would read as no reservations.
    let reserved = counted
        .iter()
        .fold(0u64, |sum, r| sum.saturating_add(r.footprint))
        .saturating_add(unknown_reserved);
    let headroom =
        i128::from(available) - i128::from(reserved) - i128::from(footprint) - i128::from(margin);
    let headroom =
        i64::try_from(headroom).unwrap_or(if headroom < 0 { i64::MIN } else { i64::MAX });
    Decision {
        admitted: headroom >= 0,
        available,
        reserved,
        footprint,
        margin,
        headroom,
        counted,
        stale,
        unknown,
        unknown_reserved,
    }
}

/// Which kind of lock `--lock` takes. The two are separate namespaces on
/// Linux: a controller that holds a POSIX record lock (`fcntl`, `lockf`)
/// on the file is not excluded by a `flock`, and the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockKind {
    /// BSD `flock`: shared by processes and threads holding the file.
    #[default]
    Flock,
    /// POSIX record lock over the whole file (`fcntl` `F_SETLKW`), the lock
    /// Python's `fcntl.lockf` takes; held per process.
    Posix,
}

impl LockKind {
    /// The name on the command line and in the JSON line.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Flock => "flock",
            Self::Posix => "posix",
        }
    }

    /// Parse the command-line name.
    ///
    /// # Errors
    ///
    /// A name that is neither `flock` nor `posix`.
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "flock" => Ok(Self::Flock),
            "posix" => Ok(Self::Posix),
            other => Err(crate::cli_parse::usage(format!(
                "lock kind {other:?} is neither flock nor posix"
            ))),
        }
    }
}

/// Take a POSIX write lock over the whole file. With `wait` the call blocks
/// until the holder releases it; without, a held lock is `Ok(false)`.
#[cfg(unix)]
fn posix_record_lock(file: &std::fs::File, wait: bool) -> Result<bool> {
    use std::os::unix::io::AsRawFd;
    let command = if wait { libc::F_SETLKW } else { libc::F_SETLK };
    // SAFETY: `libc::flock` is plain old data, so the zeroed value is a valid
    // start; the descriptor is open for the lifetime of `file`, and `fcntl`
    // reads the struct through a valid pointer for the duration of the call.
    let rc = unsafe {
        let mut lock: libc::flock = std::mem::zeroed();
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        lock.l_start = 0;
        lock.l_len = 0;
        libc::fcntl(file.as_raw_fd(), command, &raw const lock)
    };
    if rc == -1 {
        let error = std::io::Error::last_os_error();
        let held = matches!(
            error.raw_os_error(),
            Some(libc::EACCES) | Some(libc::EAGAIN)
        );
        if !wait && held {
            return Ok(false);
        }
        return Err(error).context("fcntl record lock");
    }
    Ok(true)
}

#[cfg(not(unix))]
fn posix_record_lock(_file: &std::fs::File, _wait: bool) -> Result<bool> {
    bail!("POSIX record locks need a Unix platform")
}

/// Take the lock when no one holds it: `Ok(false)` when another holder has it.
fn try_lock(file: &std::fs::File, kind: LockKind) -> Result<bool> {
    match kind {
        LockKind::Flock => match fs2::FileExt::try_lock_exclusive(file) {
            Ok(()) => Ok(true),
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
            {
                Ok(false)
            }
            Err(error) => Err(error).context("flock"),
        },
        LockKind::Posix => posix_record_lock(file, false),
    }
}

/// Take the lock, waiting at most `timeout_s` seconds for another holder;
/// 0 waits without limit. `Ok(false)` is a wait that ran out: any process
/// that can open the lock file can hold the lock, so an unbounded wait lets
/// one such process stall every admission.
pub(crate) fn wait_for_lock(file: &std::fs::File, kind: LockKind, timeout_s: u64) -> Result<bool> {
    use std::time::{Duration, Instant};
    if timeout_s == 0 {
        return match kind {
            LockKind::Flock => {
                fs2::FileExt::lock_exclusive(file).context("flock")?;
                Ok(true)
            }
            LockKind::Posix => posix_record_lock(file, true),
        };
    }
    let start = Instant::now();
    let limit = Duration::from_secs(timeout_s);
    let mut pause = Duration::from_millis(10);
    loop {
        if try_lock(file, kind)? {
            return Ok(true);
        }
        let waited = start.elapsed();
        if waited >= limit {
            return Ok(false);
        }
        std::thread::sleep(pause.min(limit - waited));
        pause = (pause * 2).min(Duration::from_millis(250));
    }
}

/// Open the lock file, creating it for this account alone (for its group
/// too when `shared`). A symbolic link at the name is not followed, and the
/// file must be a regular file. Unless `shared`, it must belong to the
/// effective user, and permissions an earlier run left for its group or
/// for others are removed: an account that can open the file can hold the
/// lock.
fn open_lock(path: &Path, shared: bool) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(if shared { 0o660 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = shared;
    #[cfg(all(unix, not(target_os = "linux")))]
    if let Ok(info) = std::fs::symlink_metadata(path) {
        if !info.file_type().is_file() {
            bail!("{} is not a regular file", path.display());
        }
    }
    #[cfg(target_os = "linux")]
    let file = {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let mut attempt = 0u8;
        loop {
            let mut probe = std::fs::OpenOptions::new();
            probe
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC);
            match probe.open(path) {
                Ok(held) => {
                    let info = held.metadata().with_context(|| {
                        format!(
                            "open --lock {} (a symbolic link is not followed)",
                            path.display()
                        )
                    })?;
                    if !info.is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("--lock {} is not a regular file", path.display()),
                        ))
                        .with_context(|| {
                            format!(
                                "open --lock {} (a symbolic link is not followed)",
                                path.display()
                            )
                        });
                    }
                    let mut reopen = std::fs::OpenOptions::new();
                    reopen.read(true).write(true);
                    reopen.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
                    break reopen
                        .open(format!("/proc/self/fd/{}", held.as_raw_fd()))
                        .with_context(|| {
                            format!(
                                "open --lock {} (a symbolic link is not followed)",
                                path.display()
                            )
                        })?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound && attempt < 2 => {
                    options.create_new(true);
                    match options.open(path) {
                        Ok(file) => break file,
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            attempt += 1;
                        }
                        Err(error) => {
                            return Err(error).with_context(|| {
                                format!(
                                    "open --lock {} (a symbolic link is not followed)",
                                    path.display()
                                )
                            });
                        }
                    }
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "open --lock {} (a symbolic link is not followed)",
                            path.display()
                        )
                    });
                }
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let file = options.open(path).with_context(|| {
        format!(
            "open --lock {} (a symbolic link is not followed)",
            path.display()
        )
    })?;
    let info = file
        .metadata()
        .with_context(|| format!("open --lock {}", path.display()))?;
    if !info.is_file() {
        bail!("--lock {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    if !shared {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `geteuid` takes no argument, cannot fail, and touches no memory.
        let user = unsafe { libc::geteuid() };
        if info.uid() != user {
            bail!(
                "--lock {} belongs to uid {}, not to this account (uid {user}); \
                 --shared-reservations accepts a lock several accounts share",
                path.display(),
                info.uid()
            );
        }
        if info.mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("restrict --lock {} to this account", path.display()))?;
        }
    }
    Ok(file)
}

/// A GPFS user quota read with `mmlsquota -u USER -Y FILESYSTEM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpfsQuotaSource {
    /// The file system, matched against the record's `filesystemName`.
    pub filesystem: String,
    /// The account whose quota is read, passed as given and not looked up.
    pub user: String,
    /// The mmlsquota program; no default is assumed.
    pub mmlsquota: PathBuf,
}

/// The running jobs of one account, read with
/// `squeue --all -h -t RUNNING -u USER -o %i:%j`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqueueSource {
    /// The account whose running jobs are listed.
    pub user: String,
    /// A job whose name starts with one of these is left out of the list.
    pub skip: Vec<String>,
    /// The squeue program; no default is assumed.
    pub squeue: PathBuf,
}

/// Arguments for `stack admit`.
pub struct AdmitRequest {
    /// The quota document, or `-` for stdin; absent with `quota_gpfs`.
    pub quota_json: Option<PathBuf>,
    /// The GPFS quota, read by running mmlsquota without a shell under the
    /// lock, so the observation and the decision are one step. A failed or
    /// unreadable observation refuses the job instead of admitting it.
    pub quota_gpfs: Option<GpfsQuotaSource>,
    /// A lock file held exclusively from the quota observation to the
    /// reservation write, so two controllers cannot both admit.
    pub lock: Option<PathBuf>,
    /// Which lock the file takes; it must match what the other holders take.
    pub lock_kind: LockKind,
    /// Seconds to wait for the lock before the job is refused; 0 waits
    /// without limit. [`DEFAULT_LOCK_TIMEOUT_S`] on the command line.
    pub lock_timeout_s: u64,
    /// Inodes counted for each live job without a reservation.
    pub unknown_reserve: u64,
    /// Remove stale reservation files; otherwise they are ignored and kept.
    pub drop_stale: bool,
    /// This job's footprint, from `plan.json`.
    pub footprint: u64,
    /// This job's id.
    pub job: String,
    /// The reservation directory.
    pub reservations: PathBuf,
    /// Several accounts keep reservations in the directory, so it may belong
    /// to another user or be writable by its group or by others, and so may
    /// the lock file. Otherwise such a directory or lock is an error.
    pub shared_reservations: bool,
    /// Inodes kept free.
    pub margin: u64,
    /// Jobs still running, from the caller's scheduler; absent counts every
    /// other reservation. A list expanded before the lock is taken can miss
    /// a job that reserved in between; `live_jobs_squeue` takes the snapshot
    /// inside the lock instead.
    pub live_jobs: Option<Vec<String>>,
    /// The running jobs, read by running squeue without a shell inside the
    /// lock after the quota observation. A failure refuses the job.
    pub live_jobs_squeue: Option<SqueueSource>,
    /// RFC 3339 time written into the reservation; absent is now.
    pub ts: Option<String>,
}

/// What `stack admit` decided and wrote.
pub struct AdmitReport {
    /// The decision.
    pub decision: Decision,
    /// The reservation written, when admitted.
    pub reservation: Option<PathBuf>,
    /// The one JSON line to print.
    pub line: String,
}

/// `program args...` as one line for a message.
fn argv_text(program: &Path, args: &[&str]) -> String {
    let mut text = program.display().to_string();
    for arg in args {
        text.push(' ');
        text.push_str(arg);
    }
    text
}

/// Run `program` with `args`, no shell, and return its standard output. A
/// program that cannot be started or exits non-zero is an error naming the
/// argument vector.
fn run_argv(program: &Path, args: &[&str]) -> Result<String> {
    let shown = argv_text(program, args);
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .with_context(|| format!("run {shown}"))?;
    if !output.status.success() {
        bail!(
            "{shown} exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout).with_context(|| format!("{shown} output is not UTF-8"))
}

/// The quota document of the user record for `filesystem` in `mmlsquota -Y`
/// output. Fields are split on `:`. A `mmlsquota:user:HEADER:` row names
/// the columns; the record is the first later `mmlsquota:user:` row whose
/// `filesystemName` is `filesystem` and whose `quotaType` is `USR`. Used is
/// `filesUsage` plus `filesInDoubt`, soft is `filesQuota`, hard is
/// `filesLimit`, and grace is `filesGrace` without `"` and `\`, or
/// `unknown` when the header has no such column.
fn mmlsquota_quota(text: &str, filesystem: &str) -> Result<Value> {
    let mut header: Option<BTreeMap<&str, usize>> = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 || fields[0] != "mmlsquota" || fields[1] != "user" {
            continue;
        }
        if fields[2] == "HEADER" {
            header = Some(
                fields
                    .iter()
                    .enumerate()
                    .map(|(index, name)| (*name, index))
                    .collect(),
            );
            continue;
        }
        let Some(columns) = &header else {
            continue;
        };
        let column = |name: &str| {
            columns
                .get(name)
                .and_then(|&index| fields.get(index).copied())
        };
        if column("filesystemName") != Some(filesystem) || column("quotaType") != Some("USR") {
            continue;
        }
        let number = |name: &str| -> Result<u64> {
            column(name)
                .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| anyhow!("non-numeric inode fields in the quota record"))
        };
        let usage = number("filesUsage")?;
        let in_doubt = number("filesInDoubt")?;
        let soft = number("filesQuota")?;
        let hard = number("filesLimit")?;
        let used = usage
            .checked_add(in_doubt)
            .ok_or_else(|| anyhow!("non-numeric inode fields in the quota record"))?;
        let grace = if columns.contains_key("filesGrace") {
            column("filesGrace")
                .unwrap_or("")
                .chars()
                .filter(|c| !matches!(c, '"' | '\\'))
                .collect::<String>()
        } else {
            "unknown".to_string()
        };
        return Ok(json!({
            "inodes_used": used,
            "inodes_soft": soft,
            "inodes_hard": hard,
            "inodes_in_doubt": in_doubt,
            "inodes_grace": grace,
        }));
    }
    bail!("no user quota record for {filesystem}")
}

/// Read the quota: a document from a file or stdin, or the GPFS user record
/// mmlsquota prints.
fn observe_quota(args: &AdmitRequest) -> Result<Quota> {
    let value = if let Some(source) = &args.quota_gpfs {
        let text = run_argv(
            &source.mmlsquota,
            &["-u", &source.user, "-Y", &source.filesystem],
        )?;
        mmlsquota_quota(&text, &source.filesystem)?
    } else if let Some(path) = &args.quota_json {
        let text = if path == Path::new("-") {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .context("read --quota-json from stdin")?;
            text
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("--quota-json {}: not readable", path.display()))?
        };
        serde_json::from_str(&text).context("quota is not JSON")?
    } else {
        return Err(crate::cli_parse::usage(
            "--quota-json or --quota-gpfs is required".to_string(),
        ));
    };
    parse_quota(&value)
}

/// The job ids in `squeue -o %i:%j` output: one `ID:NAME` per line, split
/// at the first `:`. A job whose name starts with a `skip` prefix is left
/// out, an array task id keeps the part before `+`, and the ids are sorted
/// and unique.
fn squeue_jobs(text: &str, skip: &[String]) -> Result<Vec<String>> {
    let mut jobs = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((id, name)) = line.split_once(':') else {
            bail!("squeue printed {line:?}, not ID:NAME");
        };
        if skip.iter().any(|prefix| name.starts_with(prefix.as_str())) {
            continue;
        }
        let id = id.split('+').next().unwrap_or(id).trim();
        if id.is_empty() {
            bail!("squeue printed {line:?} with no job id");
        }
        jobs.push(id.to_string());
    }
    jobs.sort();
    jobs.dedup();
    Ok(jobs)
}

/// Run squeue inside the lock and read the running job ids it prints.
fn observe_live_jobs(source: &SqueueSource) -> Result<Vec<String>> {
    let text = run_argv(
        &source.squeue,
        &[
            "--all",
            "-h",
            "-t",
            "RUNNING",
            "-u",
            &source.user,
            "-o",
            "%i:%j",
        ],
    )?;
    squeue_jobs(&text, &source.skip)
}

/// A value passed to a program as one argument: not empty and not read as
/// an option.
fn check_argument(flag: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.starts_with('-') {
        return Err(crate::cli_parse::usage(format!(
            "{flag} {value:?} must be non-empty and must not start with '-'"
        )));
    }
    Ok(())
}

fn validate_admit_request(args: &AdmitRequest) -> Result<()> {
    check_job(&args.job).map_err(|error| crate::cli_parse::usage(error.to_string()))?;
    if args.footprint > MAX_RESERVATION_FOOTPRINT {
        return Err(crate::cli_parse::usage(format!(
            "--footprint {} is above the limit of {MAX_RESERVATION_FOOTPRINT} inodes",
            args.footprint
        )));
    }
    match (&args.quota_json, &args.quota_gpfs) {
        (None, None) => {
            return Err(crate::cli_parse::usage(
                "--quota-json or --quota-gpfs is required",
            ));
        }
        (Some(_), Some(_)) => {
            return Err(crate::cli_parse::usage(
                "--quota-json and --quota-gpfs are mutually exclusive",
            ));
        }
        (None, Some(source)) => {
            check_argument("--quota-gpfs", &source.filesystem)?;
            check_argument("--quota-user", &source.user)?;
        }
        (Some(_), None) => {}
    }
    if args.live_jobs.is_some() && args.live_jobs_squeue.is_some() {
        return Err(crate::cli_parse::usage(
            "--live-jobs and --live-jobs-user are mutually exclusive",
        ));
    }
    if let Some(source) = &args.live_jobs_squeue {
        check_argument("--live-jobs-user", &source.user)?;
        if source.skip.iter().any(String::is_empty) {
            return Err(crate::cli_parse::usage(
                "--live-jobs-skip must not be empty: it would leave out every job",
            ));
        }
    }
    if let Some(ts) = &args.ts {
        crate::site_commands::timestamp_for("--ts", Some(ts.clone()), true)?;
    }
    Ok(())
}

/// The JSON line of one decision.
fn report_document(
    args: &AdmitRequest,
    decision: &Decision,
    quota: &Quota,
    live_jobs: Option<&[String]>,
    refusal: Option<&str>,
    reservation: Option<&Path>,
    stamp: &str,
) -> Value {
    json!({
        "job": args.job,
        "admitted": decision.admitted,
        "available": decision.available,
        "used": quota.used,
        "soft": quota.soft,
        "hard": quota.hard,
        "grace": quota.grace,
        "soft_exceeded": matches!((quota.used, quota.soft), (Some(u), Some(s)) if u > s),
        "reserved": decision.reserved,
        "footprint": decision.footprint,
        "margin": decision.margin,
        "headroom": decision.headroom,
        "live_jobs": live_jobs,
        "live_jobs_user": args.live_jobs_squeue.as_ref().map(|source| &source.user),
        "live_jobs_skip": args.live_jobs_squeue.as_ref().map(|source| &source.skip),
        "quota_gpfs": args.quota_gpfs.as_ref().map(|source| &source.filesystem),
        "quota_user": args.quota_gpfs.as_ref().map(|source| &source.user),
        "counted": decision
            .counted
            .iter()
            .map(|r| json!({"job": r.job, "footprint": r.footprint}))
            .collect::<Vec<_>>(),
        "stale": decision.stale.iter().map(|r| r.job.clone()).collect::<Vec<_>>(),
        "stale_dropped": args.drop_stale,
        "lock": args.lock.as_ref().map(|p| p.display().to_string()),
        "lock_kind": args.lock.as_ref().map(|_| args.lock_kind.name()),
        "unknown": decision.unknown,
        "unknown_reserved": decision.unknown_reserved,
        "refusal": refusal,
        "reservation": reservation.map(|p| p.display().to_string()),
        "ts": stamp,
    })
}

/// Refuse a job whose decision was never made because the lock was not
/// obtained: nothing is observed, read, or written.
fn refuse_without_the_lock(args: &AdmitRequest, refusal: String) -> Result<AdmitReport> {
    let stamp = crate::site_commands::timestamp_for("--ts", args.ts.clone(), true)?;
    let quota = Quota {
        available: 0,
        used: None,
        soft: None,
        grace: None,
        hard: None,
    };
    let mut decision = decide(0, &[], &args.job, None, args.footprint, args.margin, 0);
    decision.admitted = false;
    let line = serde_json::to_string(&report_document(
        args,
        &decision,
        &quota,
        None,
        Some(&refusal),
        None,
        &stamp,
    ))?;
    Ok(AdmitReport {
        decision,
        reservation: None,
        line,
    })
}

/// Under the lock when one is named: observe the quota, read the
/// reservations, decide, write the reservation on admit, and remove stale
/// reservations only when asked. A failed quota observation refuses, and so
/// does a lock another holder keeps past the wait.
pub fn run_stack_admit(args: &AdmitRequest) -> Result<AdmitReport> {
    validate_admit_request(args)?;
    check_reservations_dir(&args.reservations, args.shared_reservations)?;
    let _lock = match &args.lock {
        Some(path) => {
            let file = open_lock(path, args.shared_reservations)?;
            let held =
                wait_for_lock(&file, args.lock_kind, args.lock_timeout_s).with_context(|| {
                    format!("lock --lock {} ({})", path.display(), args.lock_kind.name())
                })?;
            if !held {
                return refuse_without_the_lock(
                    args,
                    format!(
                        "lock wait timed out: --lock {} was held for {} s",
                        path.display(),
                        args.lock_timeout_s
                    ),
                );
            }
            Some(file)
        }
        None => None,
    };
    // A candidate relinquishes its setup forecast only while the common lock
    // prevents another controller from admitting against an intermediate state.
    read_reservations(&args.reservations)?;
    let current_path = args.reservations.join(format!("{}.json", args.job));
    let mut lifecycle = false;
    if args.lock.is_some() && std::fs::symlink_metadata(&current_path).is_ok() {
        let mut current = read_reservation_value(&current_path)?;
        lifecycle = current.get("phase").is_some();
        if matches!(reservation_phase(&current)?, "forecast" | "waiting") {
            current["phase"] = json!("waiting");
            write_reservation(&current_path, &current)?;
        }
    }
    let (quota, mut refusal) = match observe_quota(args) {
        Ok(quota) => (quota, None),
        Err(error) if args.quota_gpfs.is_some() => (
            Quota {
                available: 0,
                used: None,
                soft: None,
                grace: None,
                hard: None,
            },
            Some(format!("quota observation failed: {error:#}")),
        ),
        Err(error) => return Err(error),
    };
    let live_jobs = match &args.live_jobs_squeue {
        None => args.live_jobs.clone(),
        Some(source) => match observe_live_jobs(source) {
            Ok(jobs) => Some(jobs),
            Err(error) => {
                if refusal.is_none() {
                    refusal = Some(format!("scheduler observation failed: {error:#}"));
                }
                None
            }
        },
    };
    // A scheduler snapshot that lists no running job names no reservation
    // stale: every reservation counts and none is removed, so a listing that
    // came back empty by mistake cannot drop a live job's reservation.
    let empty_snapshot =
        args.live_jobs_squeue.is_some() && live_jobs.as_ref().is_some_and(Vec::is_empty);
    let live_for_decision = if empty_snapshot {
        None
    } else {
        live_jobs.as_deref()
    };
    let stamp = crate::site_commands::timestamp_for("--ts", args.ts.clone(), true)?;
    let reservations = read_reservations(&args.reservations)?;
    let mut waiting = BTreeSet::new();
    if args.lock.is_some() && refusal.is_none() {
        for record in &reservations {
            let path = args.reservations.join(format!("{}.json", record.job));
            let value = read_reservation_value(&path)?;
            if reservation_phase(&value)? == "waiting" {
                waiting.insert(record.job.clone());
            }
        }
    }
    waiting.remove(&args.job);
    let mut decision = decide_with_waiting(
        quota.available,
        (&reservations, &waiting),
        &args.job,
        live_for_decision,
        args.footprint,
        args.margin,
        args.unknown_reserve,
    );
    if refusal.is_some() {
        decision.admitted = false;
    } else if !decision.admitted {
        refusal = Some(format!(
            "{} inodes short: {} available, {} reserved, footprint {}, margin {}",
            decision.headroom.unsigned_abs(),
            decision.available,
            decision.reserved,
            decision.footprint,
            decision.margin
        ));
    }
    if args.drop_stale {
        for stale in &decision.stale {
            let path = args.reservations.join(format!("{}.json", stale.job));
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("drop stale {}", path.display()))
                }
            }
        }
    }
    let reservation = if decision.admitted {
        create_reservations_dir(&args.reservations)?;
        // Checked again: the directory may have appeared since the first check.
        check_reservations_dir(&args.reservations, args.shared_reservations)?;
        let path = args.reservations.join(format!("{}.json", args.job));
        let mut record = json!({
            "job": args.job,
            "footprint": args.footprint,
            "margin": args.margin,
            "ts": stamp,
        });
        if lifecycle {
            record["phase"] = json!("admitted");
        }
        write_reservation(&path, &record)?;
        Some(path)
    } else {
        None
    };
    let mut report = report_document(
        args,
        &decision,
        &quota,
        live_jobs.as_deref(),
        refusal.as_deref(),
        reservation.as_deref(),
        &stamp,
    );
    if empty_snapshot {
        report["live_jobs_empty"] = json!(
            "--live-jobs-user listed no running job: every reservation is counted and none is stale or removed"
        );
    }
    if !waiting.is_empty() {
        report["waiting_forecasts"] = json!(waiting);
    }
    let line = serde_json::to_string(&report)?;
    Ok(AdmitReport {
        decision,
        reservation,
        line,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn bundled_classes_parse_and_name_the_heavy_builders() {
        let classes = super::classes().expect("bundled classes");
        assert_eq!(classes.get("CP2K"), Some(&350_000));
        assert!(classes.values().all(|inodes| *inodes > 0));
        assert_eq!(super::Footprints::builtin().packages.len(), classes.len());
    }

    use super::*;
    use crate::ledger::seal_record;

    fn entry(module: &str, inodes: Option<u64>, index: usize) -> crate::ledger::Entry {
        let mut record = json!({
            "ts": "2026-11-03T10:00:00Z",
            "actor": "jenkins/run/1",
            "stack": "2025",
            "target": "x86_64/amd/zen4",
            "module": module,
            "location": format!("/sw/{module}"),
            "action": "install",
        });
        if let Some(inodes) = inodes {
            record["build"] = json!({"job": "site/4411", "inodes_peak": inodes});
        }
        seal_record(&record, index, "unused").unwrap()
    }

    #[test]
    fn the_ledger_peak_is_the_max_over_records_and_names_the_module() {
        let entries = [
            entry("CP2K/2025.2-foss-2025a", Some(410_000), 0),
            entry("CP2K/2025.1-foss-2025a", Some(395_000), 1),
            entry("zlib/1.3.1-GCCcore-14.2.0", Some(1_200), 2),
            entry("HDF5/1.14.6-gompi-2025a", None, 3),
        ];
        let peaks = ledger_peaks(&entries);
        assert_eq!(
            peaks["CP2K"],
            (410_000, "CP2K/2025.2-foss-2025a".to_string(), 2)
        );
        assert_eq!(peaks["zlib"].0, 1_200);
        assert!(!peaks.contains_key("HDF5"));
    }

    #[test]
    fn derive_prefers_the_ledger_and_the_table_over_the_classes() {
        let entries = [
            entry("CP2K/2025.2-foss-2025a", Some(410_000), 0),
            entry(
                "LAMMPS/2Aug2023-foss-2025a-kokkos-CUDA-12.8.0",
                Some(90_000),
                1,
            ),
        ];
        let table = parse_table("# name\tinodes\nSeisSol\t200000\nLAMMPS 120000\n").unwrap();
        let (footprints, sources) = derive(&entries, &table);
        assert_eq!(footprints.of_package("CP2K"), 410_000);
        assert_eq!(
            sources["CP2K"],
            Source::Ledger {
                module: "CP2K/2025.2-foss-2025a".into(),
                records: 1
            }
        );
        // The larger of the ledger peak and the table wins.
        assert_eq!(footprints.of_package("LAMMPS"), 120_000);
        assert!(matches!(sources["LAMMPS"], Source::LedgerAndTable { .. }));
        assert_eq!(footprints.of_package("SeisSol"), 200_000);
        assert_eq!(sources["SeisSol"], Source::Table);
        assert_eq!(footprints.of_package("PyTorch"), 150_000);
        assert_eq!(sources["PyTorch"], Source::Class);
        assert_eq!(footprints.of_package("zlib"), DEFAULT_FOOTPRINT);
        assert!(parse_table("CP2K\tmany\n").is_err());
        assert!(parse_table("CP2K\n").is_err());
    }

    #[test]
    fn a_module_or_an_easyconfig_filename_resolves_to_its_package() {
        let mut footprints = Footprints::builtin();
        footprints.packages.insert("SciPy-bundle".into(), 70_000);
        footprints.packages.insert("SciPy".into(), 65_000);
        assert_eq!(footprints.of_module("CP2K/2025.2-foss-2025a"), 350_000);
        assert_eq!(footprints.of_module("CP2K-2025.2-foss-2025a.eb"), 350_000);
        assert_eq!(
            footprints.of_module("SciPy-bundle-2026.03-gfbf-2026a.eb"),
            70_000
        );
        assert_eq!(footprints.of_module("SciPy-1.16.0-gfbf-2026a.eb"), 65_000);
        assert_eq!(footprints.of_module("CP2Kplus-1.eb"), DEFAULT_FOOTPRINT);
        assert_eq!(footprints.of_module("zlib/1.3.1"), DEFAULT_FOOTPRINT);
    }

    #[test]
    fn footprints_json_reads_the_written_document_and_a_flat_map() {
        let written = json!({
            "schema_version": 1,
            "generated_at": "2026-11-07T00:00:00Z",
            "default": 50000,
            "footprints": {"CP2K": 410000},
            "sources": {"CP2K": {"from": "ledger"}},
        });
        let parsed = Footprints::from_json(&written).unwrap();
        assert_eq!(parsed.default, 50_000);
        assert_eq!(parsed.packages["CP2K"], 410_000);
        assert_eq!(parsed.packages.len(), 1);
        let flat = Footprints::from_json(&json!({"CP2K": 400000, "default": 80000})).unwrap();
        assert_eq!(flat.default, 80_000);
        assert_eq!(flat.packages["CP2K"], 400_000);
        assert!(Footprints::from_json(&json!({"CP2K": "lots"})).is_err());
        assert!(Footprints::from_json(&json!([1])).is_err());
    }

    #[test]
    fn footprint_storage_hints_share_the_captured_document() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("footprints.json");
        let original = r#"{"footprints":{"Demo":{"inodes":123,"requires_real_disk":true}}}"#;
        std::fs::write(&path, original).unwrap();
        let captured = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            r#"{"footprints":{"Demo":{"inodes":999,"requires_real_disk":false}}}"#,
        )
        .unwrap();
        let parsed = parse_footprint_document(&captured, &path).unwrap();
        assert_eq!(parsed.footprints.packages["Demo"], 123);
        assert!(parsed.requires_real_disk.contains("Demo"));
        assert_eq!(read_footprints(&path).unwrap().packages["Demo"], 999);
        assert!(parse_footprint_document(
            r#"{"footprints":{"Demo":{"inodes":1,"requires_real_disk":"yes"}}}"#,
            &path
        )
        .is_err());
    }

    #[test]
    fn captured_footprints_do_not_reopen_the_diagnostic_path() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("footprints.json");
        std::fs::write(&path, r#"{"default":11111,"footprints":{"Demo":22222}}"#).unwrap();
        let captured = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, r#"{"default":33333,"footprints":{"Demo":44444}}"#).unwrap();

        let parsed = parse_footprints(&captured, &path).unwrap();
        assert_eq!(parsed.default, 11111);
        assert_eq!(parsed.packages["Demo"], 22222);
        assert_eq!(read_footprints(&path).unwrap().default, 33333);
    }

    #[test]
    fn a_shard_costs_its_largest_module_plus_the_line_overhead() {
        let footprints = Footprints::builtin();
        let modules = [
            "CP2K/2025.2-foss-2025a",
            "zlib/1.3.1",
            "Libint/2.9.0-GCC-14.2.0",
        ]
        .map(String::from);
        let footprint = shard_footprint(&modules, 2, &footprints, DEFAULT_LINE_OVERHEAD);
        assert_eq!(footprint.peak, 350_000);
        assert_eq!(
            footprint.peak_module.as_deref(),
            Some("CP2K/2025.2-foss-2025a")
        );
        assert_eq!(footprint.overhead, 2_000);
        assert_eq!(footprint.inodes, 352_000);
        let empty = shard_footprint(&[], 1, &footprints, DEFAULT_LINE_OVERHEAD);
        assert_eq!(empty.peak, 0);
        assert_eq!(empty.peak_module, None);
        assert_eq!(empty.inodes, 1_000);
    }

    #[test]
    fn the_cap_is_the_most_largest_shards_that_fit() {
        // Seven lanes: three CP2K-sized, one GPU-sized, three small. A
        // budget of 2.9M fits all seven; 1,053,000 fits the three largest
        // and no more; 1,204,000 fits those and the GPU lane; 300k fits
        // not even the largest, so nothing starts.
        let sizes = [351_000, 61_000, 351_000, 151_000, 61_000, 351_000, 61_000];
        assert_eq!(max_concurrent(&sizes, 2_900_000), 7);
        assert_eq!(max_concurrent(&sizes, 1_053_000), 3);
        assert_eq!(max_concurrent(&sizes, 1_204_000), 4);
        assert_eq!(max_concurrent(&sizes, 300_000), 0);
        assert_eq!(max_concurrent(&[], 10), 0);
    }

    #[test]
    fn the_plan_budget_refuses_a_shard_that_never_fits() {
        let budget = PlanBudget {
            quota: Some(400_000),
            margin: 100_000,
            footprints_file: None,
            footprints_sha256: None,
            footprints: Footprints::builtin(),
            line_overhead: DEFAULT_LINE_OVERHEAD,
        };
        let shards = vec![crate::shard::Shard {
            lines: vec![0],
            modules: vec!["CP2K/2025.2-foss-2025a".into()],
            weight: 1,
        }];
        let error = budget
            .apply(&shards, &[], |s| format!("shard-{:02}", s + 1))
            .unwrap_err()
            .to_string();
        assert!(error.contains("shard-01 needs 351000 inodes"), "{error}");
        assert!(error.contains("leaves 300000"), "{error}");
        let wide = PlanBudget {
            quota: Some(3_000_000),
            ..budget
        };
        let (per_shard, prelude, cap) = wide
            .apply(&shards, &["zlib/1.3.1".into()], |s| format!("shard-{s}"))
            .unwrap();
        assert_eq!(per_shard[0]["inodes"], 351_000);
        assert_eq!(prelude["inodes"], 61_000);
        assert_eq!(cap, 1);
    }

    fn reservation(job: &str, footprint: u64) -> Reservation {
        Reservation {
            job: job.into(),
            footprint,
            ts: "2026-11-07T00:00:00Z".into(),
        }
    }

    #[test]
    fn admission_counts_live_reservations_and_the_margin() {
        let held = [reservation("4401", 351_000), reservation("4402", 151_000)];
        let live = ["4401".to_string(), "4402".to_string()];
        // 1,000,000 - 502,000 - 351,000 - 100,000 = 47,000: admitted.
        let yes = decide(1_000_000, &held, "4403", Some(&live), 351_000, 100_000, 0);
        assert!(yes.admitted);
        assert_eq!(yes.reserved, 502_000);
        assert_eq!(yes.headroom, 47_000);
        assert_eq!(yes.counted.len(), 2);
        assert!(yes.stale.is_empty());
        // 900,000 leaves -53,000: refused.
        let no = decide(900_000, &held, "4403", Some(&live), 351_000, 100_000, 0);
        assert!(!no.admitted);
        assert_eq!(no.headroom, -53_000);
    }

    #[test]
    fn a_reservation_of_a_job_no_longer_live_is_dropped() {
        let held = [reservation("4401", 351_000), reservation("4402", 151_000)];
        let live = ["4402".to_string()];
        let decision = decide(600_000, &held, "4403", Some(&live), 151_000, 100_000, 0);
        assert!(decision.admitted, "{decision:?}");
        assert_eq!(decision.reserved, 151_000);
        assert_eq!(decision.stale, vec![reservation("4401", 351_000)]);
        // Without a live list every other reservation counts and none is dropped.
        let all = decide(600_000, &held, "4403", None, 151_000, 100_000, 0);
        assert!(!all.admitted);
        assert_eq!(all.reserved, 502_000);
        assert!(all.stale.is_empty());
    }

    #[test]
    fn huge_reservations_saturate_instead_of_wrapping_to_nothing() {
        // Two footprints that sum to 2^64: a wrapping sum is 0 and admits.
        let reservations = [reservation("4401", 1 << 63), reservation("4402", 1 << 63)];
        let decision = decide(1_000_000, &reservations, "4403", None, 1, 0, 0);
        assert_eq!(decision.reserved, u64::MAX);
        assert!(!decision.admitted);
        assert!(decision.headroom < 0);
        let unknown = decide(
            1_000_000,
            &[reservation("4401", u64::MAX)],
            "4403",
            Some(&["4401".to_string(), "4402".to_string()]),
            1,
            0,
            5,
        );
        assert_eq!(unknown.reserved, u64::MAX);
        assert!(!unknown.admitted);
    }

    #[test]
    fn a_reservation_above_the_footprint_limit_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("4401.json"),
            format!(r#"{{"job":"4401","footprint":{MAX_RESERVATION_FOOTPRINT}}}"#),
        )
        .unwrap();
        assert_eq!(
            read_reservations(dir.path()).unwrap()[0].footprint,
            MAX_RESERVATION_FOOTPRINT
        );
        std::fs::write(
            dir.path().join("4402.json"),
            r#"{"job":"4402","footprint":9223372036854775808}"#,
        )
        .unwrap();
        let error = read_reservations(dir.path()).unwrap_err().to_string();
        assert!(error.contains("above the limit"), "{error}");
        assert!(error.contains("4402.json"), "{error}");

        let mut request = request_in(dir.path(), "4403", &[]);
        request.footprint = MAX_RESERVATION_FOOTPRINT + 1;
        let error = run_stack_admit(&request).err().expect("usage error");
        assert!(
            error
                .downcast_ref::<crate::cli_parse::UsageError>()
                .is_some(),
            "{error:#}"
        );
    }

    #[test]
    fn a_jobs_own_reservation_is_not_counted_against_it() {
        let held = [reservation("4401", 351_000), reservation("4403", 351_000)];
        let live = ["4401".to_string(), "4403".to_string()];
        let again = decide(900_000, &held, "4403", Some(&live), 351_000, 100_000, 0);
        assert!(again.admitted, "{again:?}");
        assert_eq!(again.reserved, 351_000);
        assert_eq!(again.counted.len(), 1);
        assert!(again.stale.is_empty());
    }

    #[test]
    fn the_quota_document_gives_available_inodes() {
        let quota = parse_quota(&json!({
            "inodes_used": 2_700_000,
            "inodes_soft": 3_000_000,
            "inodes_hard": 4_000_000,
        }))
        .unwrap();
        assert_eq!(quota.available, 300_000);
        assert_eq!(quota.hard, Some(4_000_000));
        let direct = parse_quota(&json!({"inodes_available": 12})).unwrap();
        assert_eq!(direct.available, 12);
        let over = parse_quota(&json!({"inodes_used": 5, "inodes_soft": 3})).unwrap();
        assert_eq!(over.available, 0);
        // above the soft limit with the grace period running, the hard limit
        // governs; once it has expired, the soft limit is enforced again
        let in_grace = parse_quota(&json!({
            "inodes_used": 3_312_214,
            "inodes_soft": 3_000_000,
            "inodes_hard": 4_000_000,
            "inodes_grace": "6 days",
        }))
        .unwrap();
        assert_eq!(in_grace.available, 687_786);
        assert_eq!(in_grace.grace.as_deref(), Some("6 days"));
        let expired = parse_quota(&json!({
            "inodes_used": 3_312_214,
            "inodes_soft": 3_000_000,
            "inodes_hard": 4_000_000,
            "inodes_grace": "expired",
        }))
        .unwrap();
        assert_eq!(expired.available, 0);
        let below = parse_quota(&json!({
            "inodes_used": 2_700_000,
            "inodes_soft": 3_000_000,
            "inodes_hard": 4_000_000,
            "inodes_grace": "none",
        }))
        .unwrap();
        assert_eq!(below.available, 300_000);
        assert!(
            parse_quota(&json!({"inodes_used": 5, "inodes_soft": 3, "inodes_grace": 7})).is_err()
        );
        assert!(parse_quota(&json!({"inodes_used": 5})).is_err());
        assert!(parse_quota(&json!({"inodes_available": -1})).is_err());
    }

    #[test]
    fn a_job_id_is_a_file_name() {
        assert!(check_job("4411").is_ok());
        assert!(check_job("shard-01_4411").is_ok());
        assert!(check_job("").is_err());
        assert!(check_job("../x").is_err());
        assert!(check_job("a/b").is_err());
        assert!(check_job(".hidden").is_err());
    }

    #[test]
    fn admit_writes_the_reservation_and_drops_stale_files() {
        let dir = tempfile::tempdir().unwrap();
        let reservations = dir.path().join("reservations");
        std::fs::create_dir_all(&reservations).unwrap();
        std::fs::write(
            reservations.join("4401.json"),
            r#"{"job":"4401","footprint":351000,"ts":"2026-11-07T00:00:00Z"}"#,
        )
        .unwrap();
        std::fs::write(
            reservations.join("4399.json"),
            r#"{"job":"4399","footprint":351000,"ts":"2026-11-06T00:00:00Z"}"#,
        )
        .unwrap();
        let quota = dir.path().join("quota.json");
        std::fs::write(
            &quota,
            r#"{"inodes_used":2000000,"inodes_soft":3000000,"inodes_hard":4000000}"#,
        )
        .unwrap();
        let request = AdmitRequest {
            quota_json: Some(quota.clone()),
            quota_gpfs: None,
            lock: Some(dir.path().join("admission.lock")),
            lock_kind: LockKind::Flock,
            lock_timeout_s: DEFAULT_LOCK_TIMEOUT_S,
            unknown_reserve: 0,
            drop_stale: true,
            footprint: 351_000,
            job: "4403".into(),
            reservations: reservations.clone(),
            shared_reservations: false,
            margin: 100_000,
            live_jobs: Some(vec!["4401".into()]),
            live_jobs_squeue: None,
            ts: Some("2026-11-07T01:00:00Z".into()),
        };
        let report = run_stack_admit(&request).unwrap();
        assert!(report.decision.admitted, "{}", report.line);
        assert_eq!(report.decision.reserved, 351_000);
        assert!(!reservations.join("4399.json").exists(), "stale dropped");
        let written: Value =
            serde_json::from_str(&std::fs::read_to_string(reservations.join("4403.json")).unwrap())
                .unwrap();
        assert_eq!(written["footprint"], 351_000);
        assert_eq!(written["ts"], "2026-11-07T01:00:00Z");
        let line: Value = serde_json::from_str(&report.line).unwrap();
        assert_eq!(line["admitted"], true);
        assert_eq!(line["stale"], json!(["4399"]));
        assert_eq!(line["headroom"], 198_000);
        assert!(
            dir.path().join("admission.lock").exists(),
            "lock file created"
        );

        // A second job asks with 4401 and 4403 live: 1,000,000 - 702,000 -
        // 351,000 - 100,000 < 0, refused, and no file is written.
        let refused = run_stack_admit(&AdmitRequest {
            job: "4404".into(),
            live_jobs: Some(vec!["4401".into(), "4403".into()]),
            live_jobs_squeue: None,
            ..request
        })
        .unwrap();
        assert!(!refused.decision.admitted);
        assert!(refused.reservation.is_none());
        assert!(!reservations.join("4404.json").exists());
        let line: Value = serde_json::from_str(&refused.line).unwrap();
        assert_eq!(line["admitted"], false);
        assert_eq!(line["reserved"], 702_000);
    }

    fn request_in(dir: &Path, job: &str, live: &[&str]) -> AdmitRequest {
        let reservations = dir.join("reservations");
        std::fs::create_dir_all(&reservations).unwrap();
        std::fs::write(
            reservations.join("4401.json"),
            r#"{"job":"4401","footprint":300000,"ts":"2026-11-07T00:00:00Z"}"#,
        )
        .unwrap();
        std::fs::write(
            reservations.join("4399.json"),
            r#"{"job":"4399","footprint":300000,"ts":"2026-11-06T00:00:00Z"}"#,
        )
        .unwrap();
        let quota = dir.join("quota.json");
        std::fs::write(&quota, r#"{"inodes_available":1000000}"#).unwrap();
        AdmitRequest {
            quota_json: Some(quota),
            quota_gpfs: None,
            lock: None,
            lock_kind: LockKind::Flock,
            lock_timeout_s: DEFAULT_LOCK_TIMEOUT_S,
            unknown_reserve: 0,
            drop_stale: false,
            footprint: 200_000,
            job: job.into(),
            reservations,
            shared_reservations: false,
            margin: 100_000,
            live_jobs: Some(live.iter().map(|s| (*s).to_string()).collect()),
            live_jobs_squeue: None,
            ts: Some("2026-11-07T01:00:00Z".into()),
        }
    }

    #[test]
    fn stale_reservations_are_kept_unless_dropping_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let request = request_in(dir.path(), "4403", &["4401"]);
        let report = run_stack_admit(&request).unwrap();
        assert!(report.decision.admitted, "{}", report.line);
        // 4399 is stale: not counted, and its file stays.
        assert_eq!(report.decision.reserved, 300_000);
        assert!(request.reservations.join("4399.json").exists());
        let line: Value = serde_json::from_str(&report.line).unwrap();
        assert_eq!(line["stale"], json!(["4399"]));
        assert_eq!(line["stale_dropped"], false);
    }

    #[test]
    fn live_jobs_without_a_reservation_count_the_unknown_allowance() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &["4401", "4402", "4403"]);
        request.unknown_reserve = 150_000;
        // 1,000,000 - 300,000 (4401) - 150,000 (4402 unknown) - 200,000 - 100,000 >= 0;
        // at 450,000 per unknown writer the same sum is 50,000 short.
        let report = run_stack_admit(&request).unwrap();
        assert!(report.decision.admitted, "{}", report.line);
        assert_eq!(report.decision.unknown, vec!["4402".to_string()]);
        assert_eq!(report.decision.unknown_reserved, 150_000);
        assert_eq!(report.decision.reserved, 450_000);
        request.unknown_reserve = 450_000;
        let refused = run_stack_admit(&request).unwrap();
        assert!(!refused.decision.admitted, "{}", refused.line);
        assert!(refused.reservation.is_none());
    }

    const MMLSQUOTA_HEADER: &str = "mmlsquota:user:HEADER:version:reserved:reserved:filesystemName:quotaType:id:name:blockUsage:blockQuota:blockLimit:blockInDoubt:blockGrace:filesUsage:filesQuota:filesLimit:filesInDoubt:filesGrace:remarks:quota:defQuota:fid:filesetname:";

    /// One `mmlsquota -Y` row under [`MMLSQUOTA_HEADER`].
    fn mmlsquota_row(fs: &str, kind: &str, files: [&str; 4], grace: &str) -> String {
        let [usage, quota, limit, in_doubt] = files;
        format!(
            "mmlsquota:user:0:1:::{fs}:{kind}:1001:builder:100:200:300:0:none:{usage}:{quota}:{limit}:{in_doubt}:{grace}:e:on:off:::"
        )
    }

    /// An executable shell script `name` in `dir`, run as a program.
    #[cfg(unix)]
    fn stub(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        crate::test_support::write_executable(&path, &format!("#!/bin/sh\n{body}")).unwrap();
        path
    }

    #[test]
    fn the_mmlsquota_record_reads_by_column_name_in_any_order() {
        let row = mmlsquota_row(
            "scratch",
            "USR",
            ["2900000", "3000000", "3500000", "0"],
            "none",
        );
        let text = format!("{MMLSQUOTA_HEADER}\n{row}\n");
        let expected = json!({
            "inodes_used": 2_900_000,
            "inodes_soft": 3_000_000,
            "inodes_hard": 3_500_000,
            "inodes_in_doubt": 0,
            "inodes_grace": "none",
        });
        assert_eq!(mmlsquota_quota(&text, "scratch").unwrap(), expected);
        // The same record with the columns reversed and one more column the
        // parser does not know.
        let reverse = |line: &str| {
            let mut fields: Vec<&str> = line.split(':').collect();
            let mut tail = fields.split_off(3);
            tail.reverse();
            fields.extend(tail);
            fields.push("");
            fields.join(":")
        };
        let header = reverse(MMLSQUOTA_HEADER).replacen(":HEADER:", ":HEADER:extraColumn:", 1);
        let row = reverse(&row).replacen(":0:", ":0:surplus:", 1);
        let shuffled = format!("{header}\n{row}\n");
        assert_eq!(mmlsquota_quota(&shuffled, "scratch").unwrap(), expected);
    }

    #[test]
    fn the_mmlsquota_record_is_the_users_on_the_named_file_system() {
        let text = [
            // A row before any header is not a record.
            mmlsquota_row("scratch", "USR", ["1", "1", "1", "0"], "none"),
            MMLSQUOTA_HEADER.to_string(),
            "mmlsquota:group:0:1:::scratch:GRP:100:staff:0:0:0:0:none:5:5:5:0:none:e:on:off:::"
                .to_string(),
            mmlsquota_row("home", "USR", ["7", "8", "9", "0"], "none"),
            mmlsquota_row("scratch", "FILESET", ["4", "5", "6", "0"], "none"),
            mmlsquota_row("scratch", "USR", ["100", "300", "400", "20"], "none"),
            mmlsquota_row("scratch", "USR", ["999", "999", "999", "0"], "none"),
        ]
        .join("\n");
        let value = mmlsquota_quota(&text, "scratch").unwrap();
        // In-doubt inodes count as used.
        assert_eq!(value["inodes_used"], 120);
        assert_eq!(value["inodes_in_doubt"], 20);
        assert_eq!(value["inodes_soft"], 300);
        assert_eq!(value["inodes_hard"], 400);
        let quota = parse_quota(&value).unwrap();
        assert_eq!(quota.available, 180);
        assert_eq!(quota.used, Some(120));
        assert_eq!(mmlsquota_quota(&text, "home").unwrap()["inodes_used"], 7);
        let error = mmlsquota_quota(&text, "work").unwrap_err().to_string();
        assert_eq!(error, "no user quota record for work");
        let error = mmlsquota_quota("", "scratch").unwrap_err().to_string();
        assert_eq!(error, "no user quota record for scratch");
    }

    #[test]
    fn the_mmlsquota_grace_is_cleaned_or_unknown() {
        let row = mmlsquota_row(
            "scratch",
            "USR",
            ["3100000", "3000000", "3500000", "0"],
            r#""6 \days""#,
        );
        let value = mmlsquota_quota(&format!("{MMLSQUOTA_HEADER}\n{row}"), "scratch").unwrap();
        assert_eq!(value["inodes_grace"], "6 days");
        assert_eq!(parse_quota(&value).unwrap().available, 400_000);
        // A header without filesGrace: the grace is unknown, which the quota
        // reads as running, so the hard limit governs.
        let header = MMLSQUOTA_HEADER.replace(":filesGrace:", ":filesWhatever:");
        let value = mmlsquota_quota(&format!("{header}\n{row}"), "scratch").unwrap();
        assert_eq!(value["inodes_grace"], "unknown");
        let quota = parse_quota(&value).unwrap();
        assert_eq!(quota.grace.as_deref(), Some("unknown"));
        assert_eq!(quota.available, 400_000);
    }

    #[test]
    fn non_numeric_mmlsquota_inode_fields_are_an_error() {
        for files in [
            ["12K", "3000000", "3500000", "0"],
            ["1", "", "3500000", "0"],
            ["1", "3000000", "-1", "0"],
            ["1", "3000000", "3500000", "n/a"],
            ["99999999999999999999", "3000000", "3500000", "0"],
        ] {
            let row = mmlsquota_row("scratch", "USR", files, "none");
            let error = mmlsquota_quota(&format!("{MMLSQUOTA_HEADER}\n{row}"), "scratch")
                .unwrap_err()
                .to_string();
            assert_eq!(
                error, "non-numeric inode fields in the quota record",
                "{files:?}"
            );
        }
    }

    #[test]
    fn squeue_lines_skip_prefixed_names_and_keep_the_job_id() {
        let text = "4402+1:build-b\n4401:build-a\n\n4410:probe_check\n4411:cleanup-x\n4402+0:build-b\n4412:name:with:colons\n";
        let skip = vec!["probe_".to_string(), "cleanup-".to_string()];
        assert_eq!(squeue_jobs(text, &skip).unwrap(), ["4401", "4402", "4412"]);
        assert_eq!(
            squeue_jobs(text, &[]).unwrap(),
            ["4401", "4402", "4410", "4411", "4412"]
        );
        assert!(squeue_jobs("4401\n", &[]).is_err());
        assert!(squeue_jobs(":name\n", &[]).is_err());
        assert!(squeue_jobs("", &[]).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_quota_observation_refuses_instead_of_admitting() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &["4401"]);
        request.quota_json = None;
        let failing = stub(
            dir.path(),
            "mmlsquota-down",
            "echo quota server down >&2\nexit 3\n",
        );
        request.quota_gpfs = Some(GpfsQuotaSource {
            filesystem: "scratch".into(),
            user: "builder".into(),
            mmlsquota: failing.clone(),
        });
        let report = run_stack_admit(&request).unwrap();
        assert!(!report.decision.admitted);
        assert!(report.reservation.is_none());
        let line: Value = serde_json::from_str(&report.line).unwrap();
        let refusal = line["refusal"].as_str().unwrap();
        assert!(refusal.contains("quota observation failed"), "{refusal}");
        assert!(
            refusal.contains(&format!(
                "{} -u builder -Y scratch exited",
                failing.display()
            )),
            "{refusal}"
        );
        assert!(refusal.contains("quota server down"), "{refusal}");
        assert_eq!(line["quota_gpfs"], "scratch");
        assert_eq!(line["quota_user"], "builder");

        // A program that cannot be started, output with no record, and a
        // record with a non-numeric field refuse as well.
        let row = mmlsquota_row("scratch", "USR", ["1", "x", "3", "0"], "none");
        let bad = stub(
            dir.path(),
            "mmlsquota-bad",
            &format!("printf '%s\\n' '{MMLSQUOTA_HEADER}' '{row}'\n"),
        );
        let other = stub(
            dir.path(),
            "mmlsquota-other",
            &format!("printf '%s\\n' '{MMLSQUOTA_HEADER}'\n"),
        );
        for (program, reason) in [
            (dir.path().join("absent"), "run ".to_string()),
            (other, "no user quota record for scratch".to_string()),
            (
                bad,
                "non-numeric inode fields in the quota record".to_string(),
            ),
        ] {
            request.quota_gpfs.as_mut().unwrap().mmlsquota = program;
            let report = run_stack_admit(&request).unwrap();
            assert!(!report.decision.admitted, "{}", report.line);
            let line: Value = serde_json::from_str(&report.line).unwrap();
            let refusal = line["refusal"].as_str().unwrap();
            assert!(refusal.contains(&reason), "{refusal}");
        }

        let row = mmlsquota_row("scratch", "USR", ["0", "1000000", "2000000", "0"], "none");
        let args = dir.path().join("mmlsquota-args");
        let working = stub(
            dir.path(),
            "mmlsquota",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' '{MMLSQUOTA_HEADER}' '{row}'\n",
                args.display()
            ),
        );
        request.quota_gpfs.as_mut().unwrap().mmlsquota = working;
        let admitted = run_stack_admit(&request).unwrap();
        assert!(admitted.decision.admitted, "{}", admitted.line);
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "-u\nbuilder\n-Y\nscratch\n"
        );
    }

    #[test]
    fn the_lock_serializes_two_decisions() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("admission.lock");
        let request = request_in(dir.path(), "4403", &["4401"]);
        let held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock)
            .unwrap();
        fs2::FileExt::lock_exclusive(&held).unwrap();
        let mut locked = AdmitRequest {
            quota_json: request.quota_json.clone(),
            quota_gpfs: None,
            lock: Some(lock.clone()),
            lock_kind: LockKind::Flock,
            lock_timeout_s: DEFAULT_LOCK_TIMEOUT_S,
            unknown_reserve: 0,
            drop_stale: false,
            footprint: request.footprint,
            job: "4404".into(),
            reservations: request.reservations.clone(),
            shared_reservations: false,
            margin: request.margin,
            live_jobs: request.live_jobs.clone(),
            live_jobs_squeue: None,
            ts: request.ts.clone(),
        };
        let reservations = locked.reservations.clone();
        let worker = std::thread::spawn(move || {
            locked.lock = Some(lock);
            run_stack_admit(&locked).unwrap().decision.admitted
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        // While the lock is held the worker has not written its reservation.
        assert!(!reservations.join("4404.json").exists());
        fs2::FileExt::unlock(&held).unwrap();
        assert!(worker.join().unwrap());
        assert!(reservations.join("4404.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_held_past_the_wait_refuses_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("admission.lock");
        let mut request = request_in(dir.path(), "4403", &["4401"]);
        request.lock = Some(lock.clone());
        request.lock_timeout_s = 1;
        // A marker proves mmlsquota never runs without the lock.
        let marker = dir.path().join("quota-ran");
        request.quota_json = None;
        let row = mmlsquota_row("scratch", "USR", ["0", "1000000", "2000000", "0"], "none");
        request.quota_gpfs = Some(GpfsQuotaSource {
            filesystem: "scratch".into(),
            user: "builder".into(),
            mmlsquota: stub(
                dir.path(),
                "mmlsquota",
                &format!(
                    "touch '{}'\nprintf '%s\\n' '{MMLSQUOTA_HEADER}' '{row}'\n",
                    marker.display()
                ),
            ),
        });
        let holder = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock)
            .unwrap();
        fs2::FileExt::lock_exclusive(&holder).unwrap();
        let start = std::time::Instant::now();
        let refused = run_stack_admit(&request).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(30));
        assert!(!refused.decision.admitted);
        assert!(refused.reservation.is_none());
        assert!(!marker.exists());
        assert!(!request.reservations.join("4403.json").exists());
        let line: Value = serde_json::from_str(&refused.line).unwrap();
        assert_eq!(line["admitted"], false);
        assert_eq!(line["job"], "4403");
        assert_eq!(line["reservation"], Value::Null);
        let refusal = line["refusal"].as_str().unwrap();
        assert!(refusal.contains("lock wait timed out"), "{refusal}");
        fs2::FileExt::unlock(&holder).unwrap();
        let admitted = run_stack_admit(&request).unwrap();
        assert!(admitted.decision.admitted, "{}", admitted.line);
        assert!(marker.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_this_accounts_alone_and_no_link_is_followed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("admission.lock");
        let mut request = request_in(dir.path(), "4403", &["4401"]);
        request.lock = Some(lock.clone());
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert!(run_stack_admit(&request).unwrap().decision.admitted);
        assert_eq!(mode(&lock), 0o600);
        // A lock an earlier run left readable by others is closed to them.
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(run_stack_admit(&request).unwrap().decision.admitted);
        assert_eq!(mode(&lock), 0o600);

        let target = dir.path().join("target");
        std::fs::write(&target, "").unwrap();
        let link = dir.path().join("link.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        request.lock = Some(link);
        let error = run_stack_admit(&request).err().expect("a link is refused");
        assert!(format!("{error:#}").contains("open --lock"), "{error:#}");

        let directory = dir.path().join("directory.lock");
        std::fs::create_dir(&directory).unwrap();
        request.lock = Some(directory);
        assert!(run_stack_admit(&request).is_err());
    }

    #[test]
    fn a_posix_record_lock_admits_and_names_itself() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &["4401"]);
        request.lock = Some(dir.path().join("admission.lock"));
        request.lock_kind = LockKind::Posix;
        let report = run_stack_admit(&request).unwrap();
        assert!(report.decision.admitted, "{}", report.line);
        assert!(dir.path().join("admission.lock").exists());
        let line: Value = serde_json::from_str(&report.line).unwrap();
        assert_eq!(line["lock_kind"], "posix");
        assert_eq!(LockKind::parse("flock").unwrap(), LockKind::Flock);
        assert!(LockKind::parse("lockf").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_scheduler_snapshot_is_taken_inside_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &[]);
        request.live_jobs = None;
        request.lock = Some(dir.path().join("admission.lock"));
        // 4401 running, 4399 gone: 4399 is stale, 4402 is an unknown writer,
        // and 4405 is a job the skip prefix leaves out.
        let args = dir.path().join("squeue-args");
        let squeue = stub(
            dir.path(),
            "squeue",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '4401:build-a\\n4402+0:build-b\\n4405:probe-x\\n'\n",
                args.display()
            ),
        );
        request.live_jobs_squeue = Some(SqueueSource {
            user: "builder".into(),
            skip: vec!["probe-".into()],
            squeue,
        });
        request.unknown_reserve = 100_000;
        let report = run_stack_admit(&request).unwrap();
        assert!(report.decision.admitted, "{}", report.line);
        assert_eq!(report.decision.reserved, 400_000);
        assert_eq!(report.decision.unknown, vec!["4402".to_string()]);
        assert_eq!(report.decision.stale.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "--all\n-h\n-t\nRUNNING\n-u\nbuilder\n-o\n%i:%j\n"
        );
        let line: Value = serde_json::from_str(&report.line).unwrap();
        assert_eq!(line["live_jobs"], json!(["4401", "4402"]));
        assert_eq!(line["live_jobs_user"], "builder");
        assert_eq!(line["live_jobs_skip"], json!(["probe-"]));
        std::fs::remove_file(request.reservations.join("4403.json")).unwrap();
        request.live_jobs_squeue.as_mut().unwrap().squeue =
            stub(dir.path(), "squeue-down", "exit 2\n");
        let refused = run_stack_admit(&request).unwrap();
        assert!(!refused.decision.admitted);
        let line: Value = serde_json::from_str(&refused.line).unwrap();
        let refusal = line["refusal"].as_str().unwrap();
        assert!(
            refusal.contains("scheduler observation failed"),
            "{refusal}"
        );
        assert!(refusal.contains("-u builder -o %i:%j exited"), "{refusal}");
    }

    #[cfg(unix)]
    #[test]
    fn a_reservation_that_is_a_link_or_not_a_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, r#"{"job":"4405","footprint":1}"#).unwrap();
        let reservations = dir.path().join("reservations");
        std::fs::create_dir(&reservations).unwrap();
        std::os::unix::fs::symlink(&outside, reservations.join("4405.json")).unwrap();
        let error = format!("{:#}", read_reservations(&reservations).unwrap_err());
        assert!(error.contains("4405.json is a symbolic link"), "{error}");
        std::fs::remove_file(reservations.join("4405.json")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("absent"), reservations.join("4406.json"))
            .unwrap();
        let error = format!("{:#}", read_reservations(&reservations).unwrap_err());
        assert!(error.contains("4406.json is a symbolic link"), "{error}");
        std::fs::remove_file(reservations.join("4406.json")).unwrap();
        std::fs::create_dir(reservations.join("4407.json")).unwrap();
        let error = format!("{:#}", read_reservations(&reservations).unwrap_err());
        assert!(error.contains("4407.json is not a regular file"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn admit_does_not_write_through_a_link_at_its_own_reservation() {
        let dir = tempfile::tempdir().unwrap();
        let request = request_in(dir.path(), "4403", &["4401"]);
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "kept").unwrap();
        std::os::unix::fs::symlink(&outside, request.reservations.join("4403.json")).unwrap();
        let error = run_stack_admit(&request).err().expect("a link is refused");
        assert!(format!("{error:#}").contains("symbolic link"), "{error:#}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "kept");
    }

    #[test]
    fn admit_replaces_the_reservation_and_leaves_no_other_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &["4401"]);
        std::fs::write(
            request.reservations.join("4403.json"),
            r#"{"job":"4403","footprint":7,"phase":"forecast"}"#,
        )
        .unwrap();
        request.lock = Some(dir.path().join("admission.lock"));
        let report = run_stack_admit(&request).unwrap();
        assert!(report.decision.admitted, "{}", report.line);
        let written = std::fs::read_to_string(request.reservations.join("4403.json")).unwrap();
        assert!(written.ends_with("}\n"), "{written}");
        let written: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(written["footprint"], 200_000);
        assert_eq!(written["phase"], "admitted");
        let mut names: Vec<String> = std::fs::read_dir(&request.reservations)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["4399.json", "4401.json", "4403.json"]);
    }

    #[test]
    fn a_malformed_reservation_is_an_error_that_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let request = request_in(dir.path(), "4403", &["4401"]);
        std::fs::write(request.reservations.join("4402.json"), r#"{"job":"4402""#).unwrap();
        let error = run_stack_admit(&request).err().expect("not a reservation");
        let error = format!("{error:#}");
        assert!(error.contains("4402.json is not JSON"), "{error}");
        assert!(!request.reservations.join("4403.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_reservations_directory_others_can_write_needs_the_shared_option() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &["4401"]);
        let mode = |mode| {
            std::fs::set_permissions(&request.reservations, std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        for open in [0o775, 0o757, 0o1777] {
            mode(open);
            let error = run_stack_admit(&request).err().expect("refused");
            let error = format!("{error:#}");
            assert!(
                error.contains("writable by its group or by others"),
                "{error}"
            );
            assert!(error.contains("--shared-reservations"), "{error}");
            assert!(!request.reservations.join("4403.json").exists());
        }
        mode(0o755);
        assert!(run_stack_admit(&request).unwrap().decision.admitted);
        std::fs::remove_file(request.reservations.join("4403.json")).unwrap();
        mode(0o775);
        request.shared_reservations = true;
        assert!(run_stack_admit(&request).unwrap().decision.admitted);
    }

    #[cfg(unix)]
    #[test]
    fn a_reservations_directory_admit_creates_is_for_this_account_to_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &[]);
        request.reservations = dir.path().join("new/reservations");
        assert!(run_stack_admit(&request).unwrap().decision.admitted);
        let mode = std::fs::metadata(&request.reservations)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o022, 0, "{mode:o}");
        assert!(request.reservations.join("4403.json").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn an_empty_scheduler_snapshot_counts_every_reservation_and_drops_none() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request_in(dir.path(), "4403", &[]);
        request.live_jobs = None;
        request.drop_stale = true;
        // Every running job is one the skip prefix leaves out.
        request.live_jobs_squeue = Some(SqueueSource {
            user: "builder".into(),
            skip: vec!["probe-".into()],
            squeue: stub(dir.path(), "squeue", "printf '4410:probe-a\\n'\n"),
        });
        let report = run_stack_admit(&request).unwrap();
        // 1,000,000 - 600,000 - 200,000 - 100,000: the budget decides.
        assert!(report.decision.admitted, "{}", report.line);
        assert_eq!(report.decision.reserved, 600_000);
        assert!(report.decision.stale.is_empty());
        assert!(request.reservations.join("4399.json").exists());
        assert!(request.reservations.join("4401.json").exists());
        let line: Value = serde_json::from_str(&report.line).unwrap();
        assert_eq!(line["live_jobs"], json!([]));
        assert_eq!(line["stale"], json!([]));
        assert!(line["live_jobs_empty"]
            .as_str()
            .unwrap()
            .contains("none is stale or removed"));

        // A snapshot that names a job behaves as it always has.
        std::fs::remove_file(request.reservations.join("4403.json")).unwrap();
        request.live_jobs_squeue.as_mut().unwrap().squeue =
            stub(dir.path(), "squeue-one", "printf '4401:build-a\\n'\n");
        let report = run_stack_admit(&request).unwrap();
        assert_eq!(report.decision.reserved, 300_000);
        assert!(!request.reservations.join("4399.json").exists());
        let line: Value = serde_json::from_str(&report.line).unwrap();
        assert!(line.get("live_jobs_empty").is_none());
    }

    #[test]
    fn a_reservation_file_naming_another_job_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("4401.json"),
            r#"{"job":"4402","footprint":1}"#,
        )
        .unwrap();
        let error = read_reservations(dir.path()).unwrap_err().to_string();
        assert!(error.contains("names job 4402, not 4401"), "{error}");
        assert!(read_reservations(&dir.path().join("absent"))
            .unwrap()
            .is_empty());
    }
}
