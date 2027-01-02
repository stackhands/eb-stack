//! `stack schedule` and `stack next`: the task graph of a shard plan on disk.
//!
//! `stack shard` writes `schedule.json` beside `plan.json`. `stack schedule`
//! compares, in the plan's weight unit, the time the fixed shards take with
//! the time workers pulling from the graph take. `stack next` is the pull: a
//! worker reports the task it ended and is told the next one, with the state
//! kept in `schedule-state.json` under a lock, so workers on several nodes
//! can share one plan directory. `stack next --retry` and `stack fill --retry`
//! return a failed task to the ready set under that same lock.
//! `stack progress` reads that state and writes nothing.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::inode_budget::LockKind;
use crate::schedule::{
    is_worker_name, simulate, static_makespan, Limits, Next, Progress, RunState, Task, TaskGraph,
    LOCK_FILE, SCHEDULE_FILE, STATE_FILE,
};
use crate::schedule_node::{Fill, Node, Profiles, Required};

/// The largest `schedule.json` or state file read: a plan of this size is
/// far past any build list, and a larger file is not a plan.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// `schedule.json` as written by `stack shard`.
#[derive(Debug, Clone, Deserialize)]
struct ScheduleFile {
    schema_version: u32,
    #[serde(default)]
    inode_budget: Option<u64>,
    tasks: Vec<Task>,
}

fn read_capped(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("{}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() > MAX_FILE_BYTES {
        bail!(
            "{} is {} bytes, over the limit of {MAX_FILE_BYTES}",
            path.display(),
            meta.len()
        );
    }
    std::fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The graph of a plan directory, its inode budget and the SHA-256 of the
/// file it came from.
fn load_graph(plan_dir: &Path) -> Result<(TaskGraph, Option<u64>, String)> {
    let path = plan_dir.join(SCHEDULE_FILE);
    let bytes = read_capped(&path)?;
    let file: ScheduleFile =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    if file.schema_version != 1 {
        bail!(
            "{} has schema_version {}, and this build reads 1",
            path.display(),
            file.schema_version
        );
    }
    let graph = TaskGraph { tasks: file.tasks };
    for task in &graph.tasks {
        if task.text.contains(['\n', '\r', '\0']) {
            bail!(
                "{}: task {} holds a line break or NUL in its line",
                path.display(),
                task.id
            );
        }
    }
    graph
        .bottom_levels()
        .map_err(|error| anyhow!("{}: {error}", path.display()))?;
    Ok((graph, file.inode_budget, sha256_hex(&bytes)))
}

/// What `stack schedule` reports.
#[derive(Debug, Clone, Serialize)]
pub struct ScheduleReport {
    /// Tasks in the graph.
    pub tasks: usize,
    /// Tasks that are shared modules.
    pub module_tasks: usize,
    /// Workers the comparison is for.
    pub workers: usize,
    /// Time of the fixed plan: prerequisites and prelude wave by wave, then
    /// the shards.
    pub static_makespan: u64,
    /// Time when workers pull from the graph.
    pub pulled_makespan: u64,
    /// No schedule on this many workers ends sooner.
    pub lower_bound: u64,
    /// Largest sum of inodes of tasks running at once.
    pub inodes_peak: u64,
    /// The budget those inodes stay under, when the plan has one.
    pub inode_budget: Option<u64>,
    /// Choices the mixed-integer program made.
    pub milp_choices: usize,
    /// The solver this build links.
    pub solver: &'static str,
    /// The run with every worker a node of `--cores` cores that
    /// `stack fill` answers, when the request names a core count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filled: Option<crate::schedule_node::FillSimulation>,
    /// Every task with its worker, start and end.
    pub slots: Vec<crate::schedule::Slot>,
}

/// The node shape `stack schedule` fills when it is given a core count.
#[derive(Debug, Clone, Default)]
pub struct ScheduleNodes {
    /// Cores of each node.
    pub cores: u32,
    /// Memory of each node in MiB.
    pub mem_mb: Option<u64>,
    /// File of scaling profiles; the default profile without it.
    pub profiles: Option<PathBuf>,
}

impl ScheduleReport {
    /// One line for the CLI.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut text = format!(
            "tasks={} modules={} workers={} static={} pulled={} bound={}",
            self.tasks,
            self.module_tasks,
            self.workers,
            self.static_makespan,
            self.pulled_makespan,
            self.lower_bound
        );
        if let Some(budget) = self.inode_budget {
            text.push_str(&format!(
                " inodes_peak={} inode_budget={budget}",
                self.inodes_peak
            ));
        }
        text.push_str(&format!(
            " milp_choices={} solver={}",
            self.milp_choices, self.solver
        ));
        if let Some(filled) = &self.filled {
            text.push_str(&format!(
                " cores={} filled_s={} built={} busy_core_s={} held_core_s={} widest={}",
                filled.cores,
                filled.makespan_s,
                filled.built,
                filled.busy_core_seconds,
                filled.held_core_seconds,
                filled.widest
            ));
        }
        text
    }
}

fn weights_of(value: &Value) -> Vec<Vec<u64>> {
    value["waves"]
        .as_array()
        .map(|waves| {
            waves
                .iter()
                .map(|wave| {
                    // A wave carries its summed weight; its modules are built
                    // one after another inside one allocation.
                    vec![wave["weight"].as_u64().unwrap_or(0)]
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Compare the fixed plan of a directory with workers pulling from its graph.
pub fn run_stack_schedule(plan_dir: &Path, workers: usize) -> Result<ScheduleReport> {
    run_stack_schedule_on(plan_dir, workers, None)
}

/// [`run_stack_schedule`], and with `nodes` also the run in which every
/// worker is a node of that shape that `stack fill` answers.
pub fn run_stack_schedule_on(
    plan_dir: &Path,
    workers: usize,
    nodes: Option<&ScheduleNodes>,
) -> Result<ScheduleReport> {
    if workers == 0 {
        return Err(crate::cli_parse::usage("--workers is at least 1"));
    }
    if nodes.is_some_and(|shape| shape.cores == 0) {
        return Err(crate::cli_parse::usage("--cores is at least 1"));
    }
    let (graph, inode_budget, _) = load_graph(plan_dir)?;
    let plan_path = plan_dir.join("plan.json");
    let plan: Value = serde_json::from_slice(&read_capped(&plan_path)?)
        .with_context(|| format!("parse {}", plan_path.display()))?;
    let mut first: Vec<u64> = Vec::new();
    for wave in weights_of(&plan["cpu_prerequisites"]) {
        first.extend(wave);
    }
    let prelude = weights_of(&plan["prelude"]);
    let shards: Vec<u64> = plan["shards"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|shard| shard["weight"].as_u64().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default();
    let concurrent = plan["max_concurrent_shards"]
        .as_u64()
        .map_or(shards.len().max(1), |n| n as usize);
    let fixed = static_makespan(&first, &prelude, &shards, workers, concurrent);
    let run = simulate(&graph, workers, inode_budget)
        .map_err(|error| anyhow!("{}: {error}", plan_dir.join(SCHEDULE_FILE).display()))?;
    let filled = match nodes {
        Some(shape) => {
            let profiles = load_profiles(shape.profiles.as_deref())?;
            let node = crate::schedule_node::Node {
                cores: shape.cores,
                mem_mb: shape.mem_mb,
                seconds_left: None,
                inode_budget,
            };
            Some(
                crate::schedule_node::simulate_fill(&graph, &profiles, workers, node).map_err(
                    |error| anyhow!("{}: {error}", plan_dir.join(SCHEDULE_FILE).display()),
                )?,
            )
        }
        None => None,
    };
    Ok(ScheduleReport {
        tasks: graph.tasks.len(),
        module_tasks: graph
            .tasks
            .iter()
            .filter(|t| t.kind == crate::schedule::TaskKind::Module)
            .count(),
        workers,
        static_makespan: fixed,
        pulled_makespan: run.makespan,
        lower_bound: graph
            .lower_bound(workers)
            .map_err(|error| anyhow!("{error}"))?,
        inodes_peak: run.inodes_peak,
        inode_budget,
        milp_choices: run.milp_choices,
        solver: crate::schedule::solver_name(),
        filled,
        slots: run.slots,
    })
}

/// What a worker reports with its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// The task built, in this many seconds when the worker timed it.
    Done {
        /// The task id.
        task: String,
        /// Seconds the build took.
        seconds: Option<u64>,
    },
    /// The task failed.
    Failed {
        /// The task id.
        task: String,
    },
}

/// One `stack next` call.
#[derive(Debug, Clone)]
pub struct NextRequest {
    /// Directory holding `schedule.json`.
    pub plan_dir: PathBuf,
    /// The asking worker.
    pub worker: String,
    /// Workers that may hold a task at once.
    pub workers: usize,
    /// What the worker ended since it last asked.
    pub report: Option<Report>,
    /// Failed tasks to return to the ready set.
    pub retry: Vec<String>,
    /// Report only; take no new task.
    pub stop: bool,
    /// The lock to take on the state.
    pub lock_kind: LockKind,
    /// Seconds to wait for the lock; 0 waits without limit.
    pub lock_wait_s: u64,
    /// RFC 3339 time written as the hand-out time. Absent is now.
    pub now: Option<String>,
}

/// The answer to one `stack next` call.
#[derive(Debug, Clone, Serialize)]
pub struct NextRun {
    /// `start`, `wait`, `complete`, `stuck` or `stopped`.
    pub status: &'static str,
    /// The task to build, on `start`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<Task>,
    /// The worker already held the task.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub resumed: bool,
    /// How the task was chosen, on `start`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<crate::schedule::Method>,
    /// Tasks that cannot build, on `stuck`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// Tasks that built so far.
    pub done: usize,
    /// Tasks that failed so far.
    pub failed: usize,
    /// Tasks held by workers after this call.
    pub running: usize,
    /// Tasks in the graph.
    pub tasks: usize,
}

impl NextRun {
    /// The process exit status for this answer.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self.status {
            "wait" => crate::schedule::WAIT_EXIT,
            "complete" => crate::schedule::COMPLETE_EXIT,
            "stuck" => crate::schedule::STUCK_EXIT,
            _ => 0,
        }
    }

    /// The line for stdout: the task id, a tab and the `eb` arguments on `start`, nothing
    /// otherwise.
    #[must_use]
    pub fn line(&self) -> Option<String> {
        self.task
            .as_ref()
            .map(|task| format!("{}\t{}", task.id, task.text))
    }

    /// One line for stderr.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut text = format!(
            "status={} done={} failed={} running={} tasks={}",
            self.status, self.done, self.failed, self.running, self.tasks
        );
        if !self.blocked.is_empty() {
            text.push_str(&format!(" blocked={}", self.blocked.join(",")));
        }
        text
    }
}

/// Answer one worker: record what it ended, hand out the next task, and
/// write the state back, all under the plan directory's lock.
pub fn run_stack_next(args: &NextRequest) -> Result<NextRun> {
    if !is_worker_name(&args.worker) {
        return Err(crate::cli_parse::usage(
            "--worker is 1 to 64 of letters, digits, '.', '_' and '-', starting with a letter or digit",
        ));
    }
    if args.workers == 0 {
        return Err(crate::cli_parse::usage("--workers is at least 1"));
    }
    let (graph, inode_budget, graph_sha256) = load_graph(&args.plan_dir)?;
    let lock_path = args.plan_dir.join(LOCK_FILE);
    let lock = open_lock(&lock_path)?;
    if !crate::inode_budget::wait_for_lock(&lock, args.lock_kind, args.lock_wait_s)? {
        bail!(
            "{} is held by another worker after {} s",
            lock_path.display(),
            args.lock_wait_s
        );
    }
    let state_path = args.plan_dir.join(STATE_FILE);
    let mut state = match std::fs::symlink_metadata(&state_path) {
        Ok(_) => {
            let state: RunState = serde_json::from_slice(&read_capped(&state_path)?)
                .with_context(|| format!("parse {}", state_path.display()))?;
            if state.schema_version != 1 {
                bail!(
                    "{} has schema_version {}, and this build reads 1",
                    state_path.display(),
                    state.schema_version
                );
            }
            if state.graph_sha256 != graph_sha256 {
                bail!(
                    "{} belongs to another {}: the plan changed after the run began. Move the state file away to start the new plan",
                    state_path.display(),
                    SCHEDULE_FILE
                );
            }
            state
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RunState {
            schema_version: 1,
            graph_sha256,
            ..RunState::default()
        },
        Err(error) => return Err(error).with_context(|| format!("{}", state_path.display())),
    };
    match &args.report {
        Some(Report::Done { task, seconds }) => state
            .report(task, &args.worker, true, *seconds)
            .map_err(|why| anyhow!("--done: {why}"))?,
        Some(Report::Failed { task }) => state
            .report(task, &args.worker, false, None)
            .map_err(|why| anyhow!("--failed: {why}"))?,
        None => {}
    }
    for task in &args.retry {
        state
            .retry(&graph, task)
            .map_err(|why| anyhow!("--retry: {why}"))?;
    }
    let now = args
        .now
        .clone()
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    // A node that asked with a lease and was lost gives its tasks back.
    state.expire(&now);
    let next = if args.stop {
        None
    } else {
        Some(
            state
                .next(
                    &graph,
                    Limits {
                        workers: args.workers,
                        inode_budget,
                    },
                    &args.worker,
                    &now,
                )
                .map_err(|error| anyhow!("{error}"))?,
        )
    };
    let text = serde_json::to_string_pretty(&state)? + "\n";
    crate::ledger::replace_file(&state_path, text.as_bytes())
        .with_context(|| format!("write {}", state_path.display()))?;
    let mut run = NextRun {
        status: "stopped",
        task: None,
        resumed: false,
        method: None,
        blocked: Vec::new(),
        done: state.done.len(),
        failed: state.failed.len(),
        running: state.running.len(),
        tasks: graph.tasks.len(),
    };
    match next {
        None => {}
        Some(Next::Start {
            task,
            method,
            resumed,
        }) => {
            run.status = "start";
            run.task = Some(graph.tasks[task].clone());
            run.method = Some(method);
            run.resumed = resumed;
        }
        Some(Next::Wait) => run.status = "wait",
        Some(Next::Complete) => run.status = "complete",
        Some(Next::Stuck { blocked }) => {
            run.status = "stuck";
            run.blocked = blocked;
        }
    }
    Ok(run)
}

/// One task a node ended, as `stack fill` is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// The task id.
    pub task: String,
    /// Whether it built.
    pub built: bool,
    /// Seconds the build took, when the node timed it.
    pub seconds: Option<u64>,
}

/// One `stack fill` call.
#[derive(Debug, Clone)]
pub struct FillRequest {
    /// Directory holding `schedule.json`.
    pub plan_dir: PathBuf,
    /// The asking node.
    pub worker: String,
    /// Cores of the node's allocation.
    pub cores: u32,
    /// Memory of the allocation in MiB.
    pub mem_mb: Option<u64>,
    /// Seconds the allocation has left.
    pub seconds_left: Option<u64>,
    /// File of scaling profiles. Absent is the default profile for all.
    pub profiles: Option<PathBuf>,
    /// What the node ended since it last asked.
    pub ended: Vec<Ended>,
    /// Failed tasks to return to the ready set.
    pub retry: Vec<String>,
    /// Report and renew only; take no new task.
    pub stop: bool,
    /// Seconds after `now` at which the node's tasks count as lost.
    pub lease_s: Option<u64>,
    /// The lock to take on the state.
    pub lock_kind: LockKind,
    /// Seconds to wait for the lock; 0 waits without limit.
    pub lock_wait_s: u64,
    /// RFC 3339 time of the call. Absent is now.
    pub now: Option<String>,
}

/// One task of a `stack fill` answer.
#[derive(Debug, Clone, Serialize)]
pub struct FillTask {
    /// The task id.
    pub id: String,
    /// Cores for the build.
    pub cores: u32,
    /// Memory in MiB set aside for it.
    pub mem_mb: u64,
    /// Expected seconds at that core count.
    pub seconds: u64,
    /// The `eb` arguments.
    pub text: String,
    /// The task builds under the CPU prefix of an accelerator plan.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cpu: bool,
}

/// The answer to one `stack fill` call.
#[derive(Debug, Clone, Serialize)]
pub struct FillRun {
    /// `start`, `wait`, `complete`, `stuck` or `stopped`.
    pub status: &'static str,
    /// The tasks to start, on `start`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub start: Vec<FillTask>,
    /// How the tasks were chosen, on `start`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<crate::schedule::Method>,
    /// Tasks that cannot start, on `stuck`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// The allocation that would do, on `stuck`, when the node is too small
    /// for every ready task.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<Required>,
    /// Tasks whose lease ended and that are handed out again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub expired: Vec<String>,
    /// Tasks that built so far.
    pub done: usize,
    /// Tasks that failed so far.
    pub failed: usize,
    /// Tasks held by nodes after this call.
    pub running: usize,
    /// Tasks in the graph.
    pub tasks: usize,
}

impl FillRun {
    /// The process exit status for this answer.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self.status {
            "wait" => crate::schedule::WAIT_EXIT,
            "complete" => crate::schedule::COMPLETE_EXIT,
            "stuck" => crate::schedule::STUCK_EXIT,
            _ => 0,
        }
    }

    /// The lines for stdout: one per task to start, holding the task id, the
    /// cores, the memory in MiB and the `eb` arguments, tab-separated.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.start
            .iter()
            .map(|t| format!("{}\t{}\t{}\t{}", t.id, t.cores, t.mem_mb, t.text))
            .collect()
    }

    /// One line for stderr.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut text = format!(
            "status={} start={} done={} failed={} running={} tasks={}",
            self.status,
            self.start.len(),
            self.done,
            self.failed,
            self.running,
            self.tasks
        );
        if !self.expired.is_empty() {
            text.push_str(&format!(" expired={}", self.expired.join(",")));
        }
        if !self.blocked.is_empty() {
            text.push_str(&format!(" blocked={}", self.blocked.join(",")));
        }
        if let Some(Required { least, most }) = &self.required {
            text.push_str(&format!(" required={},{most}", least.room));
        }
        text
    }
}

/// Read the scaling profiles of `path`, or the defaults when there is none.
fn load_profiles(path: Option<&Path>) -> Result<Profiles> {
    let Some(path) = path else {
        return Ok(Profiles::default());
    };
    let profiles: Profiles = serde_json::from_slice(&read_capped(path)?)
        .with_context(|| format!("parse {}", path.display()))?;
    if let Some(why) = profiles.problem() {
        return Err(crate::cli_parse::usage(format!(
            "{}: {why}",
            path.display()
        )));
    }
    Ok(profiles)
}

/// Answer one node: record what it ended, renew its lease, hand out the
/// tasks that fill its free cores and memory, and write the state back, all
/// under the plan directory's lock.
pub fn run_stack_fill(args: &FillRequest) -> Result<FillRun> {
    if !is_worker_name(&args.worker) {
        return Err(crate::cli_parse::usage(
            "--worker is 1 to 64 of letters, digits, '.', '_' and '-', starting with a letter or digit",
        ));
    }
    if args.cores == 0 {
        return Err(crate::cli_parse::usage("--cores is at least 1"));
    }
    let profiles = load_profiles(args.profiles.as_deref())?;
    let now = args
        .now
        .clone()
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let lease_until = match args.lease_s {
        None => None,
        Some(seconds) => {
            let at = chrono::DateTime::parse_from_rfc3339(&now)
                .map_err(|_| crate::cli_parse::usage("--now is an RFC 3339 time"))?;
            let seconds = i64::try_from(seconds)
                .ok()
                .and_then(chrono::Duration::try_seconds)
                .ok_or_else(|| crate::cli_parse::usage("--lease is too large"))?;
            let until = at
                .checked_add_signed(seconds)
                .ok_or_else(|| crate::cli_parse::usage("--lease is too large"))?;
            Some(
                until
                    .with_timezone(&chrono::Utc)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            )
        }
    };
    let (graph, inode_budget, graph_sha256) = load_graph(&args.plan_dir)?;
    let lock_path = args.plan_dir.join(LOCK_FILE);
    let lock = open_lock(&lock_path)?;
    if !crate::inode_budget::wait_for_lock(&lock, args.lock_kind, args.lock_wait_s)? {
        bail!(
            "{} is held by another worker after {} s",
            lock_path.display(),
            args.lock_wait_s
        );
    }
    let state_path = args.plan_dir.join(STATE_FILE);
    let mut state = match std::fs::symlink_metadata(&state_path) {
        Ok(_) => {
            let state: RunState = serde_json::from_slice(&read_capped(&state_path)?)
                .with_context(|| format!("parse {}", state_path.display()))?;
            if state.schema_version != 1 {
                bail!(
                    "{} has schema_version {}, and this build reads 1",
                    state_path.display(),
                    state.schema_version
                );
            }
            if state.graph_sha256 != graph_sha256 {
                bail!(
                    "{} belongs to another {}: the plan changed after the run began. Move the state file away to start the new plan",
                    state_path.display(),
                    SCHEDULE_FILE
                );
            }
            state
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RunState {
            schema_version: 1,
            graph_sha256,
            ..RunState::default()
        },
        Err(error) => return Err(error).with_context(|| format!("{}", state_path.display())),
    };
    for ended in &args.ended {
        let flag = if ended.built { "--done" } else { "--failed" };
        if !graph.tasks.iter().any(|t| t.id == ended.task) {
            bail!("{flag}: task {} is not in the plan", ended.task);
        }
        let open = !state.running.contains_key(&ended.task)
            && !state.done.contains_key(&ended.task)
            && !state.failed.contains_key(&ended.task);
        if open && ended.built {
            // The node's lease ended while it built. The module is installed,
            // so the task counts as done and is not handed out again.
            state.done.insert(
                ended.task.clone(),
                crate::schedule::Ended {
                    worker: args.worker.clone(),
                    seconds: ended.seconds,
                },
            );
            continue;
        }
        if open {
            continue;
        }
        state
            .report(&ended.task, &args.worker, ended.built, ended.seconds)
            .map_err(|why| anyhow!("{flag}: {why}"))?;
    }
    for task in &args.retry {
        state
            .retry(&graph, task)
            .map_err(|why| anyhow!("--retry: {why}"))?;
    }
    let expired = state.expire(&now);
    if let Some(until) = &lease_until {
        state.renew(&args.worker, until);
    }
    let fill = if args.stop {
        None
    } else {
        Some(
            state
                .fill(
                    &graph,
                    &profiles,
                    Node {
                        cores: args.cores,
                        mem_mb: args.mem_mb,
                        seconds_left: args.seconds_left,
                        inode_budget,
                    },
                    &args.worker,
                    &now,
                    lease_until.as_deref(),
                )
                .map_err(|error| anyhow!("{error}"))?,
        )
    };
    let text = serde_json::to_string_pretty(&state)? + "\n";
    crate::ledger::replace_file(&state_path, text.as_bytes())
        .with_context(|| format!("write {}", state_path.display()))?;
    let mut run = FillRun {
        status: "stopped",
        start: Vec::new(),
        method: None,
        blocked: Vec::new(),
        required: None,
        expired,
        done: state.done.len(),
        failed: state.failed.len(),
        running: state.running.len(),
        tasks: graph.tasks.len(),
    };
    match fill {
        None => {}
        Some(Fill::Start { placements, method }) => {
            run.status = "start";
            run.method = Some(method);
            run.start = placements
                .iter()
                .map(|p| {
                    let task = &graph.tasks[p.task];
                    FillTask {
                        id: p.id.clone(),
                        cores: p.cores,
                        mem_mb: p.mem_mb,
                        seconds: p.seconds,
                        text: task.text.clone(),
                        cpu: task.cpu,
                    }
                })
                .collect();
        }
        Some(Fill::Wait) => run.status = "wait",
        Some(Fill::Complete) => run.status = "complete",
        Some(Fill::Stuck { blocked, required }) => {
            run.status = "stuck";
            run.blocked = blocked;
            run.required = required;
        }
    }
    Ok(run)
}

impl Progress {
    /// One tab-separated line per task: id, status, worker, retries and
    /// seconds. An absent worker or seconds is `-`.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.tasks
            .iter()
            .map(|task| {
                let worker = task.worker.as_deref().unwrap_or("-");
                let seconds = task
                    .seconds
                    .map_or_else(|| "-".to_string(), |seconds| seconds.to_string());
                format!(
                    "{}\t{}\t{worker}\t{}\t{seconds}",
                    task.id,
                    task.status.as_str(),
                    task.retries
                )
            })
            .collect()
    }

    /// One line of counts for stderr.
    #[must_use]
    pub fn summary(&self) -> String {
        let c = &self.counts;
        format!(
            "tasks={} done={} running={} failed={} ready={} waiting={} blocked={}",
            self.total, c.done, c.running, c.failed, c.ready, c.waiting, c.blocked
        )
    }
}

/// Report where each task of a plan directory stands.
///
/// Reads `schedule.json` and `schedule-state.json`. A plan without a state
/// file has not started. The call takes no lock and writes nothing.
pub fn run_stack_progress(plan_dir: &Path) -> Result<Progress> {
    let (graph, _, graph_sha256) = load_graph(plan_dir)?;
    let state_path = plan_dir.join(STATE_FILE);
    let state = match std::fs::symlink_metadata(&state_path) {
        Ok(_) => {
            let state: RunState = serde_json::from_slice(&read_capped(&state_path)?)
                .with_context(|| format!("parse {}", state_path.display()))?;
            if state.schema_version != 1 {
                bail!(
                    "{} has schema_version {}, and this build reads 1",
                    state_path.display(),
                    state.schema_version
                );
            }
            if state.graph_sha256 != graph_sha256 {
                bail!(
                    "{} belongs to another {}: the plan changed after the run began. Move the state file away to start the new plan",
                    state_path.display(),
                    SCHEDULE_FILE
                );
            }
            state
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RunState {
            schema_version: 1,
            graph_sha256,
            ..RunState::default()
        },
        Err(error) => return Err(error).with_context(|| format!("{}", state_path.display())),
    };
    state
        .progress(&graph)
        .map_err(|error| anyhow!("{}: {error}", plan_dir.display()))
}

/// Open the lock file without following a symbolic link at its name.
fn open_lock(path: &Path) -> Result<std::fs::File> {
    let file = crate::classified_open::open_classified_regular(
        path,
        crate::classified_open::ClassifiedOpen {
            access: crate::classified_open::Access::ReadWrite,
            truncate: false,
            create: Some(crate::classified_open::ClassifiedCreate {
                access: crate::classified_open::Access::ReadWrite,
                mode: crate::classified_open::OPEN_OPTIONS_DEFAULT_MODE,
            }),
        },
    )
    .with_context(|| format!("open {}", path.display()))?;
    if !file.metadata()?.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::TaskKind;

    fn task(id: &str, weight: u64, needs: &[&str]) -> Task {
        Task {
            id: id.to_string(),
            kind: if id.starts_with("M:") {
                TaskKind::Module
            } else {
                TaskKind::Line
            },
            line: None,
            module: id.to_string(),
            text: format!("{id}.eb --robot"),
            modules: vec![id.to_string()],
            weight,
            inodes: 100,
            needs: needs.iter().map(|n| (*n).to_string()).collect(),
            exclusive: false,
            cpu: false,
        }
    }

    fn plan_dir(name: &str, tasks: &[Task], budget: Option<u64>) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "eb-stack-schedule-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let schedule = serde_json::json!({
            "schema_version": 1,
            "inode_budget": budget,
            "tasks": tasks,
        });
        std::fs::write(
            dir.join(SCHEDULE_FILE),
            serde_json::to_string_pretty(&schedule).unwrap(),
        )
        .unwrap();
        let plan = serde_json::json!({
            "prelude": {"waves": [{"weight": 10}]},
            "shards": [{"weight": 60}, {"weight": 40}],
            "max_concurrent_shards": 2,
        });
        std::fs::write(dir.join("plan.json"), plan.to_string()).unwrap();
        dir
    }

    fn ask(dir: &Path, worker: &str, report: Option<Report>) -> NextRun {
        run_stack_next(&NextRequest {
            plan_dir: dir.to_path_buf(),
            worker: worker.to_string(),
            workers: 2,
            report,
            retry: Vec::new(),
            stop: false,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: Some("2026-01-01T00:00:00Z".to_string()),
        })
        .unwrap()
    }

    #[test]
    fn two_workers_pull_a_plan_to_completion_through_the_state_file() {
        let tasks = [
            task("M:s", 10, &[]),
            task("L1", 20, &["M:s"]),
            task("L2", 20, &["M:s"]),
            task("L3", 60, &[]),
        ];
        let dir = plan_dir("pull", &tasks, None);
        let a = ask(&dir, "w1", None);
        assert_eq!(a.status, "start");
        assert_eq!(a.line().as_deref(), Some("L3\tL3.eb --robot"));
        let b = ask(&dir, "w2", None);
        assert_eq!(b.task.as_ref().map(|t| t.id.as_str()), Some("M:s"));
        let c = ask(
            &dir,
            "w2",
            Some(Report::Done {
                task: "M:s".into(),
                seconds: Some(9),
            }),
        );
        assert_eq!(c.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        let d = ask(
            &dir,
            "w2",
            Some(Report::Done {
                task: "L1".into(),
                seconds: None,
            }),
        );
        assert_eq!(d.task.as_ref().map(|t| t.id.as_str()), Some("L2"));
        let e = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "L3".into(),
                seconds: None,
            }),
        );
        assert_eq!(e.status, "wait");
        assert_eq!(e.exit_code(), crate::schedule::WAIT_EXIT);
        let f = ask(
            &dir,
            "w2",
            Some(Report::Done {
                task: "L2".into(),
                seconds: None,
            }),
        );
        assert_eq!(f.status, "complete");
        assert_eq!((f.done, f.running, f.tasks), (4, 0, 4));
        let state: RunState =
            serde_json::from_slice(&std::fs::read(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(state.done["M:s"].seconds, Some(9));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_state_of_another_plan_is_refused() {
        let dir = plan_dir("changed", &[task("L1", 1, &[])], None);
        assert_eq!(ask(&dir, "w1", None).status, "start");
        let other = serde_json::json!({
            "schema_version": 1,
            "tasks": [task("L1", 2, &[])],
        });
        std::fs::write(dir.join(SCHEDULE_FILE), other.to_string()).unwrap();
        let error = run_stack_next(&NextRequest {
            plan_dir: dir.clone(),
            worker: "w1".into(),
            workers: 1,
            report: None,
            retry: Vec::new(),
            stop: false,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: None,
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("the plan changed"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bad_worker_name_and_a_line_break_in_a_task_are_refused() {
        let dir = plan_dir("names", &[task("L1", 1, &[])], None);
        let mut request = NextRequest {
            plan_dir: dir.clone(),
            worker: "../x".into(),
            workers: 1,
            report: None,
            retry: Vec::new(),
            stop: false,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: None,
        };
        assert!(run_stack_next(&request).is_err());
        assert!(!dir.join(STATE_FILE).exists());
        let mut bad = task("L1", 1, &[]);
        bad.text = "a.eb\nb.eb --hooks=x.py".into();
        let schedule = serde_json::json!({"schema_version": 1, "tasks": [bad]});
        std::fs::write(dir.join(SCHEDULE_FILE), schedule.to_string()).unwrap();
        request.worker = "w1".into();
        let error = run_stack_next(&request).unwrap_err();
        assert!(format!("{error:#}").contains("line break"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_report_compares_the_fixed_plan_with_the_pulled_one() {
        let tasks = [
            task("M:s", 10, &[]),
            task("L1", 20, &["M:s"]),
            task("L2", 20, &["M:s"]),
            task("L3", 60, &[]),
        ];
        let dir = plan_dir("report", &tasks, Some(250));
        let report = run_stack_schedule(&dir, 2).unwrap();
        // Fixed: prelude 10, then shards of 60 and 40 side by side.
        assert_eq!(report.static_makespan, 70);
        assert_eq!(report.pulled_makespan, 60);
        assert_eq!(report.lower_bound, 60);
        assert!(report.inodes_peak <= 250);
        assert!(report
            .summary()
            .starts_with("tasks=4 modules=1 workers=2 static=70 pulled=60 bound=60"));
        assert!(report.filled.is_none());
        assert!(!report.summary().contains("filled_s="));
        let nodes = ScheduleNodes {
            cores: 8,
            ..ScheduleNodes::default()
        };
        let wide = run_stack_schedule_on(&dir, 2, Some(&nodes)).unwrap();
        let filled = wide.filled.as_ref().unwrap();
        assert_eq!(filled.built, 4);
        assert!(filled.makespan_s < wide.pulled_makespan, "{filled:?}");
        assert!(wide.summary().contains(" cores=8 filled_s="));
        assert!(run_stack_schedule_on(&dir, 2, Some(&ScheduleNodes::default())).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn open_lock_keeps_an_existing_mode_and_matches_the_default_create_mode() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&existing)
            .unwrap();
        let before = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        open_lock(&existing).unwrap();
        let after = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, before);
        let created = dir.path().join("created");
        let reference = dir.path().join("reference");
        open_lock(&created).unwrap();
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&reference)
            .unwrap();
        let got = std::fs::metadata(&created).unwrap().permissions().mode() & 0o777;
        let expect = std::fs::metadata(&reference).unwrap().permissions().mode() & 0o777;
        assert_eq!(got, expect);
    }

    #[cfg(unix)]
    #[test]
    fn open_lock_refuses_a_fifo_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("lock");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let message = format!("{:#}", open_lock(&fifo).unwrap_err());
            let _ = send.send(message);
        });
        let message = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("open_lock returns on a FIFO");
        assert!(message.contains("not a regular file"), "{message}");
    }

    fn retry_next(
        dir: &Path,
        worker: &str,
        report: Option<Report>,
        retry: &[&str],
    ) -> Result<NextRun> {
        run_stack_next(&NextRequest {
            plan_dir: dir.to_path_buf(),
            worker: worker.to_string(),
            workers: 2,
            report,
            retry: retry.iter().map(|t| (*t).to_string()).collect(),
            stop: false,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: Some("2026-01-01T00:00:00Z".to_string()),
        })
    }

    fn retry_fill(dir: &Path, worker: &str, ended: Vec<Ended>, retry: &[&str]) -> Result<FillRun> {
        run_stack_fill(&FillRequest {
            plan_dir: dir.to_path_buf(),
            worker: worker.to_string(),
            cores: 8,
            mem_mb: None,
            seconds_left: None,
            profiles: None,
            ended,
            retry: retry.iter().map(|t| (*t).to_string()).collect(),
            stop: false,
            lease_s: None,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: Some("2026-01-01T00:00:00Z".to_string()),
        })
    }

    fn state_bytes(dir: &Path) -> Vec<u8> {
        std::fs::read(dir.join(STATE_FILE)).unwrap()
    }

    #[test]
    fn a_failed_task_returns_to_the_ready_set_on_retry() {
        let tasks = [
            task("M:s", 10, &[]),
            task("L1", 20, &["M:s"]),
            task("L3", 100, &[]),
        ];
        let dir = plan_dir("retry", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("L3")
        );
        let next = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "L3".into(),
                seconds: None,
            }),
        );
        assert_eq!(next.task.as_ref().map(|t| t.id.as_str()), Some("M:s"));
        let failed = ask(&dir, "w1", Some(Report::Failed { task: "M:s".into() }));
        assert_eq!(failed.status, "stuck");
        let again = retry_next(&dir, "w1", None, &["M:s"]).unwrap();
        assert_eq!(again.status, "start");
        assert_eq!(again.task.as_ref().map(|t| t.id.as_str()), Some("M:s"));
        assert_eq!(again.failed, 0);
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert_eq!(state.retries.get("M:s"), Some(&1));
        assert!(state.done.contains_key("L3"));
        assert!(!state.failed.contains_key("M:s"));
        let done = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "M:s".into(),
                seconds: None,
            }),
        );
        assert_eq!(done.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        let after: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert!(after.done.contains_key("L3"));
        assert!(after.done.contains_key("M:s"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_retry_of_a_task_that_is_not_failed_leaves_the_state_unchanged() {
        let tasks = [task("L1", 10, &[]), task("L2", 5, &[])];
        let dir = plan_dir("retry-refused", &tasks, None);
        assert_eq!(ask(&dir, "w1", None).status, "start");
        let before = state_bytes(&dir);
        let held = retry_next(&dir, "w2", None, &["L1"]).unwrap_err();
        assert!(
            format!("{held:#}").contains("is held by w1, not failed"),
            "{held:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let open = retry_next(&dir, "w2", None, &["L2"]).unwrap_err();
        assert!(format!("{open:#}").contains("is not failed"), "{open:#}");
        assert_eq!(state_bytes(&dir), before);
        let unknown = retry_next(&dir, "w2", None, &["L9"]).unwrap_err();
        assert!(
            format!("{unknown:#}").contains("is not in the plan"),
            "{unknown:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let done = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "L1".into(),
                seconds: None,
            }),
        );
        assert_eq!(done.done, 1);
        let before = state_bytes(&dir);
        let refused = retry_next(&dir, "w1", None, &["L1"]).unwrap_err();
        assert!(
            format!("{refused:#}").contains("is done, not failed"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fill_returns_a_failed_task_to_the_ready_set_on_retry() {
        let tasks = [task("L1", 10, &[]), task("L2", 5, &["L1"])];
        let dir = plan_dir("fill-retry", &tasks, None);
        let first = retry_fill(&dir, "n1", Vec::new(), &[]).unwrap();
        assert_eq!(first.status, "start");
        let failed = retry_fill(
            &dir,
            "n1",
            vec![Ended {
                task: "L1".into(),
                built: false,
                seconds: None,
            }],
            &[],
        )
        .unwrap();
        assert_eq!(failed.failed, 1);
        let again = retry_fill(&dir, "n1", Vec::new(), &["L1"]).unwrap();
        assert_eq!(again.status, "start");
        assert_eq!(again.failed, 0);
        assert_eq!(again.start.first().map(|t| t.id.as_str()), Some("L1"));
        let before = state_bytes(&dir);
        let held = retry_fill(&dir, "n2", Vec::new(), &["L1"]).unwrap_err();
        assert!(format!("{held:#}").contains("not failed"), "{held:#}");
        assert_eq!(state_bytes(&dir), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_report_and_a_retry_in_one_call_return_the_task() {
        let tasks = [task("M:s", 10, &[]), task("L1", 20, &["M:s"])];
        let dir = plan_dir("retry-same-call", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("M:s")
        );
        let again = retry_next(
            &dir,
            "w1",
            Some(Report::Failed { task: "M:s".into() }),
            &["M:s"],
        )
        .unwrap();
        assert_eq!(again.status, "start");
        assert_eq!(again.task.as_ref().map(|t| t.id.as_str()), Some("M:s"));
        assert_eq!(again.failed, 0);
        assert_eq!(again.running, 1);
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert_eq!(state.retries.get("M:s"), Some(&1));
        assert!(state.done.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refused_retry_writes_neither_the_retry_nor_the_report() {
        let tasks = [task("L1", 10, &[]), task("L2", 5, &[])];
        let dir = plan_dir("retry-report", &tasks, None);
        assert_eq!(ask(&dir, "w1", None).status, "start");
        let before = state_bytes(&dir);
        let refused = retry_next(
            &dir,
            "w1",
            Some(Report::Done {
                task: "L1".into(),
                seconds: Some(3),
            }),
            &["L1"],
        )
        .unwrap_err();
        assert!(
            format!("{refused:#}").contains("is done, not failed"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let fresh = plan_dir("retry-unknown", &tasks, None);
        let missing = retry_next(&fresh, "w1", None, &["nope"]).unwrap_err();
        assert!(
            format!("{missing:#}").contains("is not in the plan"),
            "{missing:#}"
        );
        assert!(!fresh.join(STATE_FILE).exists());
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&fresh).unwrap();
    }

    #[test]
    fn a_second_retry_counts_two_and_a_done_task_stays_done() {
        let tasks = [task("M:s", 10, &[]), task("L1", 20, &["M:s"])];
        let dir = plan_dir("retry-twice", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("M:s")
        );
        let first = retry_next(
            &dir,
            "w1",
            Some(Report::Failed { task: "M:s".into() }),
            &["M:s"],
        )
        .unwrap();
        assert_eq!(first.task.as_ref().map(|t| t.id.as_str()), Some("M:s"));
        let second = retry_next(
            &dir,
            "w1",
            Some(Report::Failed { task: "M:s".into() }),
            &["M:s"],
        )
        .unwrap();
        assert_eq!(second.task.as_ref().map(|t| t.id.as_str()), Some("M:s"));
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert_eq!(state.retries.get("M:s"), Some(&2));
        assert!(state.done.is_empty());
        assert!(!state.running.contains_key("L1"));
        let done = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "M:s".into(),
                seconds: None,
            }),
        );
        assert_eq!(done.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        let before = state_bytes(&dir);
        let refused = retry_next(&dir, "w2", None, &["M:s"]).unwrap_err();
        assert!(
            format!("{refused:#}").contains("is done, not failed"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let state: RunState = serde_json::from_slice(&before).unwrap();
        assert!(state.done.contains_key("M:s"));
        assert_eq!(state.retries.get("M:s"), Some(&2));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn one_refusal_in_a_retry_list_leaves_the_state_unchanged() {
        let tasks = [task("M:s", 10, &[]), task("L1", 20, &["M:s"])];
        let dir = plan_dir("retry-list", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("M:s")
        );
        let failed = ask(&dir, "w1", Some(Report::Failed { task: "M:s".into() }));
        assert_eq!(failed.status, "stuck");
        let before = state_bytes(&dir);
        let refused = retry_next(&dir, "w1", None, &["M:s", "nope"]).unwrap_err();
        assert!(
            format!("{refused:#}").contains("is not in the plan"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_retry_leaves_a_succeeded_task_done() {
        let tasks = [task("M:s", 10, &[]), task("L1", 20, &["M:s"])];
        let dir = plan_dir("retry-keeps-done", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("M:s")
        );
        let started = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "M:s".into(),
                seconds: Some(4),
            }),
        );
        assert_eq!(started.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        let failed = ask(&dir, "w1", Some(Report::Failed { task: "L1".into() }));
        assert_eq!(failed.status, "stuck");
        let again = retry_next(&dir, "w2", None, &["L1"]).unwrap();
        assert_eq!(again.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        assert_eq!(again.running, 1);
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert_eq!(state.done["M:s"].worker, "w1");
        assert_eq!(state.done["M:s"].seconds, Some(4));
        assert!(!state.failed.contains_key("M:s"));
        assert!(!state.failed.contains_key("L1"));
        assert_eq!(state.retries.get("L1"), Some(&1));
        assert_eq!(state.running["L1"].worker, "w2");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_second_retry_records_two_and_keeps_a_done_task() {
        let tasks = [
            task("L1", 30, &[]),
            task("L2", 10, &[]),
            task("L3", 5, &["L1"]),
        ];
        let dir = plan_dir("retry-count", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("L1")
        );
        let before = state_bytes(&dir);
        let open = retry_next(&dir, "w2", None, &["L2"]).unwrap_err();
        assert!(format!("{open:#}").contains("is not failed"), "{open:#}");
        assert_eq!(state_bytes(&dir), before);
        let failed = ask(&dir, "w1", Some(Report::Failed { task: "L1".into() }));
        assert_eq!(failed.task.as_ref().map(|t| t.id.as_str()), Some("L2"));
        let done = ask(
            &dir,
            "w1",
            Some(Report::Done {
                task: "L2".into(),
                seconds: Some(7),
            }),
        );
        assert_eq!(done.status, "stuck");
        assert_eq!(done.blocked, vec!["L3".to_string()]);
        let first = retry_next(&dir, "w2", None, &["L1"]).unwrap();
        assert_eq!(first.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        assert_eq!(first.failed, 0);
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert_eq!(state.retries.get("L1"), Some(&1));
        assert_eq!(state.done["L2"].seconds, Some(7));
        assert!(!state.done.contains_key("L1"));
        assert!(!state.done.contains_key("L3"));
        let failed_again = ask(&dir, "w2", Some(Report::Failed { task: "L1".into() }));
        assert_eq!(failed_again.status, "stuck");
        let second = retry_next(&dir, "w2", None, &["L1"]).unwrap();
        assert_eq!(second.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert_eq!(state.retries.get("L1"), Some(&2));
        assert_eq!(state.retries.get("L2"), None);
        assert_eq!(state.done["L2"].seconds, Some(7));
        assert_eq!(state.done.len(), 1);
        assert!(state.failed.is_empty());
        let kept = state_bytes(&dir);
        let refused = retry_next(&dir, "w1", None, &["L2"]).unwrap_err();
        assert!(
            format!("{refused:#}").contains("is done, not failed"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), kept);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stuck_fill_names_the_allocation_that_would_do() {
        let tasks = [task("L1", 10, &[]), task("L2", 1000, &["L1"])];
        let dir = plan_dir("fill-required", &tasks, None);
        let run = run_stack_fill(&FillRequest {
            plan_dir: dir.clone(),
            worker: "n1".to_string(),
            cores: 2,
            mem_mb: Some(1024),
            seconds_left: Some(600),
            profiles: None,
            ended: Vec::new(),
            retry: Vec::new(),
            stop: false,
            lease_s: None,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: Some("2026-01-01T00:00:00Z".to_string()),
        })
        .unwrap();
        // L2 takes 1000 s on one core, and the shortage is memory.
        assert_eq!(
            serde_json::to_value(&run).unwrap()["required"],
            serde_json::json!({
                "least": {"id": "L1", "cores": 1, "mem_mb": 3072, "seconds": 10},
                "most": {"cores": 1, "mem_mb": 3072, "seconds": 1000},
            })
        );
        assert_eq!(
            run.summary(),
            "status=stuck start=0 done=0 failed=0 running=0 tasks=2 blocked=L1,L2 required=1:3072:10,1:3072:1000"
        );
        let start = retry_fill(&dir, "n2", Vec::new(), &[]).unwrap();
        assert_eq!(start.status, "start");
        assert!(serde_json::to_value(&start)
            .unwrap()
            .get("required")
            .is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fill_refuses_a_retry_of_a_task_that_is_not_failed() {
        let tasks = [task("L1", 10, &[]), task("L2", 5, &["L1"])];
        let dir = plan_dir("fill-retry-refused", &tasks, None);
        let first = retry_fill(&dir, "n1", Vec::new(), &[]).unwrap();
        assert_eq!(first.start.first().map(|t| t.id.as_str()), Some("L1"));
        let before = state_bytes(&dir);
        let open = retry_fill(&dir, "n2", Vec::new(), &["L2"]).unwrap_err();
        assert!(format!("{open:#}").contains("is not failed"), "{open:#}");
        assert_eq!(state_bytes(&dir), before);
        let unknown = retry_fill(&dir, "n2", Vec::new(), &["L9"]).unwrap_err();
        assert!(
            format!("{unknown:#}").contains("is not in the plan"),
            "{unknown:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let done = retry_fill(
            &dir,
            "n1",
            vec![Ended {
                task: "L1".into(),
                built: true,
                seconds: Some(2),
            }],
            &[],
        )
        .unwrap();
        assert_eq!(done.done, 1);
        let before = state_bytes(&dir);
        let refused = retry_fill(&dir, "n2", Vec::new(), &["L1"]).unwrap_err();
        assert!(
            format!("{refused:#}").contains("is done, not failed"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let state: RunState = serde_json::from_slice(&before).unwrap();
        assert!(state.done.contains_key("L1"));
        assert!(state.retries.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refused_retry_in_the_same_list_leaves_the_state_unchanged() {
        let tasks = [task("L1", 10, &[]), task("L2", 5, &[])];
        let dir = plan_dir("retry-atomic", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("L1")
        );
        let failed = ask(&dir, "w1", Some(Report::Failed { task: "L1".into() }));
        assert_eq!(failed.task.as_ref().map(|t| t.id.as_str()), Some("L2"));
        let before = state_bytes(&dir);
        let refused = retry_next(&dir, "w1", None, &["L1", "L2"]).unwrap_err();
        assert!(
            format!("{refused:#}").contains("is held by w1"),
            "{refused:#}"
        );
        assert_eq!(state_bytes(&dir), before);
        let state: RunState = serde_json::from_slice(&before).unwrap();
        assert!(state.failed.contains_key("L1"));
        assert!(state.done.is_empty());
        assert!(state.retries.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_retry_with_stop_returns_the_failed_task_and_hands_out_nothing() {
        let tasks = [task("L1", 10, &[]), task("L2", 5, &["L1"])];
        let dir = plan_dir("retry-stop", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("L1")
        );
        let failed = ask(&dir, "w1", Some(Report::Failed { task: "L1".into() }));
        assert_eq!(failed.status, "stuck");
        let stopped = run_stack_next(&NextRequest {
            plan_dir: dir.clone(),
            worker: "w1".to_string(),
            workers: 2,
            report: None,
            retry: vec!["L1".to_string()],
            stop: true,
            lock_kind: LockKind::Flock,
            lock_wait_s: 5,
            now: Some("2026-01-01T00:00:00Z".to_string()),
        })
        .unwrap();
        assert_eq!(stopped.status, "stopped");
        assert_eq!((stopped.failed, stopped.done, stopped.running), (0, 0, 0));
        let state: RunState = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        assert!(state.failed.is_empty());
        assert!(state.running.is_empty());
        assert_eq!(state.retries.get("L1"), Some(&1));
        let again = ask(&dir, "w1", None);
        assert_eq!(again.task.as_ref().map(|t| t.id.as_str()), Some("L1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_refused_retry_does_not_rewrite_a_compact_state_file() {
        let tasks = [task("L1", 2, &[]), task("L2", 1, &["L1"])];
        let dir = plan_dir("retry-compact", &tasks, None);
        assert_eq!(
            ask(&dir, "w1", None).task.as_ref().map(|t| t.id.as_str()),
            Some("L1")
        );
        let path = dir.join(STATE_FILE);
        let value: serde_json::Value = serde_json::from_slice(&state_bytes(&dir)).unwrap();
        let compact = serde_json::to_vec(&value).unwrap();
        std::fs::write(&path, &compact).unwrap();
        for (id, needle) in [
            ("L1", "held by w1, not failed"),
            ("L2", "not failed"),
            ("missing", "not in the plan"),
        ] {
            let error = retry_next(&dir, "w2", None, &[id]).unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains(needle), "{id}: {text}");
            assert_eq!(state_bytes(&dir), compact, "{id}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
