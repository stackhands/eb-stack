//! Schedule a build list as a task graph that workers pull from.
//!
//! `stack shard` fixes the split once: a prelude every shard waits for, then
//! `shards` lists that never trade work. This module keeps the same safety
//! rule, that no two units build the same module, at a finer grain and leaves
//! the assignment open until a worker is free.
//!
//! A task is one build-list line or one shared module. A module that two or
//! more lines need, and that is no line's own module, is a task of its own;
//! every other module belongs to the one line that needs it and is built by
//! that line's `eb --robot`. A task needs the tasks that own the modules in
//! its closure. A line starts as soon as the tasks it needs are done, not
//! when a whole prelude is.
//!
//! Which ready tasks start is decided each time a worker is free, on the
//! state at that moment. The choice maximises the summed priority of the
//! started tasks under the number of free workers and the inodes the scratch
//! quota still allows. A task's priority is its bottom level, the longest
//! weighted path from it to the end of the graph, so the critical path goes
//! first. When the free inodes do not bind, the highest priorities are the
//! optimum and no solver runs. When they bind the choice is a knapsack with
//! two constraints, solved as a mixed-integer program.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::shard::LineClosure;

/// The task graph `stack shard` writes beside `plan.json`.
pub const SCHEDULE_FILE: &str = "schedule.json";
/// Where a run of the graph stands, beside the graph.
pub const STATE_FILE: &str = "schedule-state.json";
/// The lock workers take to change the state.
pub const LOCK_FILE: &str = "schedule-state.lock";
/// Exit status of `stack next` when nothing can start yet.
pub const WAIT_EXIT: i32 = 75;
/// Exit status of `stack next` when every task built.
pub const COMPLETE_EXIT: i32 = 76;
/// Exit status of `stack next` when the tasks left wait on a failed task.
pub const STUCK_EXIT: i32 = 77;

/// What a task builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskKind {
    /// A module two or more lines need, built before each of them.
    Module,
    /// A build-list line, with the modules no other line needs.
    Line,
}

/// One unit of work a worker runs with one `eb` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    /// `L` and the line number for a line, `M:` and the module name for a
    /// shared module, as in `L12` and `M:GCCcore/14.3.0`.
    pub id: String,
    /// Line or shared module.
    pub kind: TaskKind,
    /// 1-based build-list line number of a line task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The module the task is named for: the line's own, or the shared one.
    pub module: String,
    /// The `eb` arguments, as a build-list line.
    pub text: String,
    /// The modules the task builds, dependencies first.
    pub modules: Vec<String>,
    /// Sum of the weights of `modules`.
    pub weight: u64,
    /// Peak scratch inodes while the task runs.
    pub inodes: u64,
    /// Ids of the tasks that have to be done first.
    pub needs: Vec<String>,
    /// The task runs with no other task: its closure is unknown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exclusive: bool,
    /// The task builds under the CPU prefix of an accelerator plan.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cpu: bool,
}

/// The tasks of one build list, in an order that respects `needs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskGraph {
    /// Every task once.
    pub tasks: Vec<Task>,
}

/// One line as the graph builder reads it.
#[derive(Debug, Clone)]
pub struct LineInput<'a> {
    /// 1-based line number in the build list.
    pub number: usize,
    /// The line as written.
    pub text: &'a str,
    /// What the line would build.
    pub closure: &'a LineClosure,
    /// The closure could not be computed, so nothing may run beside the line.
    pub exclusive: bool,
    /// The line builds under the CPU prefix of an accelerator plan.
    pub cpu: bool,
}

/// Why a graph or a choice cannot be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    /// The `needs` edges form a cycle through this task.
    #[error("the tasks form a dependency cycle through {0}")]
    Cycle(String),
    /// A task names a task the graph does not have.
    #[error("task {task} needs {needs}, which is not in the graph")]
    UnknownTask {
        /// The task with the edge.
        task: String,
        /// The id the edge names.
        needs: String,
    },
    /// Two tasks share an id.
    #[error("task id {0} is used twice")]
    DuplicateTask(String),
    /// A ready task needs more inodes than the budget ever has free.
    #[error("task {task} needs {inodes} inodes and the budget is {budget}")]
    NeverFits {
        /// The task.
        task: String,
        /// Its peak inodes.
        inodes: u64,
        /// The whole budget.
        budget: u64,
    },
    /// The solver did not return a choice.
    #[error("the dispatch model was not solved: {0}")]
    Solver(String),
}

/// The id of a line task.
#[must_use]
pub fn line_id(number: usize) -> String {
    format!("L{number}")
}

/// The id of a shared-module task.
#[must_use]
pub fn module_id(module: &str) -> String {
    format!("M:{module}")
}

/// Build the task graph of a build list.
///
/// `order` is a dependency order over the modules the closures name; a task's
/// modules are written in it. `deps` gives each module's direct dependencies,
/// which is how a shared module finds the tasks it waits for. A module in
/// `lifted` is a task of its own even when one line needs it, and is marked
/// as built under the CPU prefix. `weight` is a module's build time, `inodes` the
/// peak scratch inodes of a task that builds the given modules, and
/// `module_line` the `eb` arguments that build a shared module by itself.
///
/// An exclusive line needs every task that is not exclusive and every
/// exclusive line before it, so it runs after the rest with nothing beside it.
#[must_use]
pub fn build_graph(
    lines: &[LineInput<'_>],
    order: &[String],
    deps: &BTreeMap<String, BTreeSet<String>>,
    lifted: &BTreeSet<String>,
    weight: &dyn Fn(&str) -> u64,
    inodes: &dyn Fn(&[String]) -> u64,
    module_line: &dyn Fn(&str) -> String,
) -> TaskGraph {
    let position: BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(i, m)| (m.as_str(), i))
        .collect();
    let in_order = |modules: &mut Vec<String>| {
        modules.sort_by(|a, b| {
            let pa = position.get(a.as_str()).copied().unwrap_or(usize::MAX);
            let pb = position.get(b.as_str()).copied().unwrap_or(usize::MAX);
            pa.cmp(&pb).then_with(|| a.cmp(b))
        });
    };

    // The first line that names a module as its own builds it.
    let mut root_owner: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, line) in lines.iter().enumerate() {
        root_owner.entry(line.closure.root.as_str()).or_insert(i);
    }
    let mut needed_by: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for (i, line) in lines.iter().enumerate() {
        for module in &line.closure.to_build {
            needed_by.entry(module.as_str()).or_default().insert(i);
        }
    }
    let shared: BTreeSet<&str> = needed_by
        .iter()
        .filter(|(module, users)| {
            (users.len() > 1 || lifted.contains(**module)) && !root_owner.contains_key(*module)
        })
        .map(|(module, _)| *module)
        .collect();

    // A shared module needs the owners of the modules it depends on, directly
    // or through others, that are still to build.
    let mut closure_of_shared: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for &module in &shared {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut stack: Vec<&str> = deps
            .get(module)
            .map(|set| set.iter().map(String::as_str).collect())
            .unwrap_or_default();
        while let Some(current) = stack.pop() {
            if current == module || !seen.insert(current) {
                continue;
            }
            if let Some(next) = deps.get(current) {
                stack.extend(next.iter().map(String::as_str));
            }
        }
        seen.retain(|other| needed_by.contains_key(other));
        closure_of_shared.insert(module, seen);
    }

    let owner_id = |module: &str| -> Option<String> {
        if let Some(&i) = root_owner.get(module) {
            Some(line_id(lines[i].number))
        } else if shared.contains(module) {
            Some(module_id(module))
        } else {
            None
        }
    };

    let mut tasks = Vec::new();
    let mut shared_sorted: Vec<String> = shared.iter().map(|m| (*m).to_string()).collect();
    in_order(&mut shared_sorted);
    for module in &shared_sorted {
        let mut needs: BTreeSet<String> = BTreeSet::new();
        for other in &closure_of_shared[module.as_str()] {
            if let Some(id) = owner_id(other) {
                needs.insert(id);
            }
        }
        let modules = vec![module.clone()];
        tasks.push(Task {
            id: module_id(module),
            kind: TaskKind::Module,
            line: None,
            module: module.clone(),
            text: module_line(module),
            weight: weight(module),
            inodes: inodes(&modules),
            modules,
            needs: needs.into_iter().collect(),
            exclusive: false,
            cpu: lifted.contains(module),
        });
    }

    let mut ordinary_ids: Vec<String> = tasks.iter().map(|t| t.id.clone()).collect();
    for line in lines.iter().filter(|l| !l.exclusive) {
        ordinary_ids.push(line_id(line.number));
    }
    let mut earlier_exclusive: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let id = line_id(line.number);
        let mut needs: BTreeSet<String> = BTreeSet::new();
        let mut own: Vec<String> = Vec::new();
        for module in &line.closure.to_build {
            if *module == line.closure.root {
                match root_owner.get(module.as_str()) {
                    Some(&first) if first != i => {
                        needs.insert(line_id(lines[first].number));
                    }
                    _ => {}
                }
                own.push(module.clone());
            } else if let Some(owner) = owner_id(module) {
                needs.insert(owner);
            } else {
                own.push(module.clone());
            }
        }
        // A line whose own module is installed still waits for an earlier
        // line with the same module, so the two never run at once.
        if let Some(&first) = root_owner.get(line.closure.root.as_str()) {
            if first != i {
                needs.insert(line_id(lines[first].number));
            }
        }
        if line.exclusive {
            needs.extend(ordinary_ids.iter().cloned());
            needs.extend(earlier_exclusive.iter().cloned());
            earlier_exclusive.push(id.clone());
        }
        needs.remove(&id);
        in_order(&mut own);
        tasks.push(Task {
            id,
            kind: TaskKind::Line,
            line: Some(line.number),
            module: line.closure.root.clone(),
            text: line.text.to_string(),
            weight: own.iter().map(|m| weight(m)).sum(),
            inodes: inodes(&own),
            modules: own,
            needs: needs.into_iter().collect(),
            exclusive: line.exclusive,
            cpu: line.cpu,
        });
    }
    TaskGraph { tasks }
}

impl TaskGraph {
    /// Index of each task id, after checking ids and edges.
    pub(crate) fn index(&self) -> Result<BTreeMap<&str, usize>, ScheduleError> {
        let mut index = BTreeMap::new();
        for (i, task) in self.tasks.iter().enumerate() {
            if index.insert(task.id.as_str(), i).is_some() {
                return Err(ScheduleError::DuplicateTask(task.id.clone()));
            }
        }
        for task in &self.tasks {
            for need in &task.needs {
                if !index.contains_key(need.as_str()) {
                    return Err(ScheduleError::UnknownTask {
                        task: task.id.clone(),
                        needs: need.clone(),
                    });
                }
            }
        }
        Ok(index)
    }

    /// The bottom level of each task: its weight plus the heaviest chain of
    /// tasks that wait for it. A cycle is an error.
    pub fn bottom_levels(&self) -> Result<Vec<u64>, ScheduleError> {
        let index = self.index()?;
        let n = self.tasks.len();
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut waiting: Vec<usize> = vec![0; n];
        for (i, task) in self.tasks.iter().enumerate() {
            for need in &task.needs {
                dependents[index[need.as_str()]].push(i);
                waiting[i] += 1;
            }
        }
        let mut topo: Vec<usize> = Vec::with_capacity(n);
        let mut queue: Vec<usize> = (0..n).filter(|&i| waiting[i] == 0).collect();
        while let Some(i) = queue.pop() {
            topo.push(i);
            for &d in &dependents[i] {
                waiting[d] -= 1;
                if waiting[d] == 0 {
                    queue.push(d);
                }
            }
        }
        if topo.len() != n {
            let stuck = (0..n).find(|&i| waiting[i] > 0).unwrap_or(0);
            return Err(ScheduleError::Cycle(self.tasks[stuck].id.clone()));
        }
        let mut level = vec![0u64; n];
        for &i in topo.iter().rev() {
            let tail = dependents[i].iter().map(|&d| level[d]).max().unwrap_or(0);
            level[i] = self.tasks[i].weight.saturating_add(tail);
        }
        Ok(level)
    }

    /// No schedule on `workers` workers ends before this: the heaviest chain,
    /// or the whole weight shared evenly, whichever is larger.
    pub fn lower_bound(&self, workers: usize) -> Result<u64, ScheduleError> {
        let chain = self.bottom_levels()?.into_iter().max().unwrap_or(0);
        let total: u64 = self
            .tasks
            .iter()
            .fold(0u64, |sum, t| sum.saturating_add(t.weight));
        let k = workers.max(1) as u64;
        Ok(chain.max(total.div_ceil(k)))
    }
}

/// One ready task as the dispatch choice sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Index into the graph's tasks.
    pub task: usize,
    /// Bottom level.
    pub priority: u64,
    /// Peak inodes.
    pub inodes: u64,
}

/// How a dispatch choice was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// The highest priorities fit, which is the optimum.
    Priority,
    /// The free inodes bound, and a mixed-integer program chose.
    Milp,
}

/// The tasks to start now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// Indices into the graph's tasks, highest priority first.
    pub start: Vec<usize>,
    /// How the choice was reached.
    pub method: Method,
}

/// Highest priority first, then graph order, so equal priorities give the
/// same answer on every run.
fn by_priority(ready: &[Candidate]) -> Vec<Candidate> {
    let mut sorted = ready.to_vec();
    sorted.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.task.cmp(&b.task)));
    sorted
}

/// Choose which ready tasks start on `idle` free workers with `inodes_free`
/// inodes to spend. `None` is no inode limit.
///
/// The choice maximises the summed priority plus one for each started task,
/// so a free worker never idles while a task that fits is ready.
pub fn dispatch(
    ready: &[Candidate],
    idle: usize,
    inodes_free: Option<u64>,
) -> Result<Choice, ScheduleError> {
    let sorted = by_priority(ready);
    let take = idle.min(sorted.len());
    let top: Vec<Candidate> = sorted[..take].to_vec();
    let fits = match inodes_free {
        None => true,
        Some(free) => top.iter().fold(0u64, |sum, c| sum.saturating_add(c.inodes)) <= free,
    };
    if fits {
        return Ok(Choice {
            start: top.iter().map(|c| c.task).collect(),
            method: Method::Priority,
        });
    }
    let free = inodes_free.unwrap_or(u64::MAX);
    let usable: Vec<Candidate> = sorted.into_iter().filter(|c| c.inodes <= free).collect();
    if usable.is_empty() || idle == 0 {
        return Ok(Choice {
            start: Vec::new(),
            method: Method::Milp,
        });
    }
    let picked = solve_knapsack(&usable, idle, free)?;
    Ok(Choice {
        start: picked,
        method: Method::Milp,
    })
}

/// The mixed-integer program behind [`dispatch`]: one binary per candidate,
/// at most `idle` started, their inodes within `free`.
///
/// A candidate's objective weight is its priority plus one, plus a fraction
/// below one that falls with its rank, so among choices of equal summed
/// priority the one with the earlier tasks wins and the answer is the same on
/// every run and every solver.
fn solve_knapsack(
    usable: &[Candidate],
    idle: usize,
    free: u64,
) -> Result<Vec<usize>, ScheduleError> {
    use good_lp::{constraint, variable, Expression, ProblemVariables, Solution, SolverModel};

    let n = usable.len();
    let mut vars = ProblemVariables::new();
    let x: Vec<good_lp::Variable> = (0..n).map(|_| vars.add(variable().binary())).collect();
    // The fractions sum to less than one half, so they order ties and never
    // outweigh one unit of priority.
    let tie = |rank: usize| -> f64 { 0.5 * ((n - rank) as f64) / (((n * (n + 1)) / 2) as f64) };
    let objective: Expression = x
        .iter()
        .enumerate()
        .map(|(rank, v)| (usable[rank].priority as f64 + 1.0 + tie(rank)) * *v)
        .sum();
    let count: Expression = x.iter().map(|v| 1.0 * *v).sum();
    // Inodes are scaled to the free amount, so the coefficients stay near one
    // whatever the quota is.
    let scale = (free.max(1)) as f64;
    let load: Expression = x
        .iter()
        .enumerate()
        .map(|(rank, v)| (usable[rank].inodes as f64 / scale) * *v)
        .sum();
    let model = vars
        .maximise(objective)
        .using(solver())
        .with(constraint!(count <= idle as f64))
        .with(constraint!(load <= 1.0));
    let solution = model
        .solve()
        .map_err(|error| ScheduleError::Solver(error.to_string()))?;
    let mut picked: Vec<usize> = Vec::new();
    let mut spent = 0u64;
    for (rank, v) in x.iter().enumerate() {
        if solution.value(*v) > 0.5 {
            picked.push(usable[rank].task);
            spent = spent.saturating_add(usable[rank].inodes);
        }
    }
    // The model works in floating point; the result is checked in integers.
    if picked.len() > idle || spent > free {
        return Err(ScheduleError::Solver(format!(
            "the solver's choice of {} task(s) with {spent} inodes breaks the limits of {idle} worker(s) and {free} inodes",
            picked.len()
        )));
    }
    Ok(picked)
}

/// The name of the solver this build links.
#[must_use]
pub fn solver_name() -> &'static str {
    #[cfg(not(target_env = "musl"))]
    {
        "highs"
    }
    #[cfg(target_env = "musl")]
    {
        "microlp"
    }
}

#[cfg(not(target_env = "musl"))]
pub(crate) fn solver() -> impl good_lp::Solver<Model = good_lp::solvers::highs::HighsProblem> {
    good_lp::solvers::highs::highs
}

#[cfg(target_env = "musl")]
pub(crate) fn solver() -> impl good_lp::Solver<Model = good_lp::solvers::microlp::MicroLpProblem> {
    good_lp::solvers::microlp::microlp
}

/// One task in a simulated run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Slot {
    /// The task id.
    pub task: String,
    /// The worker, 0-based.
    pub worker: usize,
    /// Start time, in weight units.
    pub start: u64,
    /// End time, in weight units.
    pub end: u64,
}

/// A simulated run of the graph on a number of workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Simulation {
    /// When the last task ends.
    pub makespan: u64,
    /// The largest sum of inodes of tasks running at once.
    pub inodes_peak: u64,
    /// Choices the mixed-integer program made.
    pub milp_choices: usize,
    /// Every task, by start time.
    pub slots: Vec<Slot>,
}

/// Run the graph on `workers` workers with each task taking its weight, the
/// way workers pulling from [`dispatch`] would. `inode_budget` caps the
/// inodes of tasks running at once.
pub fn simulate(
    graph: &TaskGraph,
    workers: usize,
    inode_budget: Option<u64>,
) -> Result<Simulation, ScheduleError> {
    let index = graph.index()?;
    let levels = graph.bottom_levels()?;
    let n = graph.tasks.len();
    let k = workers.max(1);
    if let Some(budget) = inode_budget {
        if let Some(task) = graph.tasks.iter().find(|t| t.inodes > budget) {
            return Err(ScheduleError::NeverFits {
                task: task.id.clone(),
                inodes: task.inodes,
                budget,
            });
        }
    }
    let needs: Vec<Vec<usize>> = graph
        .tasks
        .iter()
        .map(|t| t.needs.iter().map(|id| index[id.as_str()]).collect())
        .collect();
    let mut done = vec![false; n];
    let mut started = vec![false; n];
    // (end, task, worker), the running tasks.
    let mut running: Vec<(u64, usize, usize)> = Vec::new();
    let mut free_workers: Vec<usize> = (0..k).rev().collect();
    let mut now = 0u64;
    let mut slots: Vec<Slot> = Vec::with_capacity(n);
    let mut peak = 0u64;
    let mut milp_choices = 0usize;
    let mut finished = 0usize;
    while finished < n {
        let exclusive_running = running.iter().any(|&(_, t, _)| graph.tasks[t].exclusive);
        let ready: Vec<Candidate> = (0..n)
            .filter(|&i| !started[i] && needs[i].iter().all(|&d| done[d]))
            .filter(|&i| !exclusive_running && (!graph.tasks[i].exclusive || running.is_empty()))
            .map(|i| Candidate {
                task: i,
                priority: levels[i],
                inodes: graph.tasks[i].inodes,
            })
            .collect();
        let in_use: u64 = running.iter().fold(0u64, |sum, &(_, t, _)| {
            sum.saturating_add(graph.tasks[t].inodes)
        });
        let free = inode_budget.map(|budget| budget.saturating_sub(in_use));
        let choice = dispatch(&ready, free_workers.len(), free)?;
        if choice.method == Method::Milp && !choice.start.is_empty() {
            milp_choices += 1;
        }
        let mut began = false;
        for task in choice.start {
            // One exclusive task at a time, and only on an empty system.
            if graph.tasks[task].exclusive && (began || !running.is_empty()) {
                continue;
            }
            let Some(worker) = free_workers.pop() else {
                break;
            };
            started[task] = true;
            began = true;
            let end = now.saturating_add(graph.tasks[task].weight);
            running.push((end, task, worker));
            slots.push(Slot {
                task: graph.tasks[task].id.clone(),
                worker,
                start: now,
                end,
            });
            if graph.tasks[task].exclusive {
                break;
            }
        }
        let in_use: u64 = running.iter().fold(0u64, |sum, &(_, t, _)| {
            sum.saturating_add(graph.tasks[t].inodes)
        });
        peak = peak.max(in_use);
        let Some(next) = running.iter().map(|&(end, _, _)| end).min() else {
            // Nothing runs and nothing started: the graph cannot go on.
            let stuck = (0..n).find(|&i| !done[i]).unwrap_or(0);
            return Err(ScheduleError::Cycle(graph.tasks[stuck].id.clone()));
        };
        now = next;
        let mut still = Vec::with_capacity(running.len());
        for (end, task, worker) in running {
            if end <= now {
                done[task] = true;
                finished += 1;
                free_workers.push(worker);
            } else {
                still.push((end, task, worker));
            }
        }
        free_workers.sort_unstable_by(|a, b| b.cmp(a));
        running = still;
    }
    Ok(Simulation {
        makespan: now,
        inodes_peak: peak,
        milp_choices,
        slots,
    })
}

/// When jobs of the given weights end on `slots` parallel slots, each job
/// going to the slot that frees first, in the order given.
#[must_use]
pub fn list_makespan(weights: &[u64], slots: usize) -> u64 {
    let mut ends = vec![0u64; slots.max(1)];
    for &w in weights {
        if let Some(slot) = ends.iter_mut().min() {
            *slot = slot.saturating_add(w);
        }
    }
    ends.into_iter().max().unwrap_or(0)
}

/// The time the static plan of `stack shard` takes on `workers` workers: the
/// CPU prerequisites and the prelude wave by wave, each wave spread over the
/// workers, then the shards, at most `concurrent` of them at once.
#[must_use]
pub fn static_makespan(
    serial_first: &[u64],
    prelude_waves: &[Vec<u64>],
    shard_weights: &[u64],
    workers: usize,
    concurrent: usize,
) -> u64 {
    let mut total: u64 = serial_first.iter().fold(0u64, |s, w| s.saturating_add(*w));
    for wave in prelude_waves {
        let mut sorted = wave.clone();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        total = total.saturating_add(list_makespan(&sorted, workers));
    }
    let mut shards = shard_weights.to_vec();
    shards.sort_unstable_by(|a, b| b.cmp(a));
    total.saturating_add(list_makespan(&shards, workers.min(concurrent.max(1))))
}

/// A task a worker holds.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Held {
    /// The worker's name.
    pub worker: String,
    /// RFC 3339 time the task was handed out.
    pub since: String,
    /// Cores the task was given, when a node asked with its capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cores: Option<u32>,
    /// Memory in MiB set aside for the task, when a node asked with its
    /// capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_mb: Option<u64>,
    /// RFC 3339 time after which the task counts as lost and is handed out
    /// again. Absent is never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<String>,
}

/// What a node stated the last time it asked `stack fill` for work.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Seen {
    /// Cores the node had free after the answer. 0 when nothing that was
    /// ready fits the node.
    pub free_cores: u32,
    /// RFC 3339 time after which the node no longer counts. Absent is
    /// never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

/// A task that ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// The worker's name.
    pub worker: String,
    /// Seconds the worker reported, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
}

/// Where a run of the graph stands. Workers change it one at a time, under
/// the plan directory's lock.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunState {
    /// Format of this record.
    pub schema_version: u32,
    /// SHA-256 of the task graph the state belongs to.
    pub graph_sha256: String,
    /// Tasks handed out and not reported back.
    #[serde(default)]
    pub running: BTreeMap<String, Held>,
    /// Tasks that built.
    #[serde(default)]
    pub done: BTreeMap<String, Ended>,
    /// Tasks that failed. Every task that needs one of them stays unbuilt.
    #[serde(default)]
    pub failed: BTreeMap<String, Ended>,
    /// The nodes that asked `stack fill` for work, by name. A node leaves
    /// the tasks its share of the free cores does not cover to the others.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nodes: BTreeMap<String, Seen>,
    /// How many times each task was returned from failed to the ready set.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retries: BTreeMap<String, u32>,
}

/// What a worker that asks for work is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// Build this task; the index is into the graph's tasks.
    Start {
        /// Index into the graph's tasks.
        task: usize,
        /// How the choice was reached.
        method: Method,
        /// The worker already held the task and is told it again.
        resumed: bool,
    },
    /// Nothing is ready or fits yet; other workers hold tasks. Ask again.
    Wait,
    /// Every task built.
    Complete,
    /// Nothing runs and the tasks left all wait on a failed task.
    Stuck {
        /// Ids of the tasks that cannot build, in graph order.
        blocked: Vec<String>,
    },
}

/// The limits one request for work is answered under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Workers that may hold a task at once.
    pub workers: usize,
    /// Inodes the tasks held at once may use together. `None` is no limit.
    pub inode_budget: Option<u64>,
}

/// A worker name: 1 to 64 of ASCII letters, digits, dot, underscore and hyphen,
/// starting with a letter or digit.
#[must_use]
pub fn is_worker_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= 64
        && first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The tasks of a graph that are not ended or held, and those of them that
/// may start now.
pub(crate) struct Frontier<'a> {
    /// Tasks neither done, failed nor held, in graph order.
    pub left: Vec<usize>,
    /// Tasks of `left` whose needs are done and that no exclusive task keeps
    /// from starting.
    pub ready: Vec<Candidate>,
    /// Index of each task id.
    pub index: BTreeMap<&'a str, usize>,
    /// Whether a task that is not done needs a failed task, directly or
    /// through other tasks.
    pub blocked: Vec<bool>,
}

impl RunState {
    /// What is left of `graph` and what may start now.
    pub(crate) fn frontier<'a>(&self, graph: &'a TaskGraph) -> Result<Frontier<'a>, ScheduleError> {
        let index = graph.index()?;
        let levels = graph.bottom_levels()?;
        let n = graph.tasks.len();
        // A task is blocked when a task it needs failed or is blocked. The
        // tasks are in an order that respects `needs`, but that is checked
        // here by iterating to a fixed point, not assumed.
        let mut blocked = vec![false; n];
        loop {
            let mut changed = false;
            for (i, task) in graph.tasks.iter().enumerate() {
                if blocked[i] || self.done.contains_key(&task.id) {
                    continue;
                }
                let stops = task
                    .needs
                    .iter()
                    .any(|need| self.failed.contains_key(need) || blocked[index[need.as_str()]]);
                if stops {
                    blocked[i] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let open = |i: usize| -> bool {
            let id = &graph.tasks[i].id;
            !self.done.contains_key(id)
                && !self.failed.contains_key(id)
                && !self.running.contains_key(id)
        };
        let left: Vec<usize> = (0..n).filter(|&i| open(i)).collect();
        let exclusive_running = self
            .running
            .keys()
            .filter_map(|id| index.get(id.as_str()))
            .any(|&i| graph.tasks[i].exclusive);
        let ready: Vec<Candidate> = left
            .iter()
            .copied()
            .filter(|&i| !blocked[i])
            .filter(|&i| {
                graph.tasks[i]
                    .needs
                    .iter()
                    .all(|need| self.done.contains_key(need))
            })
            .filter(|&i| {
                !exclusive_running && (!graph.tasks[i].exclusive || self.running.is_empty())
            })
            .map(|i| Candidate {
                task: i,
                priority: levels[i],
                inodes: graph.tasks[i].inodes,
            })
            .collect();
        Ok(Frontier {
            left,
            ready,
            index,
            blocked,
        })
    }

    /// Hand back every held task whose lease ended before `now`, so it can
    /// start again. Returns their ids. A lease or a `now` that is no RFC 3339
    /// time ends nothing.
    pub fn expire(&mut self, now: &str) -> Vec<String> {
        let Ok(now) = chrono::DateTime::parse_from_rfc3339(now) else {
            return Vec::new();
        };
        let lost: Vec<String> = self
            .running
            .iter()
            .filter(|(_, held)| {
                held.lease_until
                    .as_deref()
                    .and_then(|until| chrono::DateTime::parse_from_rfc3339(until).ok())
                    .is_some_and(|until| until < now)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &lost {
            self.running.remove(id);
        }
        self.nodes.retain(|_, seen| {
            !seen
                .until
                .as_deref()
                .and_then(|until| chrono::DateTime::parse_from_rfc3339(until).ok())
                .is_some_and(|until| until < now)
        });
        lost
    }
}

impl RunState {
    /// Record that `worker` ended `task`. A task the worker does not hold is
    /// an error, so a late or repeated report cannot mark another worker's
    /// task.
    pub fn report(
        &mut self,
        task: &str,
        worker: &str,
        built: bool,
        seconds: Option<u64>,
    ) -> Result<(), String> {
        match self.running.get(task) {
            Some(held) if held.worker == worker => {}
            Some(held) => {
                return Err(format!(
                    "task {task} is held by {}, not by {worker}",
                    held.worker
                ))
            }
            None => return Err(format!("task {task} is not held by any worker")),
        }
        self.running.remove(task);
        let ended = Ended {
            worker: worker.to_string(),
            seconds,
        };
        if built {
            self.done.insert(task.to_string(), ended);
        } else {
            self.failed.insert(task.to_string(), ended);
        }
        Ok(())
    }

    /// Return a failed task to the ready set.
    ///
    /// A task the plan does not name is an error, and so is a task that is
    /// done, held, or open.
    /// `self` is unchanged on either error.
    /// A task that already built stays in `done`.
    pub fn retry(&mut self, graph: &TaskGraph, task: &str) -> Result<(), String> {
        if !graph.tasks.iter().any(|t| t.id == task) {
            return Err(format!("task {task} is not in the plan"));
        }
        if self.done.contains_key(task) {
            return Err(format!("task {task} is done, not failed"));
        }
        if let Some(held) = self.running.get(task) {
            return Err(format!(
                "task {task} is held by {}, not failed",
                held.worker
            ));
        }
        if self.failed.remove(task).is_none() {
            return Err(format!("task {task} is not failed"));
        }
        let count = self.retries.entry(task.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        Ok(())
    }

    /// Answer the request of `worker` for work and record a task handed out.
    /// `now` is written as the hand-out time.
    pub fn next(
        &mut self,
        graph: &TaskGraph,
        limits: Limits,
        worker: &str,
        now: &str,
    ) -> Result<Next, ScheduleError> {
        let index = graph.index()?;
        if let Some(budget) = limits.inode_budget {
            if let Some(task) = graph.tasks.iter().find(|t| t.inodes > budget) {
                return Err(ScheduleError::NeverFits {
                    task: task.id.clone(),
                    inodes: task.inodes,
                    budget,
                });
            }
        }
        if let Some((id, _)) = self.running.iter().find(|(_, held)| held.worker == worker) {
            if let Some(&task) = index.get(id.as_str()) {
                return Ok(Next::Start {
                    task,
                    method: Method::Priority,
                    resumed: true,
                });
            }
        }
        let Frontier {
            left, ready, index, ..
        } = self.frontier(graph)?;
        if left.is_empty() && self.running.is_empty() {
            return Ok(if self.failed.is_empty() {
                Next::Complete
            } else {
                Next::Stuck {
                    blocked: Vec::new(),
                }
            });
        }
        let idle = limits.workers.max(1).saturating_sub(self.running.len());
        let in_use: u64 = self
            .running
            .keys()
            .filter_map(|id| index.get(id.as_str()))
            .fold(0u64, |sum, &i| sum.saturating_add(graph.tasks[i].inodes));
        let free = limits
            .inode_budget
            .map(|budget| budget.saturating_sub(in_use));
        let choice = dispatch(&ready, idle, free)?;
        // The asking worker takes the highest priority of the chosen set; the
        // rest of the set goes to the workers that ask next.
        let first = by_priority(
            &ready
                .iter()
                .copied()
                .filter(|c| choice.start.contains(&c.task))
                .collect::<Vec<_>>(),
        )
        .first()
        .map(|c| c.task);
        match first {
            Some(task) => {
                self.running.insert(
                    graph.tasks[task].id.clone(),
                    Held {
                        worker: worker.to_string(),
                        since: now.to_string(),
                        ..Held::default()
                    },
                );
                Ok(Next::Start {
                    task,
                    method: choice.method,
                    resumed: false,
                })
            }
            None if !self.running.is_empty() => Ok(Next::Wait),
            None => Ok(Next::Stuck {
                blocked: left.iter().map(|&i| graph.tasks[i].id.clone()).collect(),
            }),
        }
    }
}

/// Where one task of a run stands, as `stack progress` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProgressStatus {
    /// The task built.
    Done,
    /// A worker holds the task.
    Running,
    /// The task failed.
    Failed,
    /// The task may start now.
    Ready,
    /// The task waits for a task it needs or for an exclusive task.
    Waiting,
    /// A task the task needs, directly or through others, failed.
    Blocked,
}

impl ProgressStatus {
    /// The status as the report prints it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Running => "running",
            Self::Failed => "failed",
            Self::Ready => "ready",
            Self::Waiting => "waiting",
            Self::Blocked => "blocked",
        }
    }
}

/// One task of a progress report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskProgress {
    /// The task id.
    pub id: String,
    /// Where the task stands.
    pub status: ProgressStatus,
    /// The worker that holds the task or ended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    /// How many times the task was returned from failed to the ready set.
    pub retries: u32,
    /// Seconds the worker recorded when it ended the task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
}

/// How many tasks have each status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProgressCounts {
    /// Tasks that built.
    pub done: usize,
    /// Tasks workers hold.
    pub running: usize,
    /// Tasks that failed.
    pub failed: usize,
    /// Tasks that may start now.
    pub ready: usize,
    /// Tasks that wait.
    pub waiting: usize,
    /// Tasks behind a failed task.
    pub blocked: usize,
}

impl ProgressCounts {
    /// The sum of every count.
    #[must_use]
    pub fn total(&self) -> usize {
        self.done + self.running + self.failed + self.ready + self.waiting + self.blocked
    }

    fn add(&mut self, status: ProgressStatus) {
        match status {
            ProgressStatus::Done => self.done += 1,
            ProgressStatus::Running => self.running += 1,
            ProgressStatus::Failed => self.failed += 1,
            ProgressStatus::Ready => self.ready += 1,
            ProgressStatus::Waiting => self.waiting += 1,
            ProgressStatus::Blocked => self.blocked += 1,
        }
    }
}

/// The progress of every task of a graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Progress {
    /// Tasks in the graph.
    pub total: usize,
    /// Tasks of each status.
    pub counts: ProgressCounts,
    /// Every task once, in graph order.
    pub tasks: Vec<TaskProgress>,
}

impl RunState {
    /// The status of every task of `graph` in this state.
    ///
    /// Ready is the readiness `stack next` uses. A task that more than one
    /// map names is done before running, and running before failed.
    pub fn progress(&self, graph: &TaskGraph) -> Result<Progress, ScheduleError> {
        let frontier = self.frontier(graph)?;
        let mut ready = vec![false; graph.tasks.len()];
        for candidate in &frontier.ready {
            ready[candidate.task] = true;
        }
        let mut counts = ProgressCounts::default();
        let tasks = graph
            .tasks
            .iter()
            .enumerate()
            .map(|(i, task)| {
                let id = &task.id;
                let (status, worker, seconds) = if let Some(ended) = self.done.get(id) {
                    (
                        ProgressStatus::Done,
                        Some(ended.worker.clone()),
                        ended.seconds,
                    )
                } else if let Some(held) = self.running.get(id) {
                    (ProgressStatus::Running, Some(held.worker.clone()), None)
                } else if let Some(ended) = self.failed.get(id) {
                    (
                        ProgressStatus::Failed,
                        Some(ended.worker.clone()),
                        ended.seconds,
                    )
                } else if frontier.blocked[i] {
                    (ProgressStatus::Blocked, None, None)
                } else if ready[i] {
                    (ProgressStatus::Ready, None, None)
                } else {
                    (ProgressStatus::Waiting, None, None)
                };
                counts.add(status);
                TaskProgress {
                    id: id.clone(),
                    status,
                    worker,
                    retries: self.retries.get(id).copied().unwrap_or(0),
                    seconds,
                }
            })
            .collect();
        Ok(Progress {
            total: graph.tasks.len(),
            counts,
            tasks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closure(root: &str, to_build: &[&str]) -> LineClosure {
        LineClosure {
            root: root.to_string(),
            to_build: to_build.iter().map(|m| (*m).to_string()).collect(),
        }
    }

    fn graph_of(closures: &[LineClosure], order: &[&str], weights: &[(&str, u64)]) -> TaskGraph {
        graph_with(closures, order, weights, &[])
    }

    fn graph_with(
        closures: &[LineClosure],
        order: &[&str],
        weights: &[(&str, u64)],
        edges: &[(&str, &str)],
    ) -> TaskGraph {
        let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (module, needs) in edges {
            deps.entry((*module).to_string())
                .or_default()
                .insert((*needs).to_string());
        }
        let order: Vec<String> = order.iter().map(|m| (*m).to_string()).collect();
        let table: BTreeMap<String, u64> = weights
            .iter()
            .map(|(m, w)| ((*m).to_string(), *w))
            .collect();
        let texts: Vec<String> = closures.iter().map(|c| format!("{}.eb", c.root)).collect();
        let lines: Vec<LineInput<'_>> = closures
            .iter()
            .enumerate()
            .map(|(i, c)| LineInput {
                number: i + 1,
                text: &texts[i],
                closure: c,
                exclusive: false,
                cpu: false,
            })
            .collect();
        build_graph(
            &lines,
            &order,
            &deps,
            &BTreeSet::new(),
            &|m| table.get(m).copied().unwrap_or(1),
            &|modules| 100 * modules.len() as u64,
            &|m| format!("{m}.eb"),
        )
    }

    fn task<'a>(graph: &'a TaskGraph, id: &str) -> &'a Task {
        graph
            .tasks
            .iter()
            .find(|t| t.id == id)
            .unwrap_or_else(|| panic!("no task {id}"))
    }

    #[test]
    fn a_module_two_lines_need_is_a_task_both_wait_for() {
        let closures = [
            closure("A/1", &["zlib/1", "x/1", "A/1"]),
            closure("B/1", &["zlib/1", "B/1"]),
        ];
        let graph = graph_of(&closures, &["zlib/1", "x/1", "A/1", "B/1"], &[]);
        assert_eq!(graph.tasks.len(), 3);
        let shared = task(&graph, "M:zlib/1");
        assert_eq!(shared.kind, TaskKind::Module);
        assert!(shared.needs.is_empty());
        assert_eq!(task(&graph, "L1").needs, vec!["M:zlib/1".to_string()]);
        assert_eq!(task(&graph, "L1").modules, vec!["x/1", "A/1"]);
        assert_eq!(task(&graph, "L2").modules, vec!["B/1"]);
    }

    #[test]
    fn a_line_waits_for_the_line_that_builds_its_dependency() {
        let closures = [
            closure("App/1", &["Lib/1", "App/1"]),
            closure("Lib/1", &["Lib/1"]),
        ];
        let graph = graph_of(&closures, &["Lib/1", "App/1"], &[]);
        assert_eq!(graph.tasks.len(), 2);
        assert_eq!(task(&graph, "L1").needs, vec!["L2".to_string()]);
        assert_eq!(task(&graph, "L1").modules, vec!["App/1"]);
        assert!(task(&graph, "L2").needs.is_empty());
    }

    #[test]
    fn no_module_is_built_by_two_tasks() {
        let closures = [
            closure("A/1", &["g/1", "h/1", "p/1", "A/1"]),
            closure("B/1", &["g/1", "h/1", "A/1", "B/1"]),
            closure("C/1", &["g/1", "q/1", "C/1"]),
            closure("A/1", &["g/1", "h/1", "p/1", "A/1"]),
        ];
        let graph = graph_with(
            &closures,
            &["g/1", "h/1", "p/1", "q/1", "A/1", "B/1", "C/1"],
            &[],
            &[("h/1", "g/1"), ("A/1", "h/1"), ("A/1", "p/1")],
        );
        let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
        for t in &graph.tasks {
            for m in &t.modules {
                // The second line of one module repeats it by design and
                // waits for the first.
                if t.id == "L4" && m == "A/1" {
                    continue;
                }
                assert!(
                    seen.insert(m.as_str(), t.id.as_str()).is_none(),
                    "{m} is in two tasks"
                );
            }
        }
        assert!(task(&graph, "L4").needs.contains(&"L1".to_string()));
        assert_eq!(task(&graph, "M:h/1").needs, vec!["M:g/1".to_string()]);
        // p does not depend on g, so the two shared modules can build at once.
        assert!(task(&graph, "M:p/1").needs.is_empty());
        assert!(graph.bottom_levels().is_ok());
    }

    #[test]
    fn an_exclusive_line_runs_after_the_rest_and_alone() {
        let closures = [closure("A/1", &["A/1"]), closure("B/1", &["B/1"])];
        let order = vec!["A/1".to_string(), "B/1".to_string()];
        let lines = vec![
            LineInput {
                number: 1,
                text: "A.eb --from-pr 1",
                closure: &closures[0],
                exclusive: true,
                cpu: false,
            },
            LineInput {
                number: 2,
                text: "B.eb",
                closure: &closures[1],
                exclusive: false,
                cpu: false,
            },
        ];
        let graph = build_graph(
            &lines,
            &order,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &|_| 5,
            &|_| 1,
            &|m| m.to_string(),
        );
        assert_eq!(task(&graph, "L1").needs, vec!["L2".to_string()]);
        let run = simulate(&graph, 4, None).unwrap();
        assert_eq!(run.makespan, 10);
    }

    #[test]
    fn the_bound_is_the_heaviest_chain_or_the_even_share() {
        let closures = [
            closure("A/1", &["s/1", "A/1"]),
            closure("B/1", &["s/1", "B/1"]),
            closure("C/1", &["C/1"]),
        ];
        let graph = graph_of(
            &closures,
            &["s/1", "A/1", "B/1", "C/1"],
            &[("s/1", 10), ("A/1", 30), ("B/1", 5), ("C/1", 7)],
        );
        // Chain s -> A is 40; the total is 52.
        assert_eq!(graph.lower_bound(4).unwrap(), 40);
        assert_eq!(graph.lower_bound(1).unwrap(), 52);
        let levels = graph.bottom_levels().unwrap();
        let s = graph.tasks.iter().position(|t| t.id == "M:s/1").unwrap();
        assert_eq!(levels[s], 40);
    }

    #[test]
    fn a_cycle_is_an_error_that_names_a_task() {
        let graph = TaskGraph {
            tasks: vec![
                Task {
                    id: "L1".into(),
                    kind: TaskKind::Line,
                    line: Some(1),
                    module: "A/1".into(),
                    text: "A.eb".into(),
                    modules: vec![],
                    weight: 1,
                    inodes: 0,
                    needs: vec!["L2".into()],
                    exclusive: false,
                    cpu: false,
                },
                Task {
                    id: "L2".into(),
                    kind: TaskKind::Line,
                    line: Some(2),
                    module: "B/1".into(),
                    text: "B.eb".into(),
                    modules: vec![],
                    weight: 1,
                    inodes: 0,
                    needs: vec!["L1".into()],
                    exclusive: false,
                    cpu: false,
                },
            ],
        };
        assert!(matches!(
            graph.bottom_levels(),
            Err(ScheduleError::Cycle(_))
        ));
        let mut unknown = graph.clone();
        unknown.tasks[0].needs = vec!["L9".into()];
        assert!(matches!(
            unknown.bottom_levels(),
            Err(ScheduleError::UnknownTask { .. })
        ));
    }

    #[test]
    fn the_highest_priorities_start_when_the_inodes_do_not_bind() {
        let ready = [
            Candidate {
                task: 0,
                priority: 5,
                inodes: 10,
            },
            Candidate {
                task: 1,
                priority: 9,
                inodes: 10,
            },
            Candidate {
                task: 2,
                priority: 7,
                inodes: 10,
            },
        ];
        let choice = dispatch(&ready, 2, Some(100)).unwrap();
        assert_eq!(choice.method, Method::Priority);
        assert_eq!(choice.start, vec![1, 2]);
        let all = dispatch(&ready, 8, None).unwrap();
        assert_eq!(all.start, vec![1, 2, 0]);
    }

    #[test]
    fn the_model_trades_one_large_task_for_two_that_fit() {
        // The two highest priorities need 160 inodes and 100 are free. One
        // of 9 alone scores below the two of 7 and 6 together.
        let ready = [
            Candidate {
                task: 0,
                priority: 9,
                inodes: 90,
            },
            Candidate {
                task: 1,
                priority: 7,
                inodes: 70,
            },
            Candidate {
                task: 2,
                priority: 6,
                inodes: 30,
            },
        ];
        let choice = dispatch(&ready, 2, Some(100)).unwrap();
        assert_eq!(choice.method, Method::Milp);
        let mut start = choice.start.clone();
        start.sort_unstable();
        assert_eq!(start, vec![1, 2]);
    }

    #[test]
    fn nothing_starts_when_no_ready_task_fits() {
        let ready = [Candidate {
            task: 0,
            priority: 9,
            inodes: 90,
        }];
        let choice = dispatch(&ready, 2, Some(50)).unwrap();
        assert!(choice.start.is_empty());
    }

    #[test]
    fn equal_priorities_choose_the_earlier_tasks() {
        let ready = [
            Candidate {
                task: 0,
                priority: 4,
                inodes: 60,
            },
            Candidate {
                task: 1,
                priority: 4,
                inodes: 60,
            },
            Candidate {
                task: 2,
                priority: 4,
                inodes: 60,
            },
        ];
        let choice = dispatch(&ready, 3, Some(130)).unwrap();
        assert_eq!(choice.method, Method::Milp);
        let mut start = choice.start.clone();
        start.sort_unstable();
        assert_eq!(start, vec![0, 1]);
    }

    #[test]
    fn a_line_starts_before_the_shared_modules_it_does_not_need_are_done() {
        // The static plan builds the prelude s1 and s2 before any shard.
        // Line C needs neither and starts at time zero here.
        let closures = [
            closure("A/1", &["s1/1", "A/1"]),
            closure("B/1", &["s1/1", "s2/1", "B/1"]),
            closure("D/1", &["s2/1", "D/1"]),
            closure("C/1", &["C/1"]),
        ];
        let graph = graph_of(
            &closures,
            &["s1/1", "s2/1", "A/1", "B/1", "D/1", "C/1"],
            &[
                ("s1/1", 10),
                ("s2/1", 10),
                ("A/1", 20),
                ("B/1", 20),
                ("D/1", 20),
                ("C/1", 60),
            ],
        );
        let run = simulate(&graph, 3, None).unwrap();
        let c = run.slots.iter().find(|s| s.task == "L4").unwrap();
        assert_eq!(c.start, 0);
        assert_eq!(run.makespan, 60);
        // One prelude wave of 10, then shards of 60, 20 and 40.
        let fixed = static_makespan(&[], &[vec![10, 10]], &[60, 20, 40], 3, 3);
        assert_eq!(fixed, 70);
        assert_eq!(graph.lower_bound(3).unwrap(), 60);
    }

    #[test]
    fn the_run_never_goes_over_the_inode_budget() {
        let closures = [
            closure("A/1", &["A/1"]),
            closure("B/1", &["B/1"]),
            closure("C/1", &["C/1"]),
        ];
        let graph = graph_of(
            &closures,
            &["A/1", "B/1", "C/1"],
            &[("A/1", 3), ("B/1", 3), ("C/1", 3)],
        );
        // Each task is 100 inodes; 250 lets two run at once.
        let run = simulate(&graph, 3, Some(250)).unwrap();
        assert!(run.inodes_peak <= 250);
        assert_eq!(run.makespan, 6);
        assert!(matches!(
            simulate(&graph, 3, Some(50)),
            Err(ScheduleError::NeverFits { .. })
        ));
    }

    #[test]
    fn the_static_time_counts_waves_and_the_concurrency_cap() {
        assert_eq!(list_makespan(&[5, 4, 3], 2), 7);
        assert_eq!(
            static_makespan(&[2], &[vec![4, 4], vec![3]], &[10, 6, 6], 2, 1),
            2 + 4 + 3 + 22
        );
    }

    fn limits(workers: usize) -> Limits {
        Limits {
            workers,
            inode_budget: None,
        }
    }

    fn started(next: Next) -> usize {
        match next {
            Next::Start { task, .. } => task,
            other => panic!("expected a task, got {other:?}"),
        }
    }

    #[test]
    fn workers_pull_until_the_graph_is_complete() {
        let closures = [
            closure("A/1", &["s/1", "A/1"]),
            closure("B/1", &["s/1", "B/1"]),
        ];
        let graph = graph_of(&closures, &["s/1", "A/1", "B/1"], &[("A/1", 9), ("B/1", 3)]);
        let mut state = RunState::default();
        let first = started(state.next(&graph, limits(2), "w1", "t0").unwrap());
        assert_eq!(graph.tasks[first].id, "M:s/1");
        // The second worker has nothing: both lines wait for the module.
        assert_eq!(
            state.next(&graph, limits(2), "w2", "t0").unwrap(),
            Next::Wait
        );
        // Asking again gives the first worker the task it holds.
        assert!(matches!(
            state.next(&graph, limits(2), "w1", "t0").unwrap(),
            Next::Start { resumed: true, .. }
        ));
        state.report("M:s/1", "w1", true, Some(4)).unwrap();
        let a = started(state.next(&graph, limits(2), "w1", "t1").unwrap());
        let b = started(state.next(&graph, limits(2), "w2", "t1").unwrap());
        assert_eq!(graph.tasks[a].id, "L1");
        assert_eq!(graph.tasks[b].id, "L2");
        state.report("L1", "w1", true, None).unwrap();
        assert_eq!(
            state.next(&graph, limits(2), "w1", "t2").unwrap(),
            Next::Wait
        );
        state.report("L2", "w2", true, None).unwrap();
        assert_eq!(
            state.next(&graph, limits(2), "w2", "t3").unwrap(),
            Next::Complete
        );
    }

    #[test]
    fn a_failure_stops_the_tasks_behind_it_and_no_others() {
        let closures = [
            closure("A/1", &["s/1", "A/1"]),
            closure("B/1", &["s/1", "B/1"]),
            closure("C/1", &["C/1"]),
        ];
        let graph = graph_of(&closures, &["s/1", "A/1", "B/1", "C/1"], &[("s/1", 50)]);
        let mut state = RunState::default();
        let s = started(state.next(&graph, limits(1), "w1", "t0").unwrap());
        assert_eq!(graph.tasks[s].id, "M:s/1");
        state.report("M:s/1", "w1", false, None).unwrap();
        // C does not need the failed module and still builds.
        let c = started(state.next(&graph, limits(1), "w1", "t1").unwrap());
        assert_eq!(graph.tasks[c].id, "L3");
        state.report("L3", "w1", true, None).unwrap();
        assert_eq!(
            state.next(&graph, limits(1), "w1", "t2").unwrap(),
            Next::Stuck {
                blocked: vec!["L1".to_string(), "L2".to_string()]
            }
        );
    }

    #[test]
    fn a_retry_returns_the_failed_task_and_keeps_a_done_task() {
        let closures = [
            closure("A/1", &["s/1", "A/1"]),
            closure("B/1", &["s/1", "B/1"]),
            closure("C/1", &["C/1"]),
        ];
        let graph = graph_of(&closures, &["s/1", "A/1", "B/1", "C/1"], &[("s/1", 50)]);
        let mut state = RunState::default();
        let shared = started(state.next(&graph, limits(1), "w1", "t0").unwrap());
        assert_eq!(graph.tasks[shared].id, "M:s/1");
        state.report("M:s/1", "w1", false, None).unwrap();
        let other = started(state.next(&graph, limits(1), "w1", "t1").unwrap());
        assert_eq!(graph.tasks[other].id, "L3");
        state.report("L3", "w1", true, None).unwrap();
        let done = state.done.clone();
        state.retry(&graph, "M:s/1").unwrap();
        assert!(state.failed.is_empty());
        assert_eq!(state.retries.get("M:s/1"), Some(&1));
        assert_eq!(state.done, done);
        let open = state.clone();
        let second = state.retry(&graph, "M:s/1").unwrap_err();
        assert!(second.contains("is not failed"), "{second}");
        let unknown = state.retry(&graph, "nope").unwrap_err();
        assert!(unknown.contains("is not in the plan"), "{unknown}");
        assert_eq!(state, open);
        let again = started(state.next(&graph, limits(1), "w1", "t2").unwrap());
        assert_eq!(graph.tasks[again].id, "M:s/1");
        let held = state.clone();
        let refused = state.retry(&graph, "M:s/1").unwrap_err();
        assert!(refused.contains("is held by w1, not failed"), "{refused}");
        assert_eq!(state, held);
        state.report("M:s/1", "w1", false, None).unwrap();
        state.retry(&graph, "M:s/1").unwrap();
        assert_eq!(state.retries.get("M:s/1"), Some(&2));
        assert_eq!(state.done, done);
        let done_refused = state.retry(&graph, "L3").unwrap_err();
        assert!(
            done_refused.contains("is done, not failed"),
            "{done_refused}"
        );
        assert_eq!(state.done, done);
        let restarted = started(state.next(&graph, limits(1), "w1", "t3").unwrap());
        assert_eq!(graph.tasks[restarted].id, "M:s/1");
        state.report("M:s/1", "w1", true, None).unwrap();
        assert!(state.done.contains_key("M:s/1"));
        assert!(state.done.contains_key("L3"));
        let line = started(state.next(&graph, limits(2), "w1", "t4").unwrap());
        assert!(graph.tasks[line].id == "L1" || graph.tasks[line].id == "L2");
    }

    #[test]
    fn retry_does_not_hand_out_a_task_another_worker_holds() {
        let closures = [closure("A/1", &["A/1"]), closure("B/1", &["B/1"])];
        let graph = graph_of(&closures, &["A/1", "B/1"], &[("A/1", 9), ("B/1", 1)]);
        let mut state = RunState::default();
        let first = started(state.next(&graph, limits(2), "w1", "t0").unwrap());
        let second = started(state.next(&graph, limits(2), "w2", "t0").unwrap());
        assert_eq!(graph.tasks[first].id, "L1");
        assert_eq!(graph.tasks[second].id, "L2");
        state.report("L1", "w1", false, None).unwrap();
        let snapshot = state.clone();
        let err = state.retry(&graph, "L2").unwrap_err();
        assert!(err.contains("held by w2, not failed"), "{err}");
        assert_eq!(state, snapshot);
        assert_eq!(state.running["L2"].worker, "w2");
        state.retry(&graph, "L1").unwrap();
        let again = started(state.next(&graph, limits(2), "w1", "t1").unwrap());
        assert_eq!(graph.tasks[again].id, "L1");
        assert_eq!(state.running["L1"].worker, "w1");
        assert_eq!(state.running["L2"].worker, "w2");
    }

    #[test]
    fn retry_refuses_a_failed_task_that_is_still_held() {
        let graph = graph_of(&[closure("A/1", &["A/1"])], &["A/1"], &[]);
        let mut state = RunState::default();
        state.failed.insert(
            "L1".to_string(),
            Ended {
                worker: "w1".to_string(),
                seconds: None,
            },
        );
        state.running.insert(
            "L1".to_string(),
            Held {
                worker: "w2".to_string(),
                since: "t0".to_string(),
                ..Held::default()
            },
        );
        let snapshot = state.clone();
        let err = state.retry(&graph, "L1").unwrap_err();
        assert!(err.contains("held by w2, not failed"), "{err}");
        assert_eq!(state, snapshot);
    }

    #[test]
    fn retry_leaves_a_succeeded_task_done() {
        let graph = graph_of(&[closure("A/1", &["A/1"])], &["A/1"], &[]);
        let mut state = RunState::default();
        state.done.insert(
            "L1".to_string(),
            Ended {
                worker: "w1".to_string(),
                seconds: Some(4),
            },
        );
        state.failed.insert(
            "L1".to_string(),
            Ended {
                worker: "w1".to_string(),
                seconds: None,
            },
        );
        let snapshot = state.clone();
        let err = state.retry(&graph, "L1").unwrap_err();
        assert!(err.contains("done, not failed"), "{err}");
        assert_eq!(state, snapshot);
        assert_eq!(state.done["L1"].seconds, Some(4));
        assert!(state.retries.is_empty());
    }

    #[test]
    fn a_report_for_a_task_the_worker_does_not_hold_is_refused() {
        let closures = [closure("A/1", &["A/1"])];
        let graph = graph_of(&closures, &["A/1"], &[]);
        let mut state = RunState::default();
        assert!(state.report("L1", "w1", true, None).is_err());
        started(state.next(&graph, limits(1), "w1", "t0").unwrap());
        assert!(state.report("L1", "w2", true, None).is_err());
        assert!(state.report("L1", "w1", true, None).is_ok());
        assert!(state.report("L1", "w1", true, None).is_err());
    }

    #[test]
    fn no_more_tasks_are_held_than_there_are_workers() {
        let closures = [
            closure("A/1", &["A/1"]),
            closure("B/1", &["B/1"]),
            closure("C/1", &["C/1"]),
        ];
        let graph = graph_of(&closures, &["A/1", "B/1", "C/1"], &[]);
        let mut state = RunState::default();
        started(state.next(&graph, limits(2), "w1", "t0").unwrap());
        started(state.next(&graph, limits(2), "w2", "t0").unwrap());
        assert_eq!(
            state.next(&graph, limits(2), "w3", "t0").unwrap(),
            Next::Wait
        );
        // The inode budget holds a third task back the same way.
        let mut tight = RunState::default();
        let budget = Limits {
            workers: 3,
            inode_budget: Some(150),
        };
        started(tight.next(&graph, budget, "w1", "t0").unwrap());
        assert_eq!(tight.next(&graph, budget, "w2", "t0").unwrap(), Next::Wait);
    }

    #[test]
    fn worker_names_are_plain() {
        assert!(is_worker_name("node-12.job_4242"));
        assert!(!is_worker_name(""));
        assert!(!is_worker_name("-x"));
        assert!(!is_worker_name("a/b"));
        assert!(!is_worker_name("a b"));
        assert!(!is_worker_name(&"a".repeat(65)));
    }
}
