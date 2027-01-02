//! Filling one node: which ready tasks start, and on how many cores each.
//!
//! `stack next` hands a worker one task and says nothing about its width. A
//! build is not one size: the same package compiles on 4 cores or on 64, and
//! the width that serves the run depends on what else is ready. This module
//! answers a node that states what it has free. Each ready task is offered
//! at several core counts. A core count gives a build time and a peak memory
//! through the task's [`Profile`]. A mixed-integer program then picks at most
//! one core count per task so that the cores, the memory and the inode budget
//! hold and the summed value is largest.
//!
//! The value of a task at a core count is its speed-up over the reference
//! core count, times a factor from 1 to 2 that grows with the task's
//! priority: the ready task with the longest chain of work behind it counts
//! double a task with nothing behind it. The speed-up follows Amdahl's law,
//! so each further core adds less. With many tasks ready the program spreads
//! the cores over many narrow builds; with few ready it widens them; and a
//! task on the longest chain is widened before a leaf, without keeping the
//! leaf from starting.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::schedule::{
    Candidate, Frontier, Held, Method, RunState, ScheduleError, Seen, Task, TaskGraph,
};

/// How one piece of software builds on more or fewer cores.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The share of the build time at one core that more cores shorten,
    /// from 0 to 1. Configure, install and test steps are the rest.
    #[serde(default = "default_parallel_fraction")]
    pub parallel_fraction: f64,
    /// The fewest cores the build is given.
    #[serde(default = "default_min_cores")]
    pub min_cores: u32,
    /// Cores past this count do not shorten the build. 0 is no such count.
    #[serde(default)]
    pub max_cores: u32,
    /// Memory in MiB the build needs whatever its width.
    #[serde(default = "default_mem_base_mb")]
    pub mem_base_mb: u64,
    /// Memory in MiB each core adds.
    #[serde(default = "default_mem_per_core_mb")]
    pub mem_per_core_mb: u64,
}

fn default_parallel_fraction() -> f64 {
    0.8
}

fn default_min_cores() -> u32 {
    1
}

fn default_mem_base_mb() -> u64 {
    2048
}

fn default_mem_per_core_mb() -> u64 {
    1024
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            parallel_fraction: default_parallel_fraction(),
            min_cores: default_min_cores(),
            max_cores: 0,
            mem_base_mb: default_mem_base_mb(),
            mem_per_core_mb: default_mem_per_core_mb(),
        }
    }
}

/// The profiles of a site: a default and one per software name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    /// The core count a task's weight was measured at.
    #[serde(default = "default_reference_cores")]
    pub reference_cores: u32,
    /// Seconds one unit of weight stands for.
    #[serde(default = "default_seconds_per_weight")]
    pub seconds_per_weight: f64,
    /// The profile of software with no entry in `software`.
    #[serde(default)]
    pub default: Profile,
    /// Profiles by software name, the part of a module name before the
    /// first `/`.
    #[serde(default)]
    pub software: BTreeMap<String, Profile>,
}

fn default_reference_cores() -> u32 {
    1
}

fn default_seconds_per_weight() -> f64 {
    1.0
}

impl Default for Profiles {
    fn default() -> Self {
        Self {
            reference_cores: default_reference_cores(),
            seconds_per_weight: default_seconds_per_weight(),
            default: Profile::default(),
            software: BTreeMap::new(),
        }
    }
}

impl Profiles {
    /// Why these profiles cannot be used, if they cannot.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        if self.reference_cores == 0 {
            return Some("reference_cores is at least 1".to_string());
        }
        if !(self.seconds_per_weight.is_finite() && self.seconds_per_weight > 0.0) {
            return Some("seconds_per_weight is a number above 0".to_string());
        }
        let named = self.software.iter().map(|(name, p)| (name.as_str(), p));
        for (name, profile) in std::iter::once(("default", &self.default)).chain(named) {
            if !(profile.parallel_fraction.is_finite()
                && (0.0..=1.0).contains(&profile.parallel_fraction))
            {
                return Some(format!("{name}: parallel_fraction is from 0 to 1"));
            }
            if profile.min_cores == 0 {
                return Some(format!("{name}: min_cores is at least 1"));
            }
            if profile.max_cores != 0 && profile.max_cores < profile.min_cores {
                return Some(format!("{name}: max_cores is 0 or at least min_cores"));
            }
        }
        None
    }

    /// The profile of a task: that of the software its module names.
    #[must_use]
    pub fn of(&self, task: &Task) -> Profile {
        let name = task.module.split('/').next().unwrap_or("");
        self.software.get(name).copied().unwrap_or(self.default)
    }

    /// Build time of `task` on `cores` cores, in units of its weight.
    ///
    /// The weight is the time at `reference_cores`. The serial share of the
    /// one-core time stays; the parallel share falls with the core count, up
    /// to the profile's `max_cores`.
    #[must_use]
    pub fn relative_time(&self, profile: &Profile, cores: u32) -> f64 {
        let p = profile.parallel_fraction;
        let cap = |c: u32| -> f64 {
            let c = if profile.max_cores == 0 {
                c
            } else {
                c.min(profile.max_cores)
            };
            f64::from(c.max(1))
        };
        let at = |c: u32| -> f64 { (1.0 - p) + p / cap(c) };
        at(cores) / at(self.reference_cores)
    }

    /// Expected seconds of `task` on `cores` cores, rounded up.
    #[must_use]
    pub fn seconds(&self, task: &Task, cores: u32) -> u64 {
        let profile = self.of(task);
        let seconds =
            task.weight as f64 * self.seconds_per_weight * self.relative_time(&profile, cores);
        if seconds.is_finite() && seconds > 0.0 {
            seconds.ceil().min(u64::MAX as f64) as u64
        } else {
            0
        }
    }

    /// Peak memory in MiB of `task` on `cores` cores.
    #[must_use]
    pub fn mem_mb(&self, task: &Task, cores: u32) -> u64 {
        let profile = self.of(task);
        profile
            .mem_base_mb
            .saturating_add(profile.mem_per_core_mb.saturating_mul(u64::from(cores)))
    }

    /// The most cores `task` can build on with `cores` cores and `mem_mb`
    /// memory. `None` when that is fewer than it builds on at all.
    fn widest(&self, task: &Task, cores: u32, mem_mb: Option<u64>) -> Option<u32> {
        let profile = self.of(task);
        let mut most = if profile.max_cores == 0 {
            cores
        } else {
            cores.min(profile.max_cores)
        };
        if let Some(total) = mem_mb {
            let for_cores = total.checked_sub(profile.mem_base_mb)?;
            if let Some(held) = for_cores.checked_div(profile.mem_per_core_mb) {
                most = most.min(u32::try_from(held).unwrap_or(u32::MAX));
            }
        }
        (most >= profile.min_cores).then_some(most)
    }

    /// What `task` takes at the core count at which `node` has to grow the
    /// least to hold it.
    fn closest(&self, task: &Task, node: &Node) -> Option<Room> {
        let profile = self.of(task);
        let cores = node.cores.max(profile.min_cores);
        ladder(profile.min_cores, profile.max_cores, cores)
            .into_iter()
            .map(|cores| Room {
                cores,
                mem_mb: self.mem_mb(task, cores),
                seconds: self.seconds(task, cores),
            })
            .min_by(|a, b| node.growth(a).total_cmp(&node.growth(b)))
    }

    /// The allocation with which a run goes on that stopped because `node`
    /// holds none of the `ready` tasks. They come in order of priority, and
    /// `left` has them and the tasks that wait for them.
    fn required<'t>(
        &self,
        node: &Node,
        ready: impl Iterator<Item = &'t Task>,
        left: impl Iterator<Item = &'t Task> + Clone,
    ) -> Option<Required> {
        let (task, room) = ready
            .filter_map(|task| Some((task, self.closest(task, node)?)))
            .min_by(|(_, a), (_, b)| node.growth(a).total_cmp(&node.growth(b)))?;
        // The node gets the cores of the build that needs the most of them,
        // and offers the others that many too.
        let cores = left
            .clone()
            .map(|task| self.of(task).min_cores)
            .fold(node.cores, u32::max);
        let wide = Node { cores, ..*node };
        Some(Required {
            least: TaskRoom {
                id: task.id.clone(),
                room,
            },
            most: left
                .filter_map(|task| self.closest(task, &wide))
                .fold(Room::default(), Room::or),
        })
    }
}

/// What a node states when it asks for work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    /// Cores of the node's allocation.
    pub cores: u32,
    /// Memory of the allocation in MiB. `None` is no memory limit.
    pub mem_mb: Option<u64>,
    /// Seconds the allocation has left. A task expected to take longer is
    /// not started. `None` is no time limit.
    pub seconds_left: Option<u64>,
    /// Inodes the tasks held by all nodes may use together. `None` is no
    /// limit.
    pub inode_budget: Option<u64>,
}

impl Node {
    /// How many times as large the node has to be for `room`: the largest
    /// factor over its cores, its memory and its time.
    fn growth(&self, room: &Room) -> f64 {
        let factor = |need: u64, have: u64| need as f64 / have.max(1) as f64;
        let cores = factor(u64::from(room.cores), u64::from(self.cores));
        let memory = self.mem_mb.map_or(0.0, |have| factor(room.mem_mb, have));
        let time = self
            .seconds_left
            .map_or(0.0, |have| factor(room.seconds, have));
        cores.max(memory).max(time)
    }
}

/// The size of a build, or of the node that holds it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Room {
    /// Cores.
    pub cores: u32,
    /// Peak memory in MiB.
    pub mem_mb: u64,
    /// Expected seconds.
    pub seconds: u64,
}

impl Room {
    /// Room for the one build or the other.
    fn or(self, other: Self) -> Self {
        Self {
            cores: self.cores.max(other.cores),
            mem_mb: self.mem_mb.max(other.mem_mb),
            seconds: self.seconds.max(other.seconds),
        }
    }
}

impl std::fmt::Display for Room {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.cores, self.mem_mb, self.seconds)
    }
}

/// One task and the room it takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaskRoom {
    /// The task id.
    pub id: String,
    /// The room.
    #[serde(flatten)]
    pub room: Room,
}

/// The allocation with which a run goes on after a node was too small for
/// every ready task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Required {
    /// The ready task the node comes closest to holding. A node of this size
    /// starts it.
    pub least: TaskRoom,
    /// The largest cores, memory and time over the tasks left that wait for
    /// no failed one. A node of this size builds all of them.
    pub most: Room,
}

/// One task to start on the asking node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Placement {
    /// Index into the graph's tasks.
    #[serde(skip)]
    pub task: usize,
    /// The task id.
    pub id: String,
    /// Cores for the build.
    pub cores: u32,
    /// Memory in MiB set aside for it.
    pub mem_mb: u64,
    /// Expected seconds at that core count.
    pub seconds: u64,
}

/// What a node that asks for work is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fill {
    /// Start these tasks.
    Start {
        /// The tasks, highest priority first.
        placements: Vec<Placement>,
        /// How the choice was reached.
        method: Method,
    },
    /// Nothing more fits this node now. Ask again.
    Wait,
    /// Every task built.
    Complete,
    /// Nothing runs anywhere and no task left can start on this node.
    Stuck {
        /// Ids of the tasks that cannot start, in graph order.
        blocked: Vec<String>,
        /// The allocation that would do. `None` when every task left waits
        /// for a failed one.
        required: Option<Required>,
    },
}

/// The most ready tasks one request offers to the solver: of those that fit
/// the node, the ones with the highest priority. The rest wait for the next
/// request.
pub const MAX_OFFERED: usize = 64;

/// One task at one core count.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Offer {
    /// Position of the task among the offered tasks.
    slot: usize,
    task: usize,
    cores: u32,
    mem_mb: u64,
    seconds: u64,
    inodes: u64,
    value: f64,
}

/// The core counts a task is offered at on a node with `free` cores: the
/// powers of two from `min` up, and the largest count that is allowed.
fn ladder(min: u32, max: u32, free: u32) -> Vec<u32> {
    let top = if max == 0 { free } else { free.min(max) };
    let mut counts = Vec::new();
    if min == 0 || top < min {
        return counts;
    }
    let mut c = min;
    while c < top {
        counts.push(c);
        c = c.saturating_mul(2);
    }
    counts.push(top);
    counts
}

/// Pick at most one offer per task, and at most `most` tasks, within the
/// free cores, memory and inodes so that the summed value is largest.
/// Returns positions in `offers`.
fn solve_fill(
    offers: &[Offer],
    slots: usize,
    most: usize,
    cores_free: u32,
    mem_free: Option<u64>,
    inodes_free: Option<u64>,
) -> Result<Vec<usize>, ScheduleError> {
    use good_lp::{constraint, variable, Expression, ProblemVariables, Solution, SolverModel};

    let n = offers.len();
    let mut vars = ProblemVariables::new();
    let x: Vec<good_lp::Variable> = (0..n).map(|_| vars.add(variable().binary())).collect();
    // Values are scaled to the largest one, and a fraction that falls with
    // the position orders equal choices, so the answer is the same on every
    // run and every solver.
    let largest = offers.iter().fold(0.0f64, |m, o| m.max(o.value)).max(1.0);
    let tie = |rank: usize| -> f64 { 1e-6 * ((n - rank) as f64) / (n as f64) };
    let objective: Expression = x
        .iter()
        .enumerate()
        .map(|(rank, v)| (offers[rank].value / largest + tie(rank)) * *v)
        .sum();
    let cores: Expression = x
        .iter()
        .enumerate()
        .map(|(rank, v)| (f64::from(offers[rank].cores) / f64::from(cores_free.max(1))) * *v)
        .sum();
    let mut model = vars
        .maximise(objective)
        .using(crate::schedule::solver())
        .with(constraint!(cores <= 1.0));
    if let Some(free) = mem_free {
        let scale = free.max(1) as f64;
        let load: Expression = x
            .iter()
            .enumerate()
            .map(|(rank, v)| (offers[rank].mem_mb as f64 / scale) * *v)
            .sum();
        model = model.with(constraint!(load <= 1.0));
    }
    if let Some(free) = inodes_free {
        let scale = free.max(1) as f64;
        let load: Expression = x
            .iter()
            .enumerate()
            .map(|(rank, v)| (offers[rank].inodes as f64 / scale) * *v)
            .sum();
        model = model.with(constraint!(load <= 1.0));
    }
    if most < slots {
        let limit = most as f64;
        let count: Expression = x.iter().map(|v| 1.0 * *v).sum();
        model = model.with(constraint!(count <= limit));
    }
    for slot in 0..slots {
        let once: Expression = x
            .iter()
            .enumerate()
            .filter(|(rank, _)| offers[*rank].slot == slot)
            .map(|(_, v)| 1.0 * *v)
            .sum();
        model = model.with(constraint!(once <= 1.0));
    }
    let solution = model
        .solve()
        .map_err(|error| ScheduleError::Solver(error.to_string()))?;
    let picked: Vec<usize> = (0..n).filter(|&i| solution.value(x[i]) > 0.5).collect();
    // The model works in floating point; the result is checked in integers.
    let cores_used: u64 = picked.iter().map(|&i| u64::from(offers[i].cores)).sum();
    let mem_used = picked
        .iter()
        .fold(0u64, |sum, &i| sum.saturating_add(offers[i].mem_mb));
    let inodes_used = picked
        .iter()
        .fold(0u64, |sum, &i| sum.saturating_add(offers[i].inodes));
    let mut seen = vec![false; slots];
    let mut twice = false;
    for &i in &picked {
        twice |= std::mem::replace(&mut seen[offers[i].slot], true);
    }
    if twice
        || picked.len() > most
        || cores_used > u64::from(cores_free)
        || mem_free.is_some_and(|free| mem_used > free)
        || inodes_free.is_some_and(|free| inodes_used > free)
    {
        return Err(ScheduleError::Solver(format!(
            "the solver's choice of {} task(s) with {cores_used} core(s), {mem_used} MiB and {inodes_used} inodes breaks the node's limits",
            picked.len()
        )));
    }
    Ok(picked)
}

impl RunState {
    /// Answer `worker`, a node with the capacity `node`, and record the
    /// tasks handed out. `now` is written as the hand-out time and
    /// `lease_until`, when given, as the time each task is lost at.
    ///
    /// The tasks the node already holds keep their cores and memory; the
    /// answer fills what is left.
    pub fn fill(
        &mut self,
        graph: &TaskGraph,
        profiles: &Profiles,
        node: Node,
        worker: &str,
        now: &str,
        lease_until: Option<&str>,
    ) -> Result<Fill, ScheduleError> {
        graph.fits_budget(node.inode_budget)?;
        let Frontier {
            left,
            ready,
            index,
            blocked: behind_failed,
        } = self.frontier(graph)?;
        if left.is_empty() && self.running.is_empty() {
            return Ok(if self.failed.is_empty() {
                Fill::Complete
            } else {
                Fill::Stuck {
                    blocked: Vec::new(),
                    required: None,
                }
            });
        }
        let mine: Vec<&Held> = self
            .running
            .values()
            .filter(|held| held.worker == worker)
            .collect();
        let cores_held: u64 = mine
            .iter()
            .map(|held| u64::from(held.cores.unwrap_or(node.cores)))
            .sum();
        let mem_held = mine.iter().fold(0u64, |sum, held| {
            sum.saturating_add(held.mem_mb.unwrap_or(0))
        });
        let cores_free =
            u32::try_from(u64::from(node.cores).saturating_sub(cores_held)).unwrap_or(u32::MAX);
        let mem_free = node.mem_mb.map(|total| total.saturating_sub(mem_held));
        // Free cores the other nodes stated. This node leaves them their
        // share of the ready tasks.
        let others_free = self
            .nodes
            .iter()
            .filter(|(name, _)| name.as_str() != worker)
            .fold(0u64, |sum, (_, seen)| {
                sum.saturating_add(u64::from(seen.free_cores))
            });
        self.see(worker, cores_free, lease_until);
        let inodes_in_use: u64 = self
            .running
            .keys()
            .filter_map(|id| index.get(id.as_str()))
            .fold(0u64, |sum, &i| sum.saturating_add(graph.tasks[i].inodes));
        let inodes_free = node
            .inode_budget
            .map(|budget| budget.saturating_sub(inodes_in_use));

        let mut sorted = ready.clone();
        sorted.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.task.cmp(&b.task)));

        // A task that runs alone is ready when nothing runs anywhere, and then
        // takes the node.
        let alone = |candidate: &Candidate| -> Option<Placement> {
            let task = &graph.tasks[candidate.task];
            let cores = profiles.widest(task, node.cores, node.mem_mb)?;
            let seconds = profiles.seconds(task, cores);
            let fits = task.exclusive
                && node.seconds_left.is_none_or(|left| seconds <= left)
                && inodes_free.is_none_or(|free| task.inodes <= free);
            fits.then(|| Placement {
                task: candidate.task,
                id: task.id.clone(),
                cores,
                mem_mb: profiles.mem_mb(task, cores),
                seconds,
            })
        };
        if let Some(placement) = sorted.first().and_then(alone) {
            return Ok(self.start_alone(placement, worker, now, lease_until));
        }

        let top_priority = sorted.first().map_or(1, |c| c.priority).max(1) as f64;
        let mut offers: Vec<Offer> = Vec::new();
        let mut slots = 0usize;
        for candidate in sorted.iter().filter(|c| !graph.tasks[c.task].exclusive) {
            if slots == MAX_OFFERED {
                break;
            }
            let task = &graph.tasks[candidate.task];
            let profile = profiles.of(task);
            let before = offers.len();
            for cores in ladder(profile.min_cores, profile.max_cores, cores_free) {
                let mem_mb = profiles.mem_mb(task, cores);
                let seconds = profiles.seconds(task, cores);
                if mem_free.is_some_and(|free| mem_mb > free)
                    || node.seconds_left.is_some_and(|left| seconds > left)
                    || inodes_free.is_some_and(|free| task.inodes > free)
                {
                    continue;
                }
                let speed = 1.0
                    / profiles
                        .relative_time(&profile, cores)
                        .max(f64::MIN_POSITIVE);
                offers.push(Offer {
                    slot: slots,
                    task: candidate.task,
                    cores,
                    mem_mb,
                    seconds,
                    inodes: task.inodes,
                    value: (1.0 + candidate.priority as f64 / top_priority) * speed,
                });
            }
            if offers.len() > before {
                slots += 1;
            }
        }
        if offers.is_empty() {
            if let Some(placement) = sorted.iter().find_map(alone) {
                return Ok(self.start_alone(placement, worker, now, lease_until));
            }
            if !ready.is_empty() {
                // Nothing that is ready fits this node, so the others do
                // not wait for it.
                self.see(worker, 0, lease_until);
            }
            return Ok(if !self.running.is_empty() {
                Fill::Wait
            } else {
                let open = left.iter().filter(|&&i| !behind_failed[i]);
                Fill::Stuck {
                    blocked: left.iter().map(|&i| graph.tasks[i].id.clone()).collect(),
                    required: profiles.required(
                        &node,
                        sorted.iter().map(|c| &graph.tasks[c.task]),
                        open.map(|&i| &graph.tasks[i]),
                    ),
                }
            });
        }
        let most = if others_free == 0 {
            slots
        } else {
            let mine = u64::from(cores_free);
            let share = (slots as u64)
                .saturating_mul(mine)
                .div_ceil(mine.saturating_add(others_free));
            usize::try_from(share).unwrap_or(slots).clamp(1, slots)
        };
        let picked = solve_fill(&offers, slots, most, cores_free, mem_free, inodes_free)?;
        let placements: Vec<Placement> = picked
            .iter()
            .map(|&i| {
                let offer = &offers[i];
                Placement {
                    task: offer.task,
                    id: graph.tasks[offer.task].id.clone(),
                    cores: offer.cores,
                    mem_mb: offer.mem_mb,
                    seconds: offer.seconds,
                }
            })
            .collect();
        if placements.is_empty() {
            return Ok(Fill::Wait);
        }
        for placement in &placements {
            self.hold(placement, worker, now, lease_until);
        }
        let placed = placements
            .iter()
            .fold(0u32, |sum, p| sum.saturating_add(p.cores));
        self.see(worker, cores_free.saturating_sub(placed), lease_until);
        Ok(Fill::Start {
            placements,
            method: Method::Milp,
        })
    }

    /// Hand `worker` one task that has the node to itself.
    fn start_alone(
        &mut self,
        placement: Placement,
        worker: &str,
        now: &str,
        lease_until: Option<&str>,
    ) -> Fill {
        self.hold(&placement, worker, now, lease_until);
        self.see(worker, 0, lease_until);
        Fill::Start {
            placements: vec![placement],
            method: Method::Priority,
        }
    }

    fn hold(&mut self, placement: &Placement, worker: &str, now: &str, lease_until: Option<&str>) {
        self.running.insert(
            placement.id.clone(),
            Held {
                worker: worker.to_string(),
                since: now.to_string(),
                cores: Some(placement.cores),
                mem_mb: Some(placement.mem_mb),
                lease_until: lease_until.map(str::to_string),
            },
        );
    }

    /// Record what `worker` has free and until when the record counts.
    fn see(&mut self, worker: &str, free_cores: u32, until: Option<&str>) {
        self.nodes.insert(
            worker.to_string(),
            Seen {
                free_cores,
                until: until.map(str::to_string),
            },
        );
    }

    /// Set the lease of every task `worker` holds to `lease_until`.
    pub fn renew(&mut self, worker: &str, lease_until: &str) {
        for held in self.running.values_mut() {
            if held.worker == worker {
                held.lease_until = Some(lease_until.to_string());
            }
        }
    }
}

/// A run of the graph on equal nodes that each ask [`RunState::fill`] for
/// work, with every build taking the seconds its profile gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FillSimulation {
    /// Nodes that ask for work.
    pub nodes: usize,
    /// Cores of each node.
    pub cores: u32,
    /// Seconds until the last build ends.
    pub makespan_s: u64,
    /// Core-seconds the builds were given.
    pub busy_core_seconds: u64,
    /// Core-seconds the nodes were held for: nodes times cores times
    /// `makespan_s`.
    pub held_core_seconds: u64,
    /// Tasks that built.
    pub built: usize,
    /// The most cores one build was given.
    pub widest: u32,
    /// Answers that started a set of tasks.
    pub starts: usize,
}

/// Run `graph` on `nodes` nodes of the shape `node`. The nodes ask in turn
/// at time 0 and again each time a build ends. A graph that cannot finish
/// on such nodes ends with `built` below its task count.
pub fn simulate_fill(
    graph: &TaskGraph,
    profiles: &Profiles,
    nodes: usize,
    node: Node,
) -> Result<FillSimulation, ScheduleError> {
    let mut state = RunState {
        schema_version: 1,
        ..RunState::default()
    };
    let names: Vec<String> = (0..nodes).map(|n| format!("node{n}")).collect();
    // End time, task id and node of every build that runs.
    let mut running: Vec<(u64, String, usize)> = Vec::new();
    let mut clock = 0u64;
    let mut busy = 0u64;
    let mut widest = 0u32;
    let mut starts = 0usize;
    loop {
        for (n, name) in names.iter().enumerate() {
            if let Fill::Start { placements, .. } =
                state.fill(graph, profiles, node, name, "", None)?
            {
                starts += 1;
                for placement in placements {
                    let seconds = placement.seconds.max(1);
                    busy = busy.saturating_add(u64::from(placement.cores).saturating_mul(seconds));
                    widest = widest.max(placement.cores);
                    running.push((clock.saturating_add(seconds), placement.id, n));
                }
            }
        }
        let Some(next) = running.iter().map(|(end, _, _)| *end).min() else {
            break;
        };
        clock = next;
        let (ended, still): (Vec<_>, Vec<_>) =
            running.into_iter().partition(|(end, _, _)| *end == next);
        running = still;
        for (_, id, n) in ended {
            state
                .report(&id, &names[n], true, None)
                .map_err(ScheduleError::Solver)?;
        }
    }
    Ok(FillSimulation {
        nodes,
        cores: node.cores,
        makespan_s: clock,
        busy_core_seconds: busy,
        held_core_seconds: (nodes as u64)
            .saturating_mul(u64::from(node.cores))
            .saturating_mul(clock),
        built: state.done.len(),
        widest,
        starts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schedule::TaskKind;

    fn task(id: &str, weight: u64, needs: &[&str]) -> Task {
        Task {
            id: id.to_string(),
            kind: TaskKind::Line,
            line: None,
            module: format!("{id}/1.0"),
            text: format!("{id}-1.0.eb"),
            modules: vec![format!("{id}/1.0")],
            weight,
            inodes: 10,
            needs: needs.iter().map(|n| (*n).to_string()).collect(),
            exclusive: false,
            cpu: false,
        }
    }

    fn state() -> RunState {
        RunState {
            schema_version: 1,
            ..RunState::default()
        }
    }

    fn node(cores: u32) -> Node {
        Node {
            cores,
            mem_mb: None,
            seconds_left: None,
            inode_budget: None,
        }
    }

    fn started(fill: &Fill) -> Vec<(String, u32)> {
        match fill {
            Fill::Start { placements, .. } => {
                let mut list: Vec<(String, u32)> =
                    placements.iter().map(|p| (p.id.clone(), p.cores)).collect();
                list.sort();
                list
            }
            other => panic!("expected a start, got {other:?}"),
        }
    }

    #[test]
    fn the_time_at_the_reference_core_count_is_the_weight() {
        let profiles = Profiles {
            reference_cores: 8,
            ..Profiles::default()
        };
        let t = task("a", 100, &[]);
        assert_eq!(profiles.seconds(&t, 8), 100);
        assert!(profiles.seconds(&t, 16) < 100);
        assert!(profiles.seconds(&t, 4) > 100);
    }

    #[test]
    fn cores_past_max_cores_do_not_shorten_a_build() {
        let mut profiles = Profiles::default();
        profiles.default.max_cores = 4;
        let t = task("a", 100, &[]);
        assert_eq!(profiles.seconds(&t, 4), profiles.seconds(&t, 64));
    }

    #[test]
    fn the_ladder_doubles_from_the_minimum_and_ends_at_the_free_cores() {
        assert_eq!(ladder(1, 0, 12), [1, 2, 4, 8, 12]);
        assert_eq!(ladder(4, 0, 16), [4, 8, 16]);
        assert_eq!(ladder(4, 8, 64), [4, 8]);
        assert!(ladder(4, 0, 3).is_empty());
    }

    #[test]
    fn one_ready_task_takes_the_node() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[])],
        };
        let mut run = state();
        let fill = run
            .fill(&graph, &Profiles::default(), node(16), "n1", "t", None)
            .unwrap();
        assert_eq!(started(&fill), [("a".to_string(), 16)]);
        assert_eq!(run.running["a"].cores, Some(16));
    }

    #[test]
    fn many_ready_tasks_share_the_cores() {
        let graph = TaskGraph {
            tasks: (0..8).map(|i| task(&format!("t{i}"), 10, &[])).collect(),
        };
        let mut run = state();
        let fill = run
            .fill(&graph, &Profiles::default(), node(16), "n1", "t", None)
            .unwrap();
        let list = started(&fill);
        assert_eq!(list.len(), 8);
        assert_eq!(list.iter().map(|(_, c)| c).sum::<u32>(), 16);
    }

    #[test]
    fn the_task_with_work_behind_it_gets_more_cores() {
        let graph = TaskGraph {
            tasks: vec![
                task("root", 10, &[]),
                task("leaf", 10, &[]),
                task("after", 1000, &["root"]),
            ],
        };
        let mut run = state();
        let fill = run
            .fill(&graph, &Profiles::default(), node(12), "n1", "t", None)
            .unwrap();
        let list = started(&fill);
        let cores = |id: &str| list.iter().find(|(i, _)| i == id).map_or(0, |(_, c)| *c);
        assert!(cores("root") > cores("leaf"), "{list:?}");
    }

    #[test]
    fn memory_keeps_the_builds_within_the_node() {
        let graph = TaskGraph {
            tasks: (0..4).map(|i| task(&format!("t{i}"), 10, &[])).collect(),
        };
        let mut run = state();
        let mut capped = node(16);
        // Each build needs 2048 MiB and 1024 MiB a core: two one-core builds
        // fit in 7000 MiB, three do not.
        capped.mem_mb = Some(7000);
        let fill = run
            .fill(&graph, &Profiles::default(), capped, "n1", "t", None)
            .unwrap();
        let Fill::Start { placements, .. } = &fill else {
            panic!("{fill:?}");
        };
        assert!(placements.iter().map(|p| p.mem_mb).sum::<u64>() <= 7000);
        assert!(placements.len() <= 2);
    }

    /// Profiles in which the software `name` needs 60000 MiB at any width.
    fn large(name: &str) -> Profiles {
        let profile = Profile {
            mem_base_mb: 60_000,
            ..Profile::default()
        };
        Profiles {
            software: BTreeMap::from([(name.to_string(), profile)]),
            ..Profiles::default()
        }
    }

    #[test]
    fn a_task_that_runs_alone_takes_the_cores_the_memory_allows() {
        let mut graph = TaskGraph {
            tasks: vec![task("a", 10, &[])],
        };
        graph.tasks[0].exclusive = true;
        let mut small = node(8);
        // 2048 MiB and 1024 MiB a core: 8192 MiB hold six cores.
        small.mem_mb = Some(8192);
        let fill = state()
            .fill(&graph, &Profiles::default(), small, "n1", "t", None)
            .unwrap();
        assert_eq!(started(&fill), [("a".to_string(), 6)]);
        small.mem_mb = Some(3071);
        let fill = state()
            .fill(&graph, &Profiles::default(), small, "n1", "t", None)
            .unwrap();
        assert!(matches!(fill, Fill::Stuck { .. }), "{fill:?}");
    }

    #[test]
    fn a_node_too_small_for_the_first_task_takes_the_next_that_fits() {
        let mut small = node(4);
        small.mem_mb = Some(8192);
        // The task that runs alone is first in line, then last.
        for exclusive in [0, 1] {
            let mut graph = TaskGraph {
                tasks: vec![task("large", 100, &[]), task("small", 10, &[])],
            };
            graph.tasks[exclusive].exclusive = true;
            let fill = state()
                .fill(&graph, &large("large"), small, "n1", "t", None)
                .unwrap();
            assert_eq!(started(&fill), [("small".to_string(), 4)]);
        }
    }

    /// The allocation a stuck answer names: the least task, its room, and the
    /// most.
    fn required(fill: &Fill) -> Option<(&str, Room, Room)> {
        let Fill::Stuck { required, .. } = fill else {
            panic!("expected stuck, got {fill:?}");
        };
        let Required { least, most } = required.as_ref()?;
        Some((least.id.as_str(), least.room, *most))
    }

    fn room(cores: u32, mem_mb: u64, seconds: u64) -> Room {
        Room {
            cores,
            mem_mb,
            seconds,
        }
    }

    #[test]
    fn a_node_too_small_for_every_ready_task_names_the_allocation_that_would_do() {
        let graph = TaskGraph {
            tasks: vec![
                task("a", 10, &[]),
                task("wide", 10, &[]),
                task("large", 10, &["a"]),
            ],
        };
        let mut profiles = large("large");
        let four_cores = Profile {
            min_cores: 4,
            ..Profile::default()
        };
        profiles.software.insert("wide".to_string(), four_cores);
        let mut small = node(2);
        small.mem_mb = Some(1024);
        let fill = state()
            .fill(&graph, &profiles, small, "n1", "t", None)
            .unwrap();
        // large waits for a, so it counts for the rest of the plan only.
        assert_eq!(
            required(&fill),
            Some(("a", room(1, 3072, 10), room(4, 61_024, 10)))
        );
    }

    #[test]
    fn a_node_short_of_time_is_asked_for_a_wide_build() {
        let graph = TaskGraph {
            tasks: vec![task("longer", 2000, &[]), task("long", 1000, &[])],
        };
        let mut closing = node(4);
        closing.seconds_left = Some(100);
        let fill = state()
            .fill(&graph, &Profiles::default(), closing, "n1", "t", None)
            .unwrap();
        assert_eq!(
            required(&fill),
            Some(("long", room(4, 6144, 400), room(4, 6144, 800)))
        );
    }

    #[test]
    fn a_task_behind_a_failed_one_asks_for_nothing() {
        let mut graph = TaskGraph {
            tasks: vec![task("a", 10, &[]), task("large", 10, &["a"])],
        };
        let mut run = state();
        let ended = crate::schedule::Ended {
            worker: "n1".to_string(),
            seconds: None,
        };
        run.failed.insert("a".to_string(), ended);
        let mut small = node(4);
        small.mem_mb = Some(1024);
        let fill = run
            .fill(&graph, &large("large"), small, "n1", "t", None)
            .unwrap();
        assert_eq!(required(&fill), None);
        graph.tasks.push(task("b", 10, &[]));
        let fill = run
            .fill(&graph, &large("large"), small, "n1", "t", None)
            .unwrap();
        let b = room(1, 3072, 10);
        assert_eq!(required(&fill), Some(("b", b, b)));
    }

    /// Numbers that are the same on every run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, sides: u32) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 33) % u64::from(sides)) as u32
        }

        /// Five tasks with a profile each.
        fn plan(&mut self) -> (TaskGraph, Profiles) {
            let names = ["a", "b", "c", "d", "e"];
            let mut tasks = Vec::new();
            let mut profiles = Profiles::default();
            for (i, name) in names.iter().enumerate() {
                let needs: Vec<&str> = names[..i]
                    .iter()
                    .copied()
                    .filter(|_| self.below(4) == 0)
                    .collect();
                let mut next = task(name, u64::from(1 + self.below(1000)), &needs);
                next.exclusive = self.below(6) == 0;
                tasks.push(next);
                let min_cores = 1 + self.below(6);
                let profile = Profile {
                    min_cores,
                    max_cores: [0, min_cores, min_cores + 5][self.below(3) as usize],
                    mem_base_mb: u64::from(500 * self.below(20)),
                    mem_per_core_mb: u64::from(500 * self.below(4)),
                    ..Profile::default()
                };
                profiles.software.insert((*name).to_string(), profile);
            }
            (TaskGraph { tasks }, profiles)
        }

        fn node(&mut self) -> Node {
            let mut node = node(1 + self.below(8));
            if self.below(4) > 0 {
                node.mem_mb = Some(u64::from(500 * self.below(12)));
            }
            if self.below(2) > 0 {
                node.seconds_left = Some(u64::from(self.below(500)));
            }
            node
        }
    }

    #[test]
    fn a_run_goes_on_in_the_allocation_a_stuck_answer_names() {
        let mut dice = Dice(1);
        let mut stuck = 0;
        while stuck < 60 {
            let (graph, profiles) = dice.plan();
            let small = dice.node();
            let fill = state()
                .fill(&graph, &profiles, small, "n1", "t", None)
                .unwrap();
            if matches!(fill, Fill::Start { .. }) {
                continue;
            }
            stuck += 1;
            let (_, least, most) = required(&fill).unwrap();
            for (size, whole_plan) in [(least, false), (most, true)] {
                let exact = Node {
                    cores: size.cores,
                    mem_mb: Some(size.mem_mb),
                    seconds_left: Some(size.seconds),
                    inode_budget: None,
                };
                let grown = Node {
                    cores: small.cores.max(size.cores),
                    mem_mb: small.mem_mb.map(|have| have.max(size.mem_mb)),
                    seconds_left: small.seconds_left.map(|have| have.max(size.seconds)),
                    inode_budget: None,
                };
                for node in [exact, grown] {
                    let run = simulate_fill(&graph, &profiles, 1, node).unwrap();
                    let wanted = if whole_plan { graph.tasks.len() } else { 1 };
                    assert!(
                        run.built >= wanted,
                        "{} of {wanted} built on {node:?} for {small:?}: {graph:?} {profiles:?}",
                        run.built
                    );
                }
            }
        }
    }

    #[test]
    fn a_task_over_the_whole_inode_budget_is_an_error() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[])],
        };
        let mut full = node(4);
        full.inode_budget = Some(9);
        let refused = state()
            .fill(&graph, &Profiles::default(), full, "n1", "t", None)
            .unwrap_err();
        let over = ScheduleError::NeverFits {
            task: "a".to_string(),
            inodes: 10,
            budget: 9,
        };
        assert_eq!(refused, over);
    }

    #[test]
    fn a_task_longer_than_the_time_left_is_not_started() {
        let graph = TaskGraph {
            tasks: vec![task("long", 1000, &[]), task("short", 10, &[])],
        };
        let mut run = state();
        let mut closing = node(4);
        closing.seconds_left = Some(100);
        let fill = run
            .fill(&graph, &Profiles::default(), closing, "n1", "t", None)
            .unwrap();
        assert_eq!(started(&fill), [("short".to_string(), 4)]);
    }

    #[test]
    fn a_short_task_behind_many_long_ones_starts_near_the_end() {
        let mut tasks: Vec<Task> = (0..=MAX_OFFERED)
            .map(|i| task(&format!("long{i}"), 1000, &[]))
            .collect();
        tasks.push(task("short", 10, &[]));
        let mut run = state();
        let mut closing = node(4);
        closing.seconds_left = Some(100);
        let fill = run
            .fill(
                &TaskGraph { tasks },
                &Profiles::default(),
                closing,
                "n1",
                "t",
                None,
            )
            .unwrap();
        assert_eq!(started(&fill), [("short".to_string(), 4)]);
    }

    #[test]
    fn a_full_node_waits_and_a_second_node_takes_what_is_left() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[]), task("b", 10, &["a"])],
        };
        let mut run = state();
        let profiles = Profiles::default();
        let first = run
            .fill(&graph, &profiles, node(8), "n1", "t", None)
            .unwrap();
        assert_eq!(started(&first), [("a".to_string(), 8)]);
        assert_eq!(
            run.fill(&graph, &profiles, node(8), "n1", "t", None)
                .unwrap(),
            Fill::Wait
        );
        assert_eq!(
            run.fill(&graph, &profiles, node(8), "n2", "t", None)
                .unwrap(),
            Fill::Wait
        );
        run.report("a", "n1", true, Some(5)).unwrap();
        let next = run
            .fill(&graph, &profiles, node(8), "n2", "t", None)
            .unwrap();
        assert_eq!(started(&next), [("b".to_string(), 8)]);
        run.report("b", "n2", true, None).unwrap();
        assert_eq!(
            run.fill(&graph, &profiles, node(8), "n1", "t", None)
                .unwrap(),
            Fill::Complete
        );
    }

    #[test]
    fn a_lost_lease_hands_the_task_out_again() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[])],
        };
        let mut run = state();
        let profiles = Profiles::default();
        run.fill(
            &graph,
            &profiles,
            node(4),
            "n1",
            "2026-01-01T00:00:00Z",
            Some("2026-01-01T00:10:00Z"),
        )
        .unwrap();
        assert!(run.expire("2026-01-01T00:05:00Z").is_empty());
        run.renew("n1", "2026-01-01T00:20:00Z");
        assert!(run.expire("2026-01-01T00:15:00Z").is_empty());
        assert_eq!(run.expire("2026-01-01T00:25:00Z"), ["a".to_string()]);
        let again = run
            .fill(
                &graph,
                &profiles,
                node(4),
                "n2",
                "2026-01-01T00:25:00Z",
                None,
            )
            .unwrap();
        assert_eq!(started(&again), [("a".to_string(), 4)]);
    }

    #[test]
    fn profiles_with_a_bad_value_are_named() {
        let mut profiles = Profiles::default();
        assert_eq!(profiles.problem(), None);
        profiles.default.parallel_fraction = 1.5;
        assert!(profiles.problem().unwrap().contains("parallel_fraction"));
    }

    #[test]
    fn a_node_leaves_an_idle_node_its_share_of_the_ready_tasks() {
        let graph = TaskGraph {
            tasks: vec![
                task("a", 10, &[]),
                task("b", 10, &["a"]),
                task("c", 10, &["a"]),
            ],
        };
        let profiles = Profiles::default();
        // One node alone spreads its cores over both ready tasks.
        let mut alone = state();
        alone
            .fill(&graph, &profiles, node(8), "n1", "t", None)
            .unwrap();
        alone.report("a", "n1", true, None).unwrap();
        let both = alone
            .fill(&graph, &profiles, node(8), "n1", "t", None)
            .unwrap();
        assert_eq!(started(&both), [("b".to_string(), 4), ("c".to_string(), 4)]);
        // With a second node that asked and has 8 cores free, each node
        // takes one task at the node's width.
        let mut run = state();
        let first = run
            .fill(&graph, &profiles, node(8), "n1", "t", None)
            .unwrap();
        assert_eq!(started(&first), [("a".to_string(), 8)]);
        assert_eq!(
            run.fill(&graph, &profiles, node(8), "n2", "t", None)
                .unwrap(),
            Fill::Wait
        );
        assert_eq!(run.nodes["n2"].free_cores, 8);
        run.report("a", "n1", true, None).unwrap();
        let mine = run
            .fill(&graph, &profiles, node(8), "n1", "t", None)
            .unwrap();
        assert_eq!(started(&mine), [("b".to_string(), 8)]);
        assert_eq!(run.nodes["n1"].free_cores, 0);
        let theirs = run
            .fill(&graph, &profiles, node(8), "n2", "t", None)
            .unwrap();
        assert_eq!(started(&theirs), [("c".to_string(), 8)]);
    }

    #[test]
    fn a_node_whose_record_ran_out_no_longer_counts() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[]), task("b", 10, &[])],
        };
        let profiles = Profiles::default();
        let mut run = state();
        run.nodes.insert(
            "gone".to_string(),
            Seen {
                free_cores: 8,
                until: Some("2026-01-01T00:10:00Z".to_string()),
            },
        );
        run.expire("2026-01-01T00:20:00Z");
        assert!(run.nodes.is_empty());
        let fill = run
            .fill(&graph, &profiles, node(8), "n1", "t", None)
            .unwrap();
        assert_eq!(started(&fill), [("a".to_string(), 4), ("b".to_string(), 4)]);
    }

    #[test]
    fn a_one_core_node_takes_the_summed_weights() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[]), task("b", 5, &["a"]), task("c", 7, &[])],
        };
        let run = simulate_fill(&graph, &Profiles::default(), 1, node(1)).unwrap();
        assert_eq!(run.built, 3);
        assert_eq!(run.makespan_s, 22);
        assert_eq!(run.busy_core_seconds, 22);
        assert_eq!(run.held_core_seconds, 22);
        assert_eq!(run.widest, 1);
    }

    #[test]
    fn wider_nodes_end_sooner_and_stay_within_what_they_hold() {
        let graph = TaskGraph {
            tasks: vec![
                task("a", 100, &[]),
                task("b", 100, &["a"]),
                task("c", 100, &[]),
                task("d", 100, &[]),
            ],
        };
        let profiles = Profiles::default();
        let narrow = simulate_fill(&graph, &profiles, 1, node(1)).unwrap();
        let wide = simulate_fill(&graph, &profiles, 2, node(8)).unwrap();
        assert_eq!(narrow.makespan_s, 400);
        assert_eq!(wide.built, 4);
        assert!(wide.makespan_s < narrow.makespan_s, "{wide:?}");
        assert!(wide.busy_core_seconds <= wide.held_core_seconds, "{wide:?}");
        assert!(wide.widest <= 8, "{wide:?}");
    }

    #[test]
    fn a_graph_no_node_can_finish_reports_what_built() {
        let graph = TaskGraph {
            tasks: vec![task("a", 10, &[]), task("b", 10, &[])],
        };
        let profiles = Profiles::default();
        // Each build needs 2048 MiB and 1024 MiB a core; 1000 MiB holds none.
        let small = Node {
            cores: 4,
            mem_mb: Some(1000),
            seconds_left: None,
            inode_budget: None,
        };
        let run = simulate_fill(&graph, &profiles, 1, small).unwrap();
        assert_eq!(run.built, 0);
        assert_eq!(run.makespan_s, 0);
    }
}
