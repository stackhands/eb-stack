//! `eb_stack::shard` plans through wavesched. These tests hold it to the
//! results of the planner it replaced, which is kept in [`before`].

use eb_stack::shard::{group_into_waves, merge_orders, plan_with, LineClosure};
use std::collections::{BTreeMap, BTreeSet};

/// The planner as it was written before wavesched.
mod before {
    use eb_stack::shard::{LineClosure, Shard, ShardPlan, Wave};
    use std::collections::{BTreeMap, BTreeSet};

    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }

    fn union(parent: &mut [usize], a: usize, b: usize) {
        let (ra, rb) = (find(parent, a), find(parent, b));
        if ra != rb {
            // The smaller index is the representative, so group numbering follows
            // the input order.
            let (lo, hi) = if ra < rb { (ra, rb) } else { (rb, ra) };
            parent[hi] = lo;
        }
    }

    /// Order `members` (line indices) so a line comes after every line whose root
    /// its closure needs. Ties keep the input order; a cycle, which the robot path
    /// should not contain, falls back to input order for what is left.
    fn line_order(members: &[usize], closures: &[LineClosure]) -> Vec<usize> {
        let sets: BTreeMap<usize, BTreeSet<&str>> = members
            .iter()
            .map(|&i| (i, closures[i].to_build.iter().map(String::as_str).collect()))
            .collect();
        let needs = |b: usize, a: usize| {
            a != b
                && closures[a].root != closures[b].root
                && sets[&b].contains(closures[a].root.as_str())
        };
        let mut remaining: Vec<usize> = members.to_vec();
        remaining.sort_unstable();
        let mut out = Vec::with_capacity(remaining.len());
        while !remaining.is_empty() {
            let pick = remaining
                .iter()
                .position(|&b| !remaining.iter().any(|&a| needs(b, a)))
                .unwrap_or(0);
            out.push(remaining.remove(pick));
        }
        out
    }

    pub fn plan_with(
        closures: &[LineClosure],
        order: &[String],
        weight: &dyn Fn(&str) -> u64,
        shards: usize,
        cpu_prerequisites: &BTreeSet<String>,
    ) -> ShardPlan {
        let n = closures.len();
        let mut parent: Vec<usize> = (0..n).collect();
        let mut rooted: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, closure) in closures.iter().enumerate() {
            rooted.entry(closure.root.as_str()).or_default().push(i);
        }
        for same in rooted.values() {
            for &i in &same[1..] {
                union(&mut parent, same[0], i);
            }
        }
        for (j, closure) in closures.iter().enumerate() {
            for module in &closure.to_build {
                if let Some(lines) = rooted.get(module.as_str()) {
                    for &i in lines {
                        union(&mut parent, i, j);
                    }
                }
            }
        }

        // Number groups by their first line.
        let mut number: BTreeMap<usize, usize> = BTreeMap::new();
        let mut group_of = vec![0; n];
        for (i, slot) in group_of.iter_mut().enumerate() {
            let root = find(&mut parent, i);
            let next = number.len();
            *slot = *number.entry(root).or_insert(next);
        }
        let groups = number.len();
        let mut members: Vec<Vec<usize>> = vec![Vec::new(); groups];
        let mut modules: Vec<BTreeSet<String>> = vec![BTreeSet::new(); groups];
        for (i, closure) in closures.iter().enumerate() {
            members[group_of[i]].push(i);
            modules[group_of[i]].extend(closure.to_build.iter().cloned());
        }

        let mut needed_by: BTreeMap<&str, usize> = BTreeMap::new();
        for set in &modules {
            for module in set {
                *needed_by.entry(module.as_str()).or_default() += 1;
            }
        }
        let shared: BTreeSet<String> = needed_by
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(module, _)| module.to_string())
            .collect();
        let line_roots: BTreeSet<&str> = closures.iter().map(|c| c.root.as_str()).collect();
        let mut cpu_lift: BTreeSet<String> = BTreeSet::new();
        for module in cpu_prerequisites {
            if !line_roots.contains(module.as_str()) {
                cpu_lift.insert(module.clone());
            }
        }
        // Legacy (empty lift): every shared module goes to the accelerator prelude.
        // Opt-in: shared modules that are CPU lifts leave the prelude for the CPU
        // list; shared accelerator packages stay.
        let prelude_set: BTreeSet<String> = if cpu_lift.is_empty() {
            shared.clone()
        } else {
            shared
                .iter()
                .filter(|m| !cpu_lift.contains(m.as_str()))
                .cloned()
                .collect()
        };
        let in_order: BTreeSet<&str> = order.iter().map(String::as_str).collect();
        let mut prelude: Vec<String> = order
            .iter()
            .filter(|m| prelude_set.contains(*m))
            .cloned()
            .collect();
        prelude.extend(
            prelude_set
                .iter()
                .filter(|m| !in_order.contains(m.as_str()))
                .cloned(),
        );
        let mut cpu_list: Vec<String> = order
            .iter()
            .filter(|m| cpu_lift.contains(*m))
            .cloned()
            .collect();
        cpu_list.extend(
            cpu_lift
                .iter()
                .filter(|m| !in_order.contains(m.as_str()))
                .cloned(),
        );
        let prelude_weight = prelude.iter().map(|m| weight(m)).sum();
        let cpu_prerequisites_weight = cpu_list.iter().map(|m| weight(m)).sum();
        for set in &mut modules {
            set.retain(|m| !prelude_set.contains(m) && !cpu_lift.contains(m));
        }
        let group_weight: Vec<u64> = modules
            .iter()
            .map(|set| set.iter().map(|m| weight(m)).sum())
            .collect();

        let k = shards.max(1).min(groups.max(1));
        let mut by_weight: Vec<usize> = (0..groups).collect();
        by_weight.sort_by(|a, b| group_weight[*b].cmp(&group_weight[*a]).then(a.cmp(b)));
        let mut load: Vec<(u64, usize)> = vec![(0, 0); k];
        let mut shard_groups: Vec<Vec<usize>> = vec![Vec::new(); k];
        for g in by_weight {
            let Some(target) = (0..k).min_by_key(|&s| (load[s].0, load[s].1, s)) else {
                continue;
            };
            load[target].0 += group_weight[g];
            load[target].1 += 1;
            shard_groups[target].push(g);
        }

        let mut shard_of = vec![0; n];
        let mut out = Vec::new();
        for (s, gs) in shard_groups.iter().enumerate() {
            if gs.is_empty() {
                continue;
            }
            let mut lines: Vec<usize> = gs.iter().flat_map(|&g| members[g].clone()).collect();
            lines.sort_unstable();
            for &i in &lines {
                shard_of[i] = s;
            }
            let set: BTreeSet<String> = gs.iter().flat_map(|&g| modules[g].clone()).collect();
            out.push(Shard {
                lines: line_order(&lines, closures),
                modules: set.into_iter().collect(),
                weight: load[s].0,
            });
        }
        ShardPlan {
            group_of,
            shard_of,
            prelude,
            prelude_weight,
            cpu_prerequisites: cpu_list,
            cpu_prerequisites_weight,
            shards: out,
        }
    }

    pub fn group_into_waves(
        items: &[String],
        direct_deps: &BTreeMap<String, BTreeSet<String>>,
    ) -> Vec<Wave> {
        let n = items.len();
        if n == 0 {
            return Vec::new();
        }

        // Map each item to the set of modules reachable from it in `direct_deps`.
        let mut reachable_cache: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for item in items {
            if reachable_cache.contains_key(item.as_str()) {
                continue;
            }
            let mut visited: BTreeSet<&str> = BTreeSet::new();
            let mut stack: Vec<&str> = Vec::new();
            if let Some(deps) = direct_deps.get(item.as_str()) {
                for d in deps {
                    stack.push(d.as_str());
                }
            }
            while let Some(cur) = stack.pop() {
                if !visited.insert(cur) {
                    continue;
                }
                if let Some(nexts) = direct_deps.get(cur) {
                    for d in nexts {
                        if !visited.contains(d.as_str()) {
                            stack.push(d.as_str());
                        }
                    }
                }
            }
            reachable_cache.insert(item.as_str(), visited);
        }

        // Build intra-unit DAG: edge `j -> i` means item `i` must come after item `j`.
        let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut in_degree: Vec<usize> = vec![0; n];
        for i in 0..n {
            let reach = &reachable_cache[items[i].as_str()];
            for j in 0..n {
                if i == j {
                    continue;
                }
                let same_module_earlier = items[i] == items[j] && j < i;
                let depends_on_j = reach.contains(items[j].as_str());
                if same_module_earlier || depends_on_j {
                    dependents[j].push(i);
                    in_degree[i] += 1;
                }
            }
        }

        let mut waves: Vec<Wave> = Vec::new();
        let mut placed = vec![false; n];
        let mut ready: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();

        while !ready.is_empty() {
            ready.sort_unstable();
            let mut next_ready = Vec::new();
            let mut wave_modules = Vec::with_capacity(ready.len());
            for &i in &ready {
                placed[i] = true;
                wave_modules.push(items[i].clone());
                for &dep_i in &dependents[i] {
                    in_degree[dep_i] -= 1;
                    if in_degree[dep_i] == 0 {
                        next_ready.push(dep_i);
                    }
                }
            }
            waves.push(Wave {
                index: waves.len(),
                line_indices: ready,
                modules: wave_modules,
            });
            ready = next_ready;
        }

        // Cycle-safe fallback: any unplaced item gets its own wave in list order.
        for (i, &was_placed) in placed.iter().enumerate() {
            if !was_placed {
                waves.push(Wave {
                    index: waves.len(),
                    line_indices: vec![i],
                    modules: vec![items[i].clone()],
                });
            }
        }

        waves
    }

    pub fn merge_orders(orders: &[Vec<String>]) -> Vec<String> {
        let mut rest: Vec<Vec<&str>> = orders
            .iter()
            .map(|o| o.iter().map(String::as_str).collect())
            .collect();
        let mut placed: BTreeSet<&str> = BTreeSet::new();
        let mut out = Vec::new();
        loop {
            for order in &mut rest {
                order.retain(|m| !placed.contains(m));
            }
            let heads: Vec<&str> = rest.iter().filter_map(|o| o.first().copied()).collect();
            let Some(&first) = heads.first() else {
                break;
            };
            let free = |m: &str| rest.iter().all(|o| !o.iter().skip(1).any(|x| *x == m));
            let pick = heads.iter().copied().find(|m| free(m)).unwrap_or(first);
            placed.insert(pick);
            out.push(pick.to_string());
        }
        out
    }
}

/// SplitMix64, so a failing case is found again from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

const CASES: u64 = 6000;

/// Names whose text order differs from their number.
fn module(i: usize) -> String {
    format!("M{i}/1.{}", i % 3)
}

/// Direct dependencies over `n` modules. Most graphs only point at lower
/// numbers; the others can hold cycles and self-loops.
fn graph(rng: &mut Rng, n: usize) -> Vec<BTreeSet<usize>> {
    let cyclic = rng.chance(20);
    let density = 5 + rng.below(40);
    (0..n)
        .map(|i| {
            let reach = if cyclic { n } else { i };
            (0..reach).filter(|_| rng.chance(density)).collect()
        })
        .collect()
}

fn closure_of(graph: &[BTreeSet<usize>], root: usize) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(at) = stack.pop() {
        if seen.insert(at) {
            stack.extend(graph[at].iter().copied());
        }
    }
    seen
}

#[test]
fn shard_plans_match_the_planner_before_wavesched() {
    // Counted so that a generator which stops producing a shape is noticed.
    let mut seen = BTreeMap::<&str, u32>::new();
    for seed in 0..CASES {
        let mut rng = Rng(seed);
        let n = 1 + rng.below(16);
        let graph = graph(&mut rng, n);
        let installed: BTreeSet<usize> = (0..n).filter(|_| rng.chance(15)).collect();
        let closures: Vec<LineClosure> = (0..rng.below(12))
            .map(|_| {
                let root = rng.below(n);
                let mut to_build: Vec<String> = closure_of(&graph, root)
                    .into_iter()
                    .filter(|m| !installed.contains(m))
                    .map(module)
                    .collect();
                if rng.chance(10) {
                    rng.shuffle(&mut to_build);
                    to_build.truncate(rng.below(n));
                }
                LineClosure {
                    root: module(root),
                    to_build,
                }
            })
            .collect();
        // `merge_orders` writes every module once, and may miss some here.
        let mut order: Vec<String> = (0..n).filter(|_| rng.chance(90)).map(module).collect();
        if rng.chance(30) {
            rng.shuffle(&mut order);
        }
        let top = [1, 4, 1000, u64::MAX / 64][rng.below(4)];
        let weights: BTreeMap<String, u64> = (0..n)
            .map(|m| (module(m), rng.next() % (top + 1)))
            .collect();
        let weight = |m: &str| weights[m];
        let lift: BTreeSet<String> = if rng.chance(50) {
            (0..n).filter(|_| rng.chance(25)).map(module).collect()
        } else {
            BTreeSet::new()
        };
        let shards = rng.below(closures.len() + 3);

        let was = before::plan_with(&closures, &order, &weight, shards, &lift);
        let now = plan_with(&closures, &order, &weight, shards, &lift);
        assert_eq!(now, was, "seed {seed}: {closures:?} shards={shards}");

        for (shape, hit) in [
            ("prelude", !was.prelude.is_empty()),
            ("cpu prerequisites", !was.cpu_prerequisites.is_empty()),
            ("several shards", was.shards.len() > 1),
            (
                "several groups in one shard",
                was.group_of.iter().max() >= Some(&was.shards.len()),
            ),
            (
                "lines reordered",
                was.shards.iter().any(|s| !s.lines.is_sorted()),
            ),
        ] {
            *seen.entry(shape).or_default() += u32::from(hit);
        }
    }
    assert!(seen.values().all(|&hits| hits > 200), "{seen:?}");
}

#[test]
fn waves_match_the_planner_before_wavesched() {
    let mut fallback = 0;
    for seed in 0..CASES {
        let mut rng = Rng(seed);
        let n = 1 + rng.below(14);
        let deps: BTreeMap<String, BTreeSet<String>> = graph(&mut rng, n)
            .into_iter()
            .enumerate()
            .map(|(m, needs)| (module(m), needs.into_iter().map(module).collect()))
            .collect();
        // Modules left out still connect the ones that are listed.
        let mut items: Vec<String> = (0..n).filter(|_| rng.chance(60)).map(module).collect();
        for _ in 0..rng.below(3) {
            items.push(module(rng.below(n)));
        }
        if rng.chance(50) {
            rng.shuffle(&mut items);
        }
        let was = before::group_into_waves(&items, &deps);
        assert_eq!(
            group_into_waves(&items, &deps),
            was,
            "seed {seed}: {items:?} {deps:?}"
        );
        fallback += u32::from(was.len() > 1 && was.iter().all(|w| w.modules.len() == 1));
    }
    assert!(fallback > 200, "{fallback}");
}

#[test]
fn merged_orders_match_the_planner_before_wavesched() {
    let mut contradictory = 0;
    for seed in 0..CASES {
        let mut rng = Rng(seed);
        let n = 1 + rng.below(12);
        let agree = rng.chance(60);
        let orders: Vec<Vec<String>> = (0..rng.below(6))
            .map(|_| {
                let mut order: Vec<String> =
                    (0..n).filter(|_| rng.chance(50)).map(module).collect();
                if !agree {
                    rng.shuffle(&mut order);
                    if rng.chance(20) {
                        order.push(module(rng.below(n)));
                    }
                }
                order
            })
            .collect();
        let was = before::merge_orders(&orders);
        assert_eq!(merge_orders(&orders), was, "seed {seed}: {orders:?}");
        let at = |m: &String| was.iter().position(|x| x == m);
        contradictory += u32::from(orders.iter().any(|o| !o.is_sorted_by_key(at)));
    }
    assert!(contradictory > 200, "{contradictory}");
}
