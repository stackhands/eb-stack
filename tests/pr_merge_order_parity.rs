//! `eb_stack::merge_order::plan` orders through wavesched. This test holds it
//! to the results of the code it replaced, which is kept in [`before`].

use eb_stack::merge_order::plan;
use eb_stack::pr_overlap::{OverlapIndex, PrRecord};
use serde_json::json;
use std::collections::BTreeSet;

/// The ordering as it was written before wavesched.
mod before {
    use eb_stack::merge_order::{
        entry_module, MergeOrder, MergeStep, Saved, MERGE_ORDER_SCHEMA_VERSION,
    };
    use eb_stack::pr_overlap::{OverlapIndex, PrRecord};
    use petgraph::algo::tarjan_scc;
    use petgraph::graph::DiGraph;
    use petgraph::visit::EdgeRef;
    use std::collections::{BTreeMap, BTreeSet};

    pub fn plan(records: &[PrRecord], index: &OverlapIndex, merged: &[u64]) -> MergeOrder {
        let mut merged_ids: Vec<u64> = merged.to_vec();
        merged_ids.sort_unstable();
        merged_ids.dedup();
        let merged_set: BTreeSet<u64> = merged_ids.iter().copied().collect();
        let mut installed: BTreeSet<String> = BTreeSet::new();
        for record in records.iter().filter(|r| merged_set.contains(&r.pr)) {
            installed.extend(record.to_build.iter().cloned());
        }
        let active: Vec<&PrRecord> = records
            .iter()
            .filter(|r| !merged_set.contains(&r.pr))
            .collect();
        let asked: BTreeMap<u64, BTreeSet<String>> = active
            .iter()
            .map(|record| {
                let set = record
                    .entries
                    .iter()
                    .filter_map(|e| entry_module(&e.easyconfig))
                    .collect();
                (record.pr, set)
            })
            .collect();
        let builds: BTreeMap<u64, BTreeSet<String>> = active
            .iter()
            .map(|record| (record.pr, record.to_build.iter().cloned().collect()))
            .collect();
        let mut graph = DiGraph::<u64, ()>::new();
        let mut node = BTreeMap::new();
        for pr in asked.keys() {
            node.insert(*pr, graph.add_node(*pr));
        }
        for (&from, from_asked) in &asked {
            for (&to, to_builds) in &builds {
                let reaches = from != to
                    && from_asked
                        .iter()
                        .any(|m| to_builds.contains(m) && !asked[&to].contains(m));
                if reaches {
                    graph.add_edge(node[&from], node[&to], ());
                }
            }
        }
        for row in index.rows.iter().filter(|row| row.kind == "depends-on") {
            let (Some(from), Some(to)) = (row.from, row.to) else {
                continue;
            };
            if from == to {
                continue;
            }
            let (Some(&from_node), Some(&to_node)) = (node.get(&from), node.get(&to)) else {
                continue;
            };
            let present = graph.edges(from_node).any(|edge| edge.target() == to_node);
            if !present {
                graph.add_edge(from_node, to_node, ());
            }
        }
        let mut cycles = Vec::new();
        let mut which = BTreeMap::new();
        for component in tarjan_scc(&graph) {
            if component.len() < 2 {
                continue;
            }
            let mut prs: Vec<u64> = component.into_iter().map(|n| graph[n]).collect();
            prs.sort_unstable();
            let id = cycles.len();
            for pr in &prs {
                which.insert(*pr, id);
            }
            cycles.push(prs);
        }
        cycles.sort();
        let mut open: BTreeMap<u64, BTreeSet<u64>> = graph
            .node_weights()
            .map(|pr| (*pr, BTreeSet::new()))
            .collect();
        for edge in graph.edge_references() {
            let (from, to) = (graph[edge.source()], graph[edge.target()]);
            let inside = which
                .get(&from)
                .is_some_and(|id| which.get(&to) == Some(id));
            if !inside {
                open.entry(to).or_default().insert(from);
            }
        }
        let original = open.clone();
        let mut remaining: BTreeSet<u64> = open.keys().copied().collect();
        let mut steps = Vec::new();
        while !remaining.is_empty() {
            let mut ready: Vec<u64> = remaining
                .iter()
                .copied()
                .filter(|pr| open[pr].is_empty())
                .collect();
            if ready.is_empty() {
                ready.extend(remaining.iter().copied());
            }
            let Some(pick) = ready
                .into_iter()
                .min_by_key(|pr| (builds[pr].difference(&installed).count(), *pr))
            else {
                break;
            };
            let residual: Vec<String> = builds[&pick].difference(&installed).cloned().collect();
            let built: BTreeSet<&str> = residual.iter().map(String::as_str).collect();
            let mut saves = Vec::new();
            for pr in &remaining {
                if *pr == pick {
                    continue;
                }
                let modules: Vec<String> = builds[pr]
                    .difference(&installed)
                    .filter(|module| built.contains(module.as_str()))
                    .cloned()
                    .collect();
                if !modules.is_empty() {
                    saves.push(Saved { pr: *pr, modules });
                }
            }
            let n = residual.len();
            let reason = if which.contains_key(&pick) {
                format!("smallest residual build set ({n}) inside a cycle")
            } else {
                format!("smallest residual build set ({n})")
            };
            remaining.remove(&pick);
            for preds in open.values_mut() {
                preds.remove(&pick);
            }
            installed.extend(residual.iter().cloned());
            steps.push(MergeStep {
                position: steps.len() + 1,
                pr: pick,
                after: original[&pick].iter().copied().collect(),
                builds: residual,
                saves,
                reason,
            });
        }
        MergeOrder {
            schema_version: MERGE_ORDER_SCHEMA_VERSION,
            generated_at: index.generated_at.clone(),
            installed_source: index.installed_source.clone(),
            merged: merged_ids,
            steps,
            cycles,
            conflicts: Vec::new(),
            arches: Vec::new(),
        }
    }
}

/// SplitMix64, so a failing case is found again from its seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n.max(1) as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick(&mut self, from: &[u64]) -> u64 {
        from[self.below(from.len())]
    }
}

fn record(pr: u64, builds: &BTreeSet<usize>, asked: &BTreeSet<usize>) -> PrRecord {
    serde_json::from_value(json!({
        "schema_version": 1,
        "pr": pr,
        "head_sha": "h",
        "generated_at": "t",
        "installed_source": "x86_64/amd/zen4",
        "easystack_files": [],
        "to_build": builds.iter().map(|m| format!("Mod{m}/1.0")).collect::<Vec<_>>(),
        "already_installed": [],
        "unresolved": [],
        "entries": asked
            .iter()
            .map(|m| json!({"easystack": "s.yml", "easyconfig": format!("Mod{m}-1.0.eb")}))
            .collect::<Vec<_>>(),
    }))
    .expect("record")
}

fn index(rows: &[(u64, u64)]) -> OverlapIndex {
    serde_json::from_value(json!({
        "schema_version": 1,
        "generated_at": "t",
        "installed_source": "x86_64/amd/zen4",
        "prs": [],
        "shared": {},
        "pairs": {},
        "rows": rows
            .iter()
            .map(|(from, to)| json!({"kind": "depends-on", "from": from, "to": to}))
            .chain([json!({"kind": "same-file", "prs": [2, 9], "path": "s.yml"})])
            .collect::<Vec<_>>(),
    }))
    .expect("index")
}

#[test]
fn merge_orders_match_the_code_before_wavesched() {
    // Sorting these as text gives another order than sorting them as numbers.
    let numbers = [2, 9, 10, 11, 21, 99, 100, 101, 1000];
    // Counted so that a generator which stops producing a shape is noticed.
    let (mut cycles, mut waits, mut text_differs, mut repeated) = (0, 0, 0, 0);
    for seed in 0..6000 {
        let mut rng = Rng(seed);
        let modules = 1 + rng.below(12);
        let density = 5 + rng.below(40);
        let records: Vec<PrRecord> = (0..rng.below(10))
            .map(|_| {
                let builds: BTreeSet<usize> =
                    (0..modules).filter(|_| rng.chance(density)).collect();
                let asked: BTreeSet<usize> = (0..modules)
                    .filter(|m| rng.chance(if builds.contains(m) { 40 } else { 3 }))
                    .collect();
                record(rng.pick(&numbers), &builds, &asked)
            })
            .collect();
        let rows: Vec<(u64, u64)> = (0..rng.below(6))
            .map(|_| (rng.pick(&numbers), rng.pick(&numbers)))
            .collect();
        let merged: Vec<u64> = (0..rng.below(4)).map(|_| rng.pick(&numbers)).collect();
        let index = index(&rows);

        let was = before::plan(&records, &index, &merged);
        let now = plan(&records, &index, &merged);
        assert_eq!(now, was, "seed {seed}: {records:?} {rows:?} {merged:?}");

        let text = |list: &[u64]| {
            let names: Vec<String> = list.iter().map(u64::to_string).collect();
            names.is_sorted()
        };
        cycles += u32::from(!was.cycles.is_empty());
        waits += u32::from(was.steps.iter().any(|s| !s.after.is_empty()));
        text_differs += u32::from(was.steps.iter().any(|s| !text(&s.after)));
        let unique: BTreeSet<u64> = records.iter().map(|r| r.pr).collect();
        repeated += u32::from(unique.len() < records.len());
    }
    for (shape, hits) in [
        ("cycles", cycles),
        ("waits", waits),
        ("numbers that sort differently as text", text_differs),
        ("a number with two records", repeated),
    ] {
        assert!(hits > 200, "{shape}: {hits}");
    }
}
