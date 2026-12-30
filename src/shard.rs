//! Split one Jenkins build list into shards that can build at the same time.
//!
//! Two build-list lines interfere when the parts of their dependency closures
//! that are not installed yet meet: both would build the same module. Each
//! line's closure is computed the way `pr-overlap` computes a root's set, over
//! the robot path minus the installed modules.
//!
//! Lines are grouped first on root-level conflicts only: a line whose own
//! easyconfig is in another line's closure, or two lines naming the same
//! easyconfig, have to build in one shard, because the line carries its own
//! `eb` options and has to build that module itself. Any other module that the
//! closures of two or more groups share moves to a prelude that builds before
//! every shard. That keeps the groups as many and as small as the dependency
//! graph allows. The prelude needs no line of its own: a module in it is never
//! a line's root (that line's group would hold every closure that reaches it),
//! and its dependencies are in every closure it is in, so they are in the
//! prelude too.
//!
//! Groups are then packed into at most `shards` shards by longest processing
//! time first: heaviest group first, each onto the lightest shard, ties broken
//! by fewer groups and then by shard number. A module weighs what `--weights`
//! says it took to build, or the default weight.
//!
//! The grouping, the packing, the waves and the merging of orders are
//! [`wavesched`]'s. This module reads build lists and names the results in
//! terms of lines and modules.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use wavesched::shard::{plan_shards, ClosureItem};

/// One non-comment line of a build list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardLine {
    /// 1-based line number in the input.
    pub number: usize,
    /// The line as written, trailing whitespace dropped.
    pub text: String,
    /// The first word, the easyconfig filename.
    pub file: String,
    /// Whether the line forces a rebuild (`--rebuild`, `--force` or its short
    /// form `-f`), so its own module counts as not installed.
    pub forced: bool,
    /// Whether EasyBuild fetches the line's easyconfig itself
    /// (`--from-pr` or `--from-commit`), so it need not be on the robot path.
    pub fetched: bool,
    /// Where EasyBuild fetches the easyconfigs from, when `fetched`.
    pub source: Option<LineSource>,
    /// The options that say where the line's easyconfigs and easyblocks come
    /// from (`--from-commit`, `--from-pr`, `--include-easyblocks-from-commit`,
    /// `--include-easyblocks-from-pr`), as written. A prelude line for a
    /// module this line's tree provides carries them, so it builds the same
    /// easyconfig with the same easyblock.
    pub source_options: Vec<String>,
}

impl ShardLine {
    /// A dependency-filter override that the list-wide closure cannot model.
    /// EasyBuild accepts unambiguous prefixes of its long option names.
    pub fn filter_deps_option(&self) -> Option<&str> {
        const OPTION: &str = "--filter-deps";
        const SHORTEST_PREFIX: usize = "--filter-d".len();
        self.text
            .split_whitespace()
            .skip(1)
            .map(|word| word.split('=').next().unwrap_or(word))
            .find(|key| key.len() >= SHORTEST_PREFIX && OPTION.starts_with(key))
    }
}

/// The easyconfig tree a fetched line is resolved against.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum LineSource {
    /// `--from-commit=SHA`: the easyconfigs of that commit.
    Commit(String),
    /// `--from-pr=N[,M...]`: the easyconfig files those pull requests change,
    /// at their heads.
    Prs(Vec<u64>),
    /// The option is there but its value cannot be used; the text says why.
    Invalid(String),
}

impl LineSource {
    /// The option as EasyBuild takes it, `--from-commit=SHA` or
    /// `--from-pr=N,M`.
    pub fn option(&self) -> String {
        match self {
            Self::Commit(sha) => format!("--from-commit={sha}"),
            Self::Prs(prs) => format!(
                "--from-pr={}",
                prs.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
            ),
            Self::Invalid(why) => why.clone(),
        }
    }
}

/// A commit as `--from-commit` takes it: 7 to 40 hexadecimal digits.
pub fn is_commit_sha(value: &str) -> bool {
    (7..=40).contains(&value.len()) && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn line_source(commit: Option<&str>, prs: Option<&str>) -> Option<LineSource> {
    match (commit, prs) {
        (None, None) => None,
        (Some(_), Some(_)) => Some(LineSource::Invalid(
            "both --from-commit and --from-pr are given".into(),
        )),
        (Some(sha), None) if is_commit_sha(sha) => Some(LineSource::Commit(sha.to_string())),
        (Some(sha), None) => Some(LineSource::Invalid(format!(
            "--from-commit wants a commit sha, got '{sha}'"
        ))),
        (None, Some(list)) => {
            let parsed: Option<Vec<u64>> = list
                .split(',')
                .map(|n| n.trim().parse::<u64>().ok().filter(|n| *n > 0))
                .collect();
            match parsed {
                Some(prs) if !prs.is_empty() => Some(LineSource::Prs(prs)),
                _ => Some(LineSource::Invalid(format!(
                    "--from-pr wants pull request numbers, got '{list}'"
                ))),
            }
        }
    }
}

/// Parse a build list. Blank lines and `#` comments are skipped; every other
/// line is kept, whatever its first word, so a line that names no easyconfig
/// is reported rather than dropped.
pub fn parse_lines(text: &str) -> Vec<ShardLine> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let line = raw.trim_end();
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let mut words = trimmed.split_whitespace();
            let file = words.next()?.to_string();
            let words: Vec<&str> = words.collect();
            let keys: Vec<&str> = words
                .iter()
                .map(|w| w.split('=').next().unwrap_or(w))
                .collect();
            let forced = keys
                .iter()
                .any(|k| matches!(*k, "--rebuild" | "--force" | "-f"));
            let fetched = keys
                .iter()
                .any(|k| *k == "--from-pr" || *k == "--from-commit");
            // An option's value is after `=`, or the next word when the
            // option is written on its own, as EasyBuild's parser takes both.
            let mut commit = None;
            let mut prs = None;
            let mut source_options = Vec::new();
            let mut j = 0;
            while j < words.len() {
                let key = keys[j];
                let sourced = matches!(
                    key,
                    "--from-commit"
                        | "--from-pr"
                        | "--include-easyblocks-from-commit"
                        | "--include-easyblocks-from-pr"
                );
                if !sourced {
                    j += 1;
                    continue;
                }
                let (value, used) = match words[j].split_once('=') {
                    Some((_, value)) => (value, 1),
                    None => match words.get(j + 1).filter(|w| !w.starts_with("--")) {
                        Some(next) => (*next, 2),
                        None => ("", 1),
                    },
                };
                source_options.push(format!("{key}={value}"));
                match key {
                    "--from-commit" => commit = Some(value),
                    "--from-pr" => prs = Some(value),
                    _ => {}
                }
                j += used;
            }
            Some(ShardLine {
                number: i + 1,
                text: line.to_string(),
                file,
                forced,
                fetched,
                source: line_source(commit, prs),
                source_options,
            })
        })
        .collect()
}

/// What one line would build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineClosure {
    /// The line's own module, `Name/VersionFull`.
    pub root: String,
    /// Modules not installed yet, dependencies first, the root included
    /// unless it is installed.
    pub to_build: Vec<String>,
}

/// One packed shard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Shard {
    /// Indices into the line list, in dependency order.
    pub lines: Vec<usize>,
    /// Modules the shard builds, sorted.
    pub modules: Vec<String>,
    /// Sum of the module weights.
    pub weight: u64,
}

/// The shard plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardPlan {
    /// Group of each line, numbered by the group's first line.
    pub group_of: Vec<usize>,
    /// Shard of each line, 0-based.
    pub shard_of: Vec<usize>,
    /// Modules two or more groups need, in `order`. With
    /// [`plan_with`] CPU lifts, only the modules that stay under accelerator
    /// settings (shared accelerator packages) remain here.
    pub prelude: Vec<String>,
    /// Sum of the prelude module weights.
    pub prelude_weight: u64,
    /// CPU-only prerequisites that must build under the CPU prefix before the
    /// accelerator prelude. Empty when the opt-in lift set is empty (legacy).
    pub cpu_prerequisites: Vec<String>,
    /// Sum of the CPU-prerequisite module weights.
    pub cpu_prerequisites_weight: u64,
    /// The shards, heaviest first.
    pub shards: Vec<Shard>,
}

/// Plan the shards with only shared dependencies in the prelude.
///
/// `order` is a dependency order over every module the closures name; the
/// prelude is written in it. `weight` gives a module's weight.
pub fn plan(
    closures: &[LineClosure],
    order: &[String],
    weight: &dyn Fn(&str) -> u64,
    shards: usize,
) -> ShardPlan {
    plan_with(closures, order, weight, shards, &BTreeSet::new())
}

/// Plan the shards with an optional CPU-prerequisite lift set.
///
/// `cpu_prerequisites` is the opt-in set of CPU-only modules that must build
/// under the CPU prefix before any accelerator work. They are removed from
/// shard closures and from the shared prelude (so a shared CUDA package can
/// stay in `prelude` under accelerator settings while HDF5 leaves for the CPU
/// list). An empty set preserves legacy behaviour: the prelude is exactly the
/// modules two or more groups share. A module that is any line's root is not
/// taken from this set into the CPU dependency list; callers place CPU-only
/// root lines themselves.
pub fn plan_with(
    closures: &[LineClosure],
    order: &[String],
    weight: &dyn Fn(&str) -> u64,
    shards: usize,
    cpu_prerequisites: &BTreeSet<String>,
) -> ShardPlan {
    let items: Vec<ClosureItem> = closures
        .iter()
        .map(|closure| ClosureItem {
            root: closure.root.clone(),
            closure: closure.to_build.iter().cloned().collect(),
        })
        .collect();
    let planned = plan_shards(&items, order, weight, shards, cpu_prerequisites);
    ShardPlan {
        group_of: planned.group_of,
        shard_of: planned.shard_of,
        prelude: planned.prelude,
        prelude_weight: planned.prelude_weight,
        cpu_prerequisites: planned.lifted,
        cpu_prerequisites_weight: planned.lifted_weight,
        shards: planned
            .shards
            .into_iter()
            .map(|shard| Shard {
                lines: shard.indices,
                modules: shard.resources,
                weight: shard.weight,
            })
            .collect(),
    }
}

/// The sum of the weights of `modules`, at most [`u64::MAX`].
pub(crate) fn total_weight<'a>(
    modules: impl IntoIterator<Item = &'a String>,
    weight: &dyn Fn(&str) -> u64,
) -> u64 {
    modules
        .into_iter()
        .map(|module| weight(module))
        .fold(0, u64::saturating_add)
}

/// One topological wave of mutually independent lines inside a prelude or
/// `cpu-prerequisites` unit.
///
/// Every two lines in the same wave have no dependency edge between them
/// (direct or transitive), so a pipeline runner may execute the wave inside
/// one shared scheduler allocation — sequentially or concurrently — without
/// paying one queue wait per line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Wave {
    /// Zero-based wave number; all prerequisites of wave `k` appear in waves `< k`.
    pub index: usize,
    /// Zero-based indices into the unit's list file (`prelude.list` or
    /// `cpu-prerequisites.list`), sorted in ascending list order.
    pub line_indices: Vec<usize>,
    /// Module names corresponding 1-to-1 with `line_indices`.
    pub modules: Vec<String>,
}

/// Serialized wave entry in `plan.json` (carries wave `weight` alongside the
/// wave's `index`, `line_indices`, and `modules`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct WeightedWave<'a> {
    /// Zero-based wave number.
    pub index: usize,
    /// Zero-based indices into the unit's list file.
    pub line_indices: &'a [usize],
    /// Module names corresponding 1-to-1 with `line_indices`.
    pub modules: &'a [String],
    /// Sum of build weights across `modules`.
    pub weight: u64,
}

/// Partition an ordered list of unit items (`items[i]` corresponds to line `i`
/// in the unit's list file) into topological dependency waves.
///
/// `direct_deps` maps each module name to its direct prerequisite module names.
/// Transitive dependencies through modules outside `items` are preserved so
/// `B` is placed in a later wave than `A` whenever `B -> ... -> A`. Duplicate
/// entries for the same module keep their original list order in separate
/// waves. Any cycle falls back safely to single-item waves in list order.
pub fn group_into_waves(
    items: &[String],
    direct_deps: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Wave> {
    wavesched::wave::group_into_waves(items, direct_deps, &|_| 0)
        .into_iter()
        .map(|wave| Wave {
            index: wave.index,
            line_indices: wave.item_indices,
            modules: wave.items,
        })
        .collect()
}

/// Merge dependency orders into one order every input agrees with: a module
/// comes after each module that precedes it in any input. A module goes next
/// when it heads the first input that still has modules and no input has it
/// further back. Orders that disagree, which closures over one robot path do
/// not, fall back to the first input's head.
pub fn merge_orders(orders: &[Vec<String>]) -> Vec<String> {
    wavesched::wave::merge_orders(orders, &BTreeMap::new())
}

/// Read a weights file: `module`, a tab, then `seconds` per line. `#` comments
/// and blank lines are skipped. A fractional value rounds up to whole seconds.
/// A later line for the same module replaces an earlier one.
pub fn parse_weights(text: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut out = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (module, value) = line
            .split_once('\t')
            .or_else(|| line.split_once(char::is_whitespace))
            .ok_or_else(|| format!("line {}: want module<TAB>seconds, got {line}", i + 1))?;
        let seconds: f64 = value.trim().parse().map_err(|_| {
            format!(
                "line {}: {} is not a number of seconds",
                i + 1,
                value.trim()
            )
        })?;
        if !seconds.is_finite() || seconds < 0.0 {
            return Err(format!(
                "line {}: {} is not a number of seconds",
                i + 1,
                value.trim()
            ));
        }
        out.insert(module.trim().to_string(), seconds.ceil() as u64);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closure(root: &str, to_build: &[&str]) -> LineClosure {
        LineClosure {
            root: root.into(),
            to_build: to_build.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn one(_: &str) -> u64 {
        1
    }

    #[test]
    fn comments_and_blank_lines_are_skipped_and_text_is_kept() {
        let lines =
            parse_lines("# head\n\nA-1.eb --hooks=/x.py  \n  # indented\nB-2.eb --rebuild\n");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].number, 3);
        assert_eq!(lines[0].text, "A-1.eb --hooks=/x.py");
        assert!(!lines[0].forced);
        assert_eq!(lines[1].file, "B-2.eb");
        assert!(lines[1].forced);
        assert!(!lines[0].fetched && !lines[1].fetched);
    }

    #[test]
    fn rebuild_force_and_its_short_form_force_a_line() {
        let lines = parse_lines("A-1.eb --rebuild\nB-2.eb --force\nC-3.eb -f\nD-4.eb --hooks=-f\n");
        let forced: Vec<bool> = lines.iter().map(|line| line.forced).collect();
        assert_eq!(forced, [true, true, true, false]);
    }

    #[test]
    fn from_pr_and_from_commit_lines_are_fetched() {
        let lines = parse_lines(
            "A-1.eb --from-pr=27108 --include-systems=x\nB-2.eb --from-commit=0123abcd\nC-3.eb --include-easyblocks-from-pr=4241\n",
        );
        assert!(lines[0].fetched);
        assert!(lines[1].fetched);
        assert!(
            !lines[2].fetched,
            "an easyblock from a PR does not fetch the easyconfig"
        );
    }

    #[test]
    fn a_line_names_the_tree_easybuild_fetches() {
        let lines = parse_lines(
            "A-1.eb --from-commit=0123abcd --include-easyblocks-from-commit=4567ef01 --include-systems=x\n\
             B-2.eb --from-pr 27108,26954\n\
             C-3.eb --from-commit=main\n\
             D-4.eb --from-pr=1 --from-commit=0123abcd\n\
             E-5.eb --include-easyblocks-from-pr=4241\n",
        );
        assert_eq!(lines[0].source, Some(LineSource::Commit("0123abcd".into())));
        assert_eq!(
            lines[0].source_options,
            [
                "--from-commit=0123abcd",
                "--include-easyblocks-from-commit=4567ef01"
            ]
        );
        assert_eq!(lines[1].source, Some(LineSource::Prs(vec![27108, 26954])));
        assert_eq!(lines[1].source_options, ["--from-pr=27108,26954"]);
        assert_eq!(
            lines[1].source.as_ref().unwrap().option(),
            "--from-pr=27108,26954"
        );
        assert!(matches!(lines[2].source, Some(LineSource::Invalid(_))));
        assert!(matches!(lines[3].source, Some(LineSource::Invalid(_))));
        assert_eq!(lines[4].source, None);
        assert_eq!(
            lines[4].source_options,
            ["--include-easyblocks-from-pr=4241"]
        );
    }

    #[test]
    fn merged_orders_keep_every_input_order() {
        let a: Vec<String> = ["M/1", "A/1"].map(String::from).to_vec();
        let b: Vec<String> = ["N/1", "P/1", "M/1", "B/1"].map(String::from).to_vec();
        let merged = merge_orders(&[a, b]);
        let at = |m: &str| merged.iter().position(|x| x == m).unwrap();
        assert_eq!(merged.len(), 5);
        assert!(at("N/1") < at("P/1") && at("P/1") < at("M/1"));
        assert!(at("M/1") < at("A/1") && at("M/1") < at("B/1"));
    }

    #[test]
    fn a_shared_dependency_goes_to_the_prelude_and_the_lines_stay_apart() {
        let closures = [
            closure("A/1", &["M/1", "A/1"]),
            closure("B/1", &["M/1", "B/1"]),
        ];
        let order: Vec<String> = ["M/1", "A/1", "B/1"].map(String::from).to_vec();
        let planned = plan(&closures, &order, &one, 4);
        assert_eq!(planned.prelude, vec!["M/1"]);
        assert_eq!(planned.shards.len(), 2);
        assert_ne!(planned.shard_of[0], planned.shard_of[1]);
        assert_eq!(planned.shards[0].modules, vec!["A/1"]);
    }

    #[test]
    fn a_line_another_line_needs_shares_its_shard_and_builds_first() {
        let closures = [
            closure("B/1", &["M/1", "A/1", "B/1"]),
            closure("A/1", &["M/1", "A/1"]),
            closure("C/1", &["M/1", "C/1"]),
        ];
        let order: Vec<String> = ["M/1", "A/1", "B/1", "C/1"].map(String::from).to_vec();
        let planned = plan(&closures, &order, &one, 8);
        assert_eq!(planned.group_of, vec![0, 0, 1]);
        assert_eq!(planned.prelude, vec!["M/1"]);
        let shard = &planned.shards[planned.shard_of[0]];
        assert_eq!(shard.lines, vec![1, 0]);
        assert_eq!(shard.modules, vec!["A/1", "B/1"]);
    }

    #[test]
    fn groups_pack_by_weight_into_at_most_the_requested_shards() {
        let closures = [
            closure("A/1", &["A/1"]),
            closure("B/1", &["B/1"]),
            closure("C/1", &["C/1"]),
        ];
        let order: Vec<String> = ["A/1", "B/1", "C/1"].map(String::from).to_vec();
        let weight = |m: &str| match m {
            "A/1" => 10,
            "B/1" => 6,
            _ => 5,
        };
        let planned = plan(&closures, &order, &weight, 2);
        assert_eq!(planned.shards.len(), 2);
        assert_eq!(planned.shards[0].weight, 10);
        assert_eq!(planned.shards[1].weight, 11);
        assert_eq!(planned.shard_of, vec![0, 1, 1]);
    }

    #[test]
    fn installed_roots_still_get_a_shard_without_an_empty_one() {
        let closures = [closure("A/1", &[]), closure("B/1", &[])];
        let planned = plan(&closures, &[], &one, 2);
        assert_eq!(planned.shards.len(), 2);
        assert_eq!(planned.shards[0].weight, 0);
    }

    #[test]
    fn cpu_lift_uses_a_separate_list_and_leaves_shared_accel_in_prelude() {
        // Two CUDA roots share UCX-CUDA; only the first needs HDF5. Default
        // planning puts UCX-CUDA in the prelude and keeps HDF5 in a shard.
        let closures = [
            closure(
                "GROMACS/1-CUDA",
                &["HDF5/1", "UCX-CUDA/1", "GROMACS/1-CUDA"],
            ),
            closure("LAMMPS/1-CUDA", &["UCX-CUDA/1", "LAMMPS/1-CUDA"]),
        ];
        let order: Vec<String> = ["HDF5/1", "UCX-CUDA/1", "GROMACS/1-CUDA", "LAMMPS/1-CUDA"]
            .map(String::from)
            .to_vec();
        let default = plan(&closures, &order, &one, 2);
        assert_eq!(default.prelude, vec!["UCX-CUDA/1".to_string()]);
        assert!(default.cpu_prerequisites.is_empty());
        assert!(default.shards[default.shard_of[0]]
            .modules
            .iter()
            .any(|m| m == "HDF5/1"));

        let mut cpu = BTreeSet::new();
        cpu.insert("HDF5/1".into());
        let planned = plan_with(&closures, &order, &one, 2, &cpu);
        assert_eq!(planned.prelude, vec!["UCX-CUDA/1".to_string()]);
        assert_eq!(planned.cpu_prerequisites, vec!["HDF5/1".to_string()]);
        assert!(!planned.shards[planned.shard_of[0]]
            .modules
            .iter()
            .any(|m| m == "HDF5/1"));
        // A build-list root is never taken into the CPU dependency list.
        cpu.insert("GROMACS/1-CUDA".into());
        let planned = plan_with(&closures, &order, &one, 2, &cpu);
        assert_eq!(planned.cpu_prerequisites, vec!["HDF5/1".to_string()]);
        assert!(planned.shards[planned.shard_of[0]]
            .modules
            .iter()
            .any(|m| m == "GROMACS/1-CUDA"));
    }

    #[test]
    fn weights_round_up_and_reject_garbage() {
        let w = parse_weights("# m\tsecs\nA/1\t12.2\nB/1 3\n").unwrap();
        assert_eq!(w["A/1"], 13);
        assert_eq!(w["B/1"], 3);
        assert!(parse_weights("A/1\tlong\n").is_err());
        assert!(parse_weights("A/1\n").is_err());
    }

    fn dep_map(edges: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        edges
            .iter()
            .map(|(k, vs)| {
                (
                    (*k).to_string(),
                    vs.iter().map(|v| (*v).to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn waves_group_independent_items_and_preserve_transitive_order() {
        // Independent items all land in wave 0.
        let items: Vec<String> = ["A/1", "B/1", "C/1"].map(String::from).to_vec();
        let waves = group_into_waves(&items, &BTreeMap::new());
        assert_eq!(waves.len(), 1);
        assert_eq!(waves[0].line_indices, vec![0, 1, 2]);
        assert_eq!(waves[0].modules, items);

        // Diamond A -> {B, C} -> D produces 3 waves: [A], [B, C], [D].
        let diamond_items: Vec<String> = ["A/1", "B/1", "C/1", "D/1"].map(String::from).to_vec();
        let deps = dep_map(&[
            ("B/1", &["A/1"]),
            ("C/1", &["A/1"]),
            ("D/1", &["B/1", "C/1"]),
        ]);
        let waves = group_into_waves(&diamond_items, &deps);
        assert_eq!(waves.len(), 3);
        assert_eq!(waves[0].line_indices, vec![0]);
        assert_eq!(waves[1].line_indices, vec![1, 2]);
        assert_eq!(waves[2].line_indices, vec![3]);

        // Indirect dependency A <- X <- B (X outside items) still separates A and B.
        let indirect_items: Vec<String> = ["A/1", "B/1"].map(String::from).to_vec();
        let indirect_deps = dep_map(&[("B/1", &["X/1"]), ("X/1", &["A/1"])]);
        let waves = group_into_waves(&indirect_items, &indirect_deps);
        assert_eq!(waves.len(), 2);
        assert_eq!(waves[0].modules, vec!["A/1"]);
        assert_eq!(waves[1].modules, vec!["B/1"]);

        // Independent CPU root appended after a chain is pulled into wave 0.
        let mixed: Vec<String> = ["DepA/1", "DepB/1", "RootX/1", "RootY/1", "RootZ/1"]
            .map(String::from)
            .to_vec();
        let mixed_deps = dep_map(&[
            ("DepB/1", &["DepA/1"]),
            ("RootY/1", &["DepB/1"]),
            ("RootZ/1", &["DepA/1"]),
        ]);
        let waves = group_into_waves(&mixed, &mixed_deps);
        assert_eq!(waves.len(), 3);
        assert_eq!(waves[0].line_indices, vec![0, 2]);
        assert_eq!(waves[1].line_indices, vec![1, 4]);
        assert_eq!(waves[2].line_indices, vec![3]);
    }

    #[test]
    fn waves_separate_duplicate_modules_and_handle_cycles_safely() {
        let dup: Vec<String> = ["A/1", "A/1"].map(String::from).to_vec();
        let waves = group_into_waves(&dup, &BTreeMap::new());
        assert_eq!(waves.len(), 2);
        assert_eq!(waves[0].line_indices, vec![0]);
        assert_eq!(waves[1].line_indices, vec![1]);

        let cyclic: Vec<String> = ["A/1", "B/1"].map(String::from).to_vec();
        let cyc_deps = dep_map(&[("A/1", &["B/1"]), ("B/1", &["A/1"])]);
        let waves = group_into_waves(&cyclic, &cyc_deps);
        assert_eq!(waves.len(), 2);
        assert_eq!(waves[0].line_indices, vec![0]);
        assert_eq!(waves[1].line_indices, vec![1]);
    }
}
