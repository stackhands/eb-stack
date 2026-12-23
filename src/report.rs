//! Operator-facing reports from a solved stack lock: ordered build list and
//! baseline-vs-solved markdown stack diff.

use crate::cli_parse::UsageError;
use crate::domain::{LockPackage, StackLock};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Return co-selected easyconfig paths in dependency order (deps before apps).
///
/// `dep_map` keys are lock identities (name, version, versionsuffix,
/// toolchain), or a package name when the lock has one module of that name.
/// Values are the same kind of token and cover runtime and build edges.
/// Only dependencies that are also co-selected participate. Ties break by
/// lock identity, which starts with the package name, so the order is
/// deterministic.
pub fn ordered_build_paths(
    lock: &StackLock,
    dep_map: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    ordered_packages(lock, dep_map)
        .into_iter()
        .map(|p| p.easyconfig_path.clone())
        .collect()
}

/// Format a plain-text build list: one easyconfig path per line, deps first.
///
/// Each path is one word of an `eb` command line. A path that would not
/// stay one word, or would read as an option, is a usage error naming it
/// (see [`crate::list_word`]).
pub fn format_build_list(
    lock: &StackLock,
    dep_map: &HashMap<String, Vec<String>>,
) -> Result<String, UsageError> {
    let mut s = String::new();
    for path in ordered_build_paths(lock, dep_map) {
        // A package without an easyconfig keeps its blank line.
        if !path.is_empty() {
            s.push_str(crate::list_word::first_word(&path, &path)?);
        }
        s.push('\n');
    }
    Ok(s)
}

/// The build list without the modules `provided` already installs.
///
/// A module counts as provided when name, version, toolchain and
/// versionsuffix all match one in `provided`; a different version of the same
/// name is still built. The order is that of [`format_build_list`] with the
/// provided modules taken out, which keeps every remaining dependency ahead of
/// what needs it. A path that cannot be one word of a build-list line is a
/// usage error, as in [`format_build_list`].
pub fn format_build_list_excluding(
    lock: &StackLock,
    dep_map: &HashMap<String, Vec<String>>,
    provided: &StackLock,
) -> Result<String, UsageError> {
    let mut s = String::new();
    for p in ordered_packages(lock, dep_map) {
        if !provides(provided, p) && !p.easyconfig_path.is_empty() {
            s.push_str(crate::list_word::first_word(
                &p.easyconfig_path,
                &p.easyconfig_path,
            )?);
            s.push('\n');
        }
    }
    Ok(s)
}

/// Whether `provided` holds the same module as `p`: name, version, toolchain
/// and versionsuffix all equal.
pub fn provides(provided: &StackLock, p: &LockPackage) -> bool {
    provided.packages.iter().any(|q| {
        q.name == p.name
            && q.version == p.version
            && crate::hierarchy::toolchains_match(&q.toolchain, &p.toolchain)
            && q.versionsuffix.as_deref().unwrap_or("") == p.versionsuffix.as_deref().unwrap_or("")
    })
}

/// Packages in install order (same topology as [`ordered_build_paths`]).
pub fn ordered_packages<'a>(
    lock: &'a StackLock,
    dep_map: &HashMap<String, Vec<String>>,
) -> Vec<&'a LockPackage> {
    // Nodes are lock identities: name, version, versionsuffix, toolchain.
    // Two builds of one name at one level, M4 1.4.19 beside M4 1.4.21, are
    // two modules. Keying by name and toolchain kept one and dropped the other.
    let by_key: BTreeMap<String, &LockPackage> = lock
        .packages
        .iter()
        .map(|package| (crate::sbom::package_identity(package), package))
        .collect();
    let mut name_count: BTreeMap<&str, usize> = BTreeMap::new();
    for package in &lock.packages {
        *name_count.entry(package.name.as_str()).or_default() += 1;
    }
    let selected: BTreeSet<String> = by_key.keys().cloned().collect();

    // An identity-keyed map names the build a tuple resolved to. A name-keyed
    // map is only unambiguous when the lock has one module of that name.
    let tokens_of = |package: &LockPackage| -> &[String] {
        let identity = crate::sbom::package_identity(package);
        if let Some(edges) = dep_map.get(&identity) {
            return edges.as_slice();
        }
        if name_count.get(package.name.as_str()).copied() == Some(1) {
            if let Some(edges) = dep_map.get(&package.name) {
                return edges.as_slice();
            }
        }
        &[]
    };
    let resolve = |token: &str| -> Option<&LockPackage> {
        if let Some(package) = by_key.get(token) {
            return Some(*package);
        }
        if name_count.get(token).copied() == Some(1) {
            return by_key
                .values()
                .copied()
                .find(|package| package.name == token);
        }
        None
    };

    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for key in &selected {
        in_degree.insert(key.as_str(), 0);
        dependents.entry(key.as_str()).or_default();
    }
    for key in &selected {
        let package = by_key[key];
        let mut co_deps: BTreeSet<&str> = BTreeSet::new();
        for token in tokens_of(package) {
            let Some(dep) = resolve(token) else {
                continue;
            };
            let dep_key = crate::sbom::package_identity(dep);
            if dep_key != *key && selected.contains(&dep_key) {
                if let Some(interned) = selected.get(&dep_key) {
                    co_deps.insert(interned.as_str());
                }
            }
        }
        let Some(interned_key) = selected.get(key).map(String::as_str) else {
            continue;
        };
        in_degree.insert(interned_key, co_deps.len());
        for d in co_deps {
            dependents.entry(d).or_default().push(interned_key);
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(&n, _)| n)
        .collect();

    let mut order: Vec<&str> = Vec::with_capacity(selected.len());
    while let Some(n) = ready.iter().next().copied() {
        ready.remove(n);
        order.push(n);
        if let Some(children) = dependents.get(n) {
            let mut kids: Vec<&str> = children.clone();
            kids.sort_unstable();
            for child in kids {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    // Cycles or missing nodes: append the rest in sorted order so every
    // co-selected module is still emitted exactly once.
    if order.len() < selected.len() {
        for key in &selected {
            if !order.contains(&key.as_str()) {
                order.push(key.as_str());
            }
        }
    }

    order
        .into_iter()
        .filter_map(|key| by_key.get(key).copied())
        .collect()
}

/// Classification of one logical package between baseline and solved locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageChangeKind {
    /// Present in both locks at the same version.
    Unchanged,
    /// In the solved lock only: the solve pulled it in.
    Added,
    /// In the baseline only. The markdown calls this "baseline not in this
    /// layer": the solve did not select it. [`Self::as_str`] stays `removed`.
    Removed,
    /// In both, at different versions. The direction is not implied; read
    /// `baseline_version` against `solved_version` to see which way it moved.
    VersionBumped,
}

impl PackageChangeKind {
    /// The stable kebab-case name used in reports and machine-read output.
    ///
    /// `removed` stays this token so a consumer of the kind string keeps
    /// working. The markdown stack diff uses [`Self::markdown_label`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::VersionBumped => "version-bumped",
        }
    }

    /// Label printed in the human stack diff.
    ///
    /// Baseline-only rows are modules the baseline has and this solve did
    /// not select. They are not a list of modules to delete.
    pub fn markdown_label(self) -> &'static str {
        match self {
            Self::Removed => "baseline not in this layer",
            other => other.as_str(),
        }
    }
}

/// One logical package's baseline-vs-solved change for human review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageChange {
    /// Logical package name, the key the two locks are matched on.
    pub name: String,
    /// Which side of the comparison this package fell on.
    pub kind: PackageChangeKind,
    /// Version in the baseline lock. `None` when the package is `Added`.
    pub baseline_version: Option<String>,
    /// Version in the solved lock. `None` when the package is `Removed`.
    pub solved_version: Option<String>,
    /// Easyconfig backing the baseline version, when that lock recorded one.
    /// Absent for an `Added` package and for a lock written without paths.
    pub baseline_easyconfig_path: Option<String>,
    /// Easyconfig backing the solved version, on the same terms.
    pub solved_easyconfig_path: Option<String>,
}

/// Classify every logical package (by name) between baseline and solved locks.
///
/// Result is sorted by package name for stable markdown.
pub fn classify_stack_diff(baseline: &StackLock, solved: &StackLock) -> Vec<PackageChange> {
    // A name can carry several modules on either side (CUDA 12.9.1 and 13.3.0,
    // Java 21 and 25), so each module gets its own row. Identical modules pair
    // first; what is left of a name pairs in version order, so one bump reads
    // as one bump, and anything unpaired is added or removed.
    fn by_name(lock: &StackLock) -> BTreeMap<&str, Vec<&LockPackage>> {
        let mut m: BTreeMap<&str, Vec<&LockPackage>> = BTreeMap::new();
        for p in &lock.packages {
            m.entry(p.name.as_str()).or_default().push(p);
        }
        for v in m.values_mut() {
            v.sort_by(|a, b| crate::version::cmp_version(&a.version, &b.version));
        }
        m
    }
    fn same_module(a: &LockPackage, b: &LockPackage) -> bool {
        a.version == b.version
            && crate::hierarchy::toolchains_match(&a.toolchain, &b.toolchain)
            && a.versionsuffix.as_deref().unwrap_or("") == b.versionsuffix.as_deref().unwrap_or("")
    }
    fn row(name: &str, b: Option<&LockPackage>, s: Option<&LockPackage>) -> PackageChange {
        let kind = match (b, s) {
            (None, Some(_)) => PackageChangeKind::Added,
            (Some(_), None) => PackageChangeKind::Removed,
            (Some(b), Some(s)) if b.version == s.version => PackageChangeKind::Unchanged,
            _ => PackageChangeKind::VersionBumped,
        };
        PackageChange {
            name: name.to_string(),
            kind,
            baseline_version: b.map(|p| p.version.clone()),
            solved_version: s.map(|p| p.version.clone()),
            baseline_easyconfig_path: b.map(|p| p.easyconfig_path.clone()),
            solved_easyconfig_path: s.map(|p| p.easyconfig_path.clone()),
        }
    }
    let base_by = by_name(baseline);
    let sol_by = by_name(solved);
    let mut names: BTreeSet<&str> = BTreeSet::new();
    names.extend(base_by.keys().copied());
    names.extend(sol_by.keys().copied());

    let mut out = Vec::new();
    for name in names {
        let mut base: Vec<&LockPackage> = base_by.get(name).cloned().unwrap_or_default();
        let mut sol: Vec<&LockPackage> = sol_by.get(name).cloned().unwrap_or_default();
        let mut i = 0;
        while i < sol.len() {
            if let Some(j) = base.iter().position(|b| same_module(b, sol[i])) {
                out.push(row(name, Some(base.remove(j)), Some(sol.remove(i))));
            } else {
                i += 1;
            }
        }
        let paired = base.len().min(sol.len());
        for k in 0..paired {
            out.push(row(name, Some(base[k]), Some(sol[k])));
        }
        for b in &base[paired..] {
            out.push(row(name, Some(b), None));
        }
        for s in &sol[paired..] {
            out.push(row(name, None, Some(s)));
        }
    }
    out
}

/// Human-reviewable markdown comparing baseline lock to solved lock.
///
/// Pasteable into a pull request: per-package status, versions, and easyconfig
/// paths on each side that exists.
pub fn format_stack_diff_markdown(baseline: &StackLock, solved: &StackLock) -> String {
    let changes = classify_stack_diff(baseline, solved);
    let mut unchanged = 0usize;
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut bumped = 0usize;
    for c in &changes {
        match c.kind {
            PackageChangeKind::Unchanged => unchanged += 1,
            PackageChangeKind::Added => added += 1,
            PackageChangeKind::Removed => removed += 1,
            PackageChangeKind::VersionBumped => bumped += 1,
        }
    }

    let base_label = baseline
        .generation_label
        .clone()
        .unwrap_or_else(|| baseline.toolchain.label());
    let sol_label = solved
        .generation_label
        .clone()
        .unwrap_or_else(|| solved.toolchain.label());

    let mut out = String::new();
    out.push_str("# Stack diff\n\n");
    out.push_str(&format!(
        "Baseline (`{base_label}`) to solved (`{sol_label}`).\n\n"
    ));
    out.push_str("## Summary\n\n");
    out.push_str(&format!(
        "- **unchanged**: {unchanged}\n- **added**: {added}\n- **baseline not in this layer**: {removed}\n- **version-bumped**: {bumped}\n\n"
    ));
    out.push_str("## Packages\n\n");

    for c in &changes {
        out.push_str(&format!("### {}: {}\n\n", c.name, c.kind.markdown_label()));
        match c.kind {
            PackageChangeKind::Unchanged => {
                out.push_str(&format!(
                    "- Baseline: `{}` (`{}`)\n- Solved: `{}` (`{}`)\n\n",
                    c.baseline_version.as_deref().unwrap_or("none"),
                    c.baseline_easyconfig_path.as_deref().unwrap_or("none"),
                    c.solved_version.as_deref().unwrap_or("none"),
                    c.solved_easyconfig_path.as_deref().unwrap_or("none"),
                ));
            }
            PackageChangeKind::Added => {
                out.push_str(&format!(
                    "- Baseline: *(not present)*\n- Solved: `{}` (`{}`)\n\n",
                    c.solved_version.as_deref().unwrap_or("none"),
                    c.solved_easyconfig_path.as_deref().unwrap_or("none"),
                ));
            }
            PackageChangeKind::Removed => {
                out.push_str(&format!(
                    "- Baseline: `{}` (`{}`)\n- Solved: *(baseline not in this layer)*\n\n",
                    c.baseline_version.as_deref().unwrap_or("none"),
                    c.baseline_easyconfig_path.as_deref().unwrap_or("none"),
                ));
            }
            PackageChangeKind::VersionBumped => {
                out.push_str(&format!(
                    "- Baseline: `{}` (`{}`)\n- Solved: `{}` (`{}`)\n- Change: `{}` to `{}`\n\n",
                    c.baseline_version.as_deref().unwrap_or("none"),
                    c.baseline_easyconfig_path.as_deref().unwrap_or("none"),
                    c.solved_version.as_deref().unwrap_or("none"),
                    c.solved_easyconfig_path.as_deref().unwrap_or("none"),
                    c.baseline_version.as_deref().unwrap_or("none"),
                    c.solved_version.as_deref().unwrap_or("none"),
                ));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::*;
    use crate::sbom::dep_map_from_universe;
    use crate::select::select_stack;
    use std::path::PathBuf;

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/gromacs_2025_to_next")
    }

    fn load_json<T: serde::de::DeserializeOwned>(name: &str) -> T {
        let p = fixture_dir().join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    fn tc(name: &str, ver: &str) -> Toolchain {
        Toolchain {
            name: name.into(),
            version: ver.into(),
        }
    }

    fn pkg(name: &str, ver: &str, path: &str) -> LockPackage {
        LockPackage {
            name: name.into(),
            version: ver.into(),
            toolchain: tc("foss", "2025b"),
            versionsuffix: None,
            easyconfig_path: path.into(),
        }
    }

    fn lock_of(packages: Vec<LockPackage>) -> StackLock {
        StackLock {
            schema_version: 1,
            toolchain: tc("foss", "2025b"),
            generation_label: Some("test".into()),
            packages,
            solver: SolverMeta {
                engine: "test".into(),
                engine_version: "test".into(),
                timestamp: "STABLE".into(),
                criteria: Vec::new(),
            },
        }
    }

    #[test]
    fn build_list_is_newline_paths_deps_before_app() {
        let baseline: StackLock = load_json("baseline.lock.json");
        let universe: Universe = load_json("universe_next.json");
        let policy: Policy = load_json("policy_prefer_newer.json");
        let lock = select_stack(&universe, &policy, Some(&baseline)).unwrap();
        let dep_map = dep_map_from_universe(&lock, &universe);
        let text = format_build_list(&lock, &dep_map).unwrap();

        // Plain paths only: no blank lines, one path per line, trailing newline.
        assert!(text.ends_with('\n'), "build list should end with newline");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), lock.packages.len());
        for line in &lines {
            assert!(!line.is_empty());
            assert!(
                line.ends_with(".eb"),
                "expected easyconfig path, got {line:?}"
            );
            assert!(
                !line.contains(' '),
                "build list lines should be paths only: {line:?}"
            );
        }

        // Every selected package appears exactly once.
        let mut seen = BTreeSet::new();
        for p in &lock.packages {
            assert!(
                lines.iter().any(|l| *l == p.easyconfig_path),
                "missing {}",
                p.easyconfig_path
            );
            seen.insert(p.name.as_str());
        }
        assert_eq!(seen.len(), lock.packages.len());

        // GROMACS depends on Python, OpenBLAS, OpenMPI, FFTW — application last.
        let idx = |name: &str| {
            let path = &lock.package(name).unwrap().easyconfig_path;
            lines.iter().position(|l| *l == path).unwrap()
        };
        let g = idx("GROMACS");
        assert!(idx("OpenBLAS") < g, "OpenBLAS before GROMACS");
        assert!(idx("OpenMPI") < g, "OpenMPI before GROMACS");
        assert!(idx("FFTW") < g, "FFTW before GROMACS");
        assert!(idx("Python") < g, "Python before GROMACS");
    }

    #[test]
    fn stack_diff_classifies_fixture_prefer_newer() {
        let baseline: StackLock = load_json("baseline.lock.json");
        let universe: Universe = load_json("universe_next.json");
        let policy: Policy = load_json("policy_prefer_newer.json");
        let lock = select_stack(&universe, &policy, Some(&baseline)).unwrap();
        let changes = classify_stack_diff(&baseline, &lock);
        let by: BTreeMap<_, _> = changes.iter().map(|c| (c.name.as_str(), c)).collect();

        assert_eq!(by["FFTW"].kind, PackageChangeKind::Unchanged);
        assert_eq!(by["FFTW"].baseline_version.as_deref(), Some("3.3.10"));
        assert_eq!(by["FFTW"].solved_version.as_deref(), Some("3.3.10"));
        assert!(by["FFTW"].baseline_easyconfig_path.is_some());
        assert!(by["FFTW"].solved_easyconfig_path.is_some());

        assert_eq!(by["GROMACS"].kind, PackageChangeKind::VersionBumped);
        assert_eq!(by["GROMACS"].baseline_version.as_deref(), Some("2024.1"));
        assert_eq!(by["GROMACS"].solved_version.as_deref(), Some("2025.0"));

        assert_eq!(by["OpenBLAS"].kind, PackageChangeKind::VersionBumped);
        assert_eq!(by["OpenMPI"].kind, PackageChangeKind::VersionBumped);

        let md = format_stack_diff_markdown(&baseline, &lock);
        assert!(md.contains("version-bumped"), "{md}");
        assert!(md.contains("unchanged"), "{md}");
        assert!(md.contains("GROMACS"), "{md}");
        assert!(md.contains("2024.1") && md.contains("2025.0"), "{md}");
        assert!(
            md.contains(by["GROMACS"].baseline_easyconfig_path.as_deref().unwrap()),
            "{md}"
        );
        assert!(
            md.contains(by["GROMACS"].solved_easyconfig_path.as_deref().unwrap()),
            "{md}"
        );
    }

    #[test]
    fn stack_diff_added_and_removed() {
        let baseline = lock_of(vec![
            pkg("OpenBLAS", "0.3.23", "old/OpenBLAS.eb"),
            pkg("Legacy", "1.0", "old/Legacy.eb"),
        ]);
        let solved = lock_of(vec![
            pkg("OpenBLAS", "0.3.27", "new/OpenBLAS.eb"),
            pkg("NewPkg", "2.0", "new/NewPkg.eb"),
        ]);
        let changes = classify_stack_diff(&baseline, &solved);
        let by: BTreeMap<_, _> = changes.iter().map(|c| (c.name.as_str(), c)).collect();

        assert_eq!(by["Legacy"].kind, PackageChangeKind::Removed);
        assert_eq!(
            by["Legacy"].baseline_easyconfig_path.as_deref(),
            Some("old/Legacy.eb")
        );
        assert!(by["Legacy"].solved_easyconfig_path.is_none());

        assert_eq!(by["NewPkg"].kind, PackageChangeKind::Added);
        assert_eq!(
            by["NewPkg"].solved_easyconfig_path.as_deref(),
            Some("new/NewPkg.eb")
        );
        assert!(by["NewPkg"].baseline_easyconfig_path.is_none());

        assert_eq!(by["OpenBLAS"].kind, PackageChangeKind::VersionBumped);

        let md = format_stack_diff_markdown(&baseline, &solved);
        assert!(md.contains("**added**: 1"), "{md}");
        assert!(md.contains("**baseline not in this layer**: 1"), "{md}");
        assert!(!md.contains("**removed**"), "{md}");
        assert_eq!(PackageChangeKind::Removed.as_str(), "removed");
        assert_eq!(
            PackageChangeKind::Removed.markdown_label(),
            "baseline not in this layer"
        );
        assert!(md.contains("**version-bumped**: 1"), "{md}");
        assert!(md.contains("*(not present)*"), "{md}");
        assert!(md.contains("*(baseline not in this layer)*"), "{md}");
        assert!(!md.contains("*(removed)*"), "{md}");
        assert!(md.contains(") to solved ("), "{md}");
        assert!(!md.contains("): solved ("), "{md}");
        assert!(md.contains("`0.3.23` to `0.3.27`"), "{md}");
    }

    #[test]
    fn build_list_empty_lock() {
        let lock = lock_of(vec![]);
        let map = HashMap::new();
        assert_eq!(format_build_list(&lock, &map).unwrap(), "");
    }

    #[test]
    fn two_modules_of_one_name_get_a_row_each() {
        use crate::domain::{LockPackage, SolverMeta, StackLock, Toolchain};
        let p = |v: &str| LockPackage {
            name: "CUDA".into(),
            version: v.into(),
            toolchain: Toolchain {
                name: "system".into(),
                version: "system".into(),
            },
            versionsuffix: None,
            easyconfig_path: format!("CUDA-{v}.eb"),
        };
        let lock = |ps: Vec<LockPackage>| StackLock {
            schema_version: 1,
            toolchain: Toolchain {
                name: "foss".into(),
                version: "2026.1".into(),
            },
            generation_label: None,
            packages: ps,
            solver: SolverMeta {
                engine: "t".into(),
                engine_version: "0".into(),
                timestamp: String::new(),
                criteria: Vec::new(),
            },
        };
        let rows = classify_stack_diff(
            &lock(vec![p("13.3.0")]),
            &lock(vec![p("12.9.1"), p("13.3.0")]),
        );
        let kinds: Vec<(Option<String>, PackageChangeKind)> = rows
            .into_iter()
            .map(|r| (r.solved_version, r.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                (Some("13.3.0".into()), PackageChangeKind::Unchanged),
                (Some("12.9.1".into()), PackageChangeKind::Added),
            ]
        );
    }

    #[test]
    fn provides_matches_normalized_system_toolchains() {
        let spellings = [
            tc("system", ""),
            tc("dummy", "dummy"),
            tc("system", "system"),
        ];
        let mk = |toolchain: Toolchain| LockPackage {
            name: "Java".into(),
            version: "21".into(),
            toolchain,
            versionsuffix: None,
            easyconfig_path: "Java-21.eb".into(),
        };
        for a in &spellings {
            let provided = lock_of(vec![mk(a.clone())]);
            for b in &spellings {
                let candidate = mk(b.clone());
                assert!(
                    provides(&provided, &candidate),
                    "expected provides to match {} against {}",
                    a.label(),
                    b.label()
                );
            }
            let non_system = mk(tc("foss", "2025b"));
            assert!(
                !provides(&provided, &non_system),
                "non-system toolchain must not match {}",
                a.label()
            );
        }

        let provided_legacy = lock_of(vec![mk(tc("system", ""))]);
        let solved_modern = lock_of(vec![mk(tc("system", "system"))]);
        assert_eq!(
            format_build_list_excluding(&solved_modern, &HashMap::new(), &provided_legacy).unwrap(),
            ""
        );
    }

    #[test]
    fn classify_stack_diff_matches_normalized_system_toolchains() {
        let spellings = [
            tc("system", ""),
            tc("dummy", "dummy"),
            tc("system", "system"),
        ];
        let mk = |ver: &str, toolchain: Toolchain| LockPackage {
            name: "CUDA".into(),
            version: ver.into(),
            toolchain,
            versionsuffix: None,
            easyconfig_path: format!("CUDA-{ver}.eb"),
        };
        for base_tc in &spellings {
            for sol_tc in &spellings {
                let baseline = lock_of(vec![mk("13.3.0", base_tc.clone())]);
                let solved = lock_of(vec![
                    mk("12.9.1", sol_tc.clone()),
                    mk("13.3.0", sol_tc.clone()),
                ]);
                let rows = classify_stack_diff(&baseline, &solved);
                let kinds: Vec<(Option<String>, PackageChangeKind)> = rows
                    .into_iter()
                    .map(|r| (r.solved_version, r.kind))
                    .collect();
                assert_eq!(
                    kinds,
                    [
                        (Some("13.3.0".into()), PackageChangeKind::Unchanged),
                        (Some("12.9.1".into()), PackageChangeKind::Added),
                    ],
                    "base={} solved={}",
                    base_tc.label(),
                    sol_tc.label()
                );
            }
        }
    }

    /// Easyconfig file names that would add `eb` words or lines to a list.
    const HOSTILE_NAMES: &[&str] = &[
        "a b.eb",
        "x.eb\n--hooks=h.py",
        "-x.eb",
        "a\tb.eb",
        "it's.eb",
        "a\"b.eb",
    ];

    #[test]
    fn a_hostile_easyconfig_path_is_refused_and_named() {
        for name in HOSTILE_NAMES {
            // A hostile directory and a hostile file name both end up in the word.
            for path in [format!("t/Tool/{name}"), format!("{name}/Tool-1.0.eb")] {
                let lock = lock_of(vec![pkg("Tool", "1.0", &path)]);
                if name.starts_with('-') && !path.starts_with('-') {
                    // A `-` inside the path does not start the word.
                    assert_eq!(
                        format_build_list(&lock, &HashMap::new()).unwrap(),
                        format!("{path}\n")
                    );
                    continue;
                }
                let error = format_build_list(&lock, &HashMap::new()).unwrap_err();
                let text = error.to_string();
                assert!(text.contains(&format!("{path:?}")), "{text}");
                assert!(
                    text.contains("cannot be written into a build list"),
                    "{text}"
                );
                let nothing = lock_of(vec![]);
                let error =
                    format_build_list_excluding(&lock, &HashMap::new(), &nothing).unwrap_err();
                assert!(error.to_string().contains(&format!("{path:?}")), "{error}");
            }
        }
    }

    #[test]
    fn a_path_that_starts_with_a_dash_is_refused() {
        let lock = lock_of(vec![pkg("Tool", "1.0", "-x.eb")]);
        let error = format_build_list(&lock, &HashMap::new()).unwrap_err();
        assert!(error.to_string().contains("option"), "{error}");
    }
}
