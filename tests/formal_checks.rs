use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LEAN_PIN: &str = "leanprover/lean4:v4.34.1";

const LEAN_BROKEN: [&str; 6] = [
    "musl_selects_microlp",
    "other_selects_highs",
    "musl_links_microlp",
    "other_links_highs",
    "name_is_linked",
    "targets_choose_different_solvers",
];

const CHECKER_BROKEN: [(&str, &str); 3] = [
    ("Schedule-broken.cfg", "NeedsComeFirst"),
    ("Schedule-broken-workers.cfg", "WorkerBound"),
    ("Schedule-broken-exclusive.cfg", "ExclusiveAlone"),
];

const DEPWALK_LEAN_BROKEN: [&str; 11] = [
    "unknown_dir_descends",
    "unknown_file_is_kept",
    "unknown_symlink_is_skipped",
    "unknown_other_is_skipped",
    "symlink_is_not_followed",
    "known_dir_ignores_stated",
    "known_file_ignores_stated",
    "unknown_needs_stat",
    "known_needs_no_stat",
    "visit_admits_last",
    "visit_refuses_at_cap",
];

const DEPWALK_CHECKER_BROKEN: [(&str, &str); 7] = [
    ("DepWalk-broken-unknown.cfg", "UnknownDirDescended"),
    ("DepWalk-broken-file.cfg", "UnknownFileKept"),
    (
        "DepWalk-broken-unknown-symlink.cfg",
        "UnknownSymlinkSkipped",
    ),
    ("DepWalk-broken-other.cfg", "UnknownOtherSkipped"),
    ("DepWalk-broken-symlink.cfg", "SymlinkNotFollowed"),
    ("DepWalk-broken-known.cfg", "KnownNoStat"),
    ("DepWalk-broken-bound.cfg", "VisitBound"),
];

const FILELIST_LEAN_BROKEN: [&str; 9] = [
    "unknown_dir_is_descended",
    "unknown_file_is_recorded",
    "unknown_symlink_dir_inside_is_descended",
    "unknown_other_is_recorded",
    "unknown_escaping_symlink_is_skipped",
    "known_listing_needs_no_lstat",
    "symlink_dir_inside_is_descended",
    "escaping_symlink_is_skipped",
    "symlink_file_inside_is_recorded",
];

const RETRY_LEAN_BROKEN: [&str; 12] = [
    "failed_task_returns_to_ready",
    "done_task_is_refused",
    "held_task_is_refused",
    "open_task_is_refused",
    "unknown_task_is_refused",
    "retry_counts_the_return",
    "refused_retry_keeps_the_count",
    "failed_membership_returns",
    "unknown_and_failed_is_refused",
    "done_and_held_stays_done",
    "held_and_failed_stays_held",
    "retry_count_saturates",
];

const RETRY_CHECKER_BROKEN: [(&str, &str); 13] = [
    ("ScheduleRetry-broken-failed.cfg", "FailedRetryIsReady"),
    ("ScheduleRetry-broken-done.cfg", "DoneRetryIsRefused"),
    ("ScheduleRetry-broken-held.cfg", "HeldRetryIsRefused"),
    ("ScheduleRetry-broken-open.cfg", "OpenRetryIsRefused"),
    ("ScheduleRetry-broken-unknown.cfg", "UnknownRetryIsRefused"),
    ("ScheduleRetry-broken-count.cfg", "RetryIsCounted"),
    (
        "ScheduleRetry-broken-refused-count.cfg",
        "RefusedRetryKeepsCount",
    ),
    ("ScheduleRetry-broken-needs.cfg", "NeedsComeFirst"),
    ("ScheduleRetry-broken-mark-done.cfg", "FailedRetryIsReady"),
    ("ScheduleRetry-broken-free-held.cfg", "HeldRetryIsRefused"),
    ("ScheduleRetry-broken-partial.cfg", "RefusedCallKeepsState"),
    ("ScheduleRetry-broken-write.cfg", "RefusedCallKeepsState"),
    (
        "ScheduleRetry-broken-same-call.cfg",
        "FailedSameCallReturns",
    ),
];

const FILELIST_CHECKER_BROKEN: [(&str, &str); 9] = [
    ("FileList-broken-unknown.cfg", "UnknownDirDescended"),
    ("FileList-broken-file.cfg", "UnknownFileRecorded"),
    ("FileList-broken-symlink.cfg", "UnknownSymlinkDirInside"),
    ("FileList-broken-other.cfg", "UnknownOtherRecorded"),
    (
        "FileList-broken-unknown-outside.cfg",
        "UnknownEscapingSymlinkSkipped",
    ),
    ("FileList-broken-stat.cfg", "KnownNeedsNoStat"),
    ("FileList-broken-inside.cfg", "SymlinkDirInside"),
    ("FileList-broken-outside.cfg", "EscapingSymlinkSkipped"),
    ("FileList-broken-linkfile.cfg", "SymlinkFileInside"),
];

const DIRFLUSH_LEAN_BROKEN: [&str; 5] = [
    "dir_flush_keeps_directory",
    "dir_flush_refuses_fifo",
    "dir_flush_refuses_regular",
    "lock_write_keeps_regular",
    "lock_write_refuses_fifo",
];

const DIRFLUSH_CHECKER_BROKEN: [(&str, &str); 5] = [
    ("DirFlush-broken-dir.cfg", "DirectoryIsFlushed"),
    ("DirFlush-broken-fifo.cfg", "FifoFlushReturns"),
    ("DirFlush-broken-regular.cfg", "RegularFlushIsRefused"),
    ("DirFlush-broken-lock-regular.cfg", "RegularLockIsTaken"),
    ("DirFlush-broken-lock-fifo.cfg", "FifoLockReturns"),
];

const LOCKREOPEN_LEAN_BROKEN: [&str; 6] = [
    "empty_path_reopen_keeps_inode",
    "proc_reopen_keeps_inode",
    "path_reopen_drops_inode",
    "exclusive_create_keeps_requested_mode",
    "record_lock_refuses_fifo",
    "record_lock_keeps_regular",
];

const LOCKREOPEN_CHECKER_BROKEN: [(&str, &str); 5] = [
    ("LockReopen-broken-fifo.cfg", "FifoIsRefused"),
    ("LockReopen-broken-path.cfg", "RegularIsTaken"),
    ("LockReopen-broken-proc.cfg", "RegularIsTaken"),
    ("LockReopen-broken-mode.cfg", "AbsentUsesRequestedMode"),
    ("LockReopen-broken-record.cfg", "RecordFollowsClassify"),
];

const FUZZ_LEAN_BROKEN: [&str; 19] = [
    "scratch_gate_stays_inside",
    "scratch_gate_refuses_nul",
    "scratch_gate_refuses_absolute",
    "scratch_gate_refuses_leaving_link",
    "fuzz_limit_is_bounded",
    "corpus_then_empty_replayed",
    "percent_escape_is_hex",
    "recorded_osv_stays_inside",
    "pep508_keeps_pin_after_extras",
    "pep508_extra_is_marker_name",
    "long_digits_stay_numeric",
    "remote_patch_name_is_segment",
    "spack_double_equals_is_exact",
    "patch_level_probe_stays_inside",
    "wide_components_saturate",
    "series_ceiling_open_at_u64_max",
    "open_series_stays_below_earlier_successor",
    "family_split_needs_boundary",
    "dot_component_is_one_strip_level",
];

const FUZZ_CHECKER_BROKEN: [(&str, &str); 18] = [
    ("FuzzInputs-broken-type.cfg", "TypeOK"),
    ("FuzzInputs-broken-inside.cfg", "GateStaysInside"),
    ("FuzzInputs-broken-nul.cfg", "GateRefusesNul"),
    ("FuzzInputs-broken-absolute.cfg", "GateRefusesAbsolute"),
    ("FuzzInputs-broken-link.cfg", "GateRefusesLeavingLink"),
    ("FuzzInputs-broken-limit.cfg", "LimitBounded"),
    ("FuzzInputs-broken-corpus.cfg", "CorpusReplayed"),
    ("FuzzInputs-broken-hex.cfg", "PercentEscapeHex"),
    ("FuzzInputs-broken-osv.cfg", "RecordedOsvInside"),
    ("FuzzInputs-broken-extras.cfg", "ExtrasKeepPin"),
    ("FuzzInputs-broken-marker.cfg", "ExtraIsMarkerName"),
    ("FuzzInputs-broken-digits.cfg", "LongDigitsNumeric"),
    ("FuzzInputs-broken-remote.cfg", "RemotePatchSegment"),
    ("FuzzInputs-broken-spack.cfg", "SpackDoubleEqualsExact"),
    ("FuzzInputs-broken-probe.cfg", "PatchProbeInside"),
    ("FuzzInputs-broken-components.cfg", "SeriesDigitsSaturate"),
    ("FuzzInputs-broken-ceiling.cfg", "SeriesCeilingOpen"),
    ("FuzzInputs-broken-family.cfg", "FamilySplitOnBoundary"),
];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn section<'a>(manifest: &'a str, header: &str) -> &'a str {
    let start = manifest
        .find(header)
        .unwrap_or_else(|| panic!("Cargo.toml has no {header}"))
        + header.len();
    let rest = &manifest[start..];
    let end = rest.find("\n[").unwrap_or(rest.len());
    &rest[..end]
}

fn good_lp_solver(edge: &str) -> Option<&str> {
    let line = edge
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("good_lp"))?;
    if !line.contains("default-features = false") {
        return None;
    }
    let inside = line.split("features = [").nth(1)?.split(']').next()?;
    let mut names = inside
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let name = names.next()?;
    names.next().is_none().then_some(name)
}

fn lean_body<'a>(model: &'a str, name: &str) -> &'a str {
    let head = format!("def {name} : Target → Solver");
    let start = model
        .find(&head)
        .unwrap_or_else(|| panic!("SolverChoice.lean has no {name}"));
    let rest = &model[start..];
    let end = rest.find("\n\n").unwrap_or(rest.len());
    &rest[..end]
}

fn lean_arm(body: &str, target: &str) -> String {
    let prefix = format!("| Target.{target} => Solver.");
    body.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no arm for Target.{target}"))
        .trim()
        .to_string()
}

#[test]
fn cargo_links_one_solver_per_target() {
    let manifest = read(&repo().join("Cargo.toml"));
    assert!(
        !manifest.contains("solver-highs") && !manifest.contains("solver-microlp"),
        "Cargo.toml still declares a solver feature"
    );
    let other = good_lp_solver(section(
        &manifest,
        "[target.'cfg(not(target_env = \"musl\"))'.dependencies]",
    ));
    assert_eq!(other, Some("\"highs\""));
    let musl = good_lp_solver(section(
        &manifest,
        "[target.'cfg(target_env = \"musl\")'.dependencies]",
    ));
    assert_eq!(musl, Some("\"microlp\""));
}

#[test]
fn good_lp_edge_rejects_default_features() {
    let dropped = "good_lp = { version = \"1.16\", features = [\"microlp\"] }";
    assert_eq!(good_lp_solver(dropped), None);
    let extra = concat!(
        "good_lp = { version = \"1.16\", default-features = false, ",
        "features = [\"microlp\", \"coin_cbc\"] }"
    );
    assert_eq!(good_lp_solver(extra), None);
    let kept = "good_lp = { version = \"1.16\", default-features = false, features = [\"highs\"] }";
    assert_eq!(good_lp_solver(kept), Some("\"highs\""));
}

#[test]
fn solver_name_follows_the_target() {
    let expected = if cfg!(target_env = "musl") {
        "microlp"
    } else {
        "highs"
    };
    assert_eq!(eb_stack::schedule::solver_name(), expected);
}

#[test]
fn lean_solver_choice_follows_the_target() {
    let model = read(&repo().join("formal/SolverChoice.lean"));
    assert!(
        !model.contains("solverHighs") && !model.contains("solverMicrolp"),
        "SolverChoice.lean still models solver features"
    );
    for name in ["solverName", "linkedSolver"] {
        let body = lean_body(&model, name);
        assert_eq!(lean_arm(body, "musl"), "microlp", "{name}");
        assert_eq!(lean_arm(body, "other"), "highs", "{name}");
    }
    let source = read(&repo().join("src/schedule.rs"));
    let name = source
        .split("pub fn solver_name()")
        .nth(1)
        .expect("solver_name");
    let body = name.split("\n}\n").next().expect("solver_name body");
    let musl = body
        .split("#[cfg(target_env = \"musl\")]")
        .nth(1)
        .expect("musl arm");
    assert!(musl.contains("\"microlp\""), "{body}");
    let other = body
        .split("#[cfg(not(target_env = \"musl\"))]")
        .nth(1)
        .expect("other arm");
    let other_arm = other.split("#[cfg").next().unwrap_or(other);
    assert!(other_arm.contains("\"highs\""), "{body}");
}

#[test]
fn lean_toolchain_is_pinned() {
    let pin = read(&repo().join("formal/lean-toolchain"));
    assert_eq!(pin.trim(), LEAN_PIN);
}

#[test]
fn every_lean_theorem_has_a_broken_variant() {
    let formal = repo().join("formal");
    let model = read(&formal.join("SolverChoice.lean"));
    let theorems: Vec<&str> = model
        .lines()
        .filter_map(|line| line.strip_prefix("theorem "))
        .map(|rest| rest.split([' ', ':']).next().unwrap_or(rest))
        .collect();
    assert_eq!(theorems, LEAN_BROKEN);
    let mut listed: Vec<String> = fs::read_dir(formal.join("broken"))
        .expect("formal/broken")
        .map(|entry| {
            entry
                .expect("broken entry")
                .path()
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("broken name")
                .to_string()
        })
        .collect();
    listed.sort();
    let mut expected: Vec<String> = LEAN_BROKEN
        .iter()
        .chain(DEPWALK_LEAN_BROKEN.iter())
        .chain(FILELIST_LEAN_BROKEN.iter())
        .chain(DIRFLUSH_LEAN_BROKEN.iter())
        .chain(LOCKREOPEN_LEAN_BROKEN.iter())
        .chain(RETRY_LEAN_BROKEN.iter())
        .chain(FUZZ_LEAN_BROKEN.iter())
        .chain(PROGRESS_LEAN_BROKEN.iter())
        .map(|name| name.to_string())
        .collect();
    expected.sort();
    assert_eq!(listed, expected);
    for name in LEAN_BROKEN {
        let broken = read(&formal.join("broken").join(format!("{name}.lean")));
        assert!(broken.contains(&format!("theorem {name}")), "{name}");
        assert_ne!(broken, model, "{name} repeats SolverChoice.lean");
    }
}

#[test]
fn schedule_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("Schedule.tla"));
    let good = read(&formal.join("Schedule.cfg"));
    for invariant in ["NeedsComeFirst", "WorkerBound", "ExclusiveAlone"] {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
    for guard in ["IgnoreNeeds", "IgnoreWorkerBound", "IgnoreExclusive"] {
        assert!(
            good.contains(&format!("CONSTANT {guard} = FALSE")),
            "{guard}"
        );
    }
    let pairs = [
        ("Schedule-broken.cfg", "IgnoreNeeds"),
        ("Schedule-broken-workers.cfg", "IgnoreWorkerBound"),
        ("Schedule-broken-exclusive.cfg", "IgnoreExclusive"),
    ];
    for (config, guard) in pairs {
        let text = read(&formal.join(config));
        assert!(
            text.contains(&format!("CONSTANT {guard} = TRUE")),
            "{config}"
        );
    }
}

#[test]
fn the_build_runs_the_formal_checks() {
    let ci = read(&repo().join(".github/workflows/ci_test.yml"));
    assert!(ci.contains("--test formal_checks"), "ci_test.yml");
    assert!(ci.contains("EB_STACK_FORMAL: \"1\""), "ci_test.yml");
    let pixi = read(&repo().join("pixi.toml"));
    assert!(pixi.contains("--test formal_checks"), "pixi.toml");
    assert!(pixi.contains("EB_STACK_FORMAL = \"1\""), "pixi.toml");
}

fn formal_requested() -> bool {
    match std::env::var("EB_STACK_FORMAL") {
        Ok(value) => value == "1",
        Err(_) => {
            eprintln!("EB_STACK_FORMAL is unset; the formal checkers did not run");
            false
        }
    }
}

fn run(command: &mut Command) -> Output {
    command
        .output()
        .unwrap_or_else(|error| panic!("start {command:?}: {error}"))
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn lean() -> String {
    std::env::var("LEAN").unwrap_or_else(|_| "lean".to_string())
}

fn run_lean(formal: &Path, file: &str) -> Output {
    run(Command::new(lean()).arg(file).current_dir(formal))
}

#[test]
fn lean_accepts_the_solver_choice_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    let formal = repo().join("formal");
    let version = text(&run(Command::new(lean())
        .arg("--version")
        .current_dir(&formal)));
    assert!(version.contains("version 4.34.1,"), "{version}");
    let good = run_lean(&formal, "SolverChoice.lean");
    assert!(good.status.success(), "{}", text(&good));
    for name in LEAN_BROKEN {
        let file = format!("broken/{name}.lean");
        let broken = run_lean(&formal, &file);
        let output = text(&broken);
        assert!(!broken.status.success(), "{file} was accepted:\n{output}");
        assert!(
            output.contains("is false"),
            "{file} failed for another reason:\n{output}"
        );
    }
}

fn scratch(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(label);
    fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn run_checker(config: &str, label: &str) -> Output {
    run_model("Schedule.tla", config, label)
}

fn run_model(model: &str, config: &str, label: &str) -> Output {
    let root = repo();
    let jar = std::env::var("FORMAL_CHECKER_JAR").unwrap_or_else(|_| "tla2tools.jar".to_string());
    let jar = root.join(jar);
    assert!(
        jar.is_file(),
        "no Temporal Logic of Actions checker at {}",
        jar.display()
    );
    let metadir = scratch(label);
    run(Command::new("java")
        .arg("-cp")
        .arg(&jar)
        .args([
            "tlc2.TLC",
            "-workers",
            "1",
            "-nowarning",
            "-noGenerateSpecTE",
            "-metadir",
        ])
        .arg(&metadir)
        .args([
            "-config",
            &format!("formal/{config}"),
            &format!("formal/{model}"),
        ])
        .current_dir(&root))
}

#[test]
fn checker_accepts_the_schedule_model() {
    if !formal_requested() {
        return;
    }
    let output = run_checker("Schedule.cfg", "schedule-good");
    let report = text(&output);
    assert!(output.status.success(), "{report}");
    assert!(
        report.contains("Model checking completed. No error has been found."),
        "{report}"
    );
}

#[test]
fn checker_rejects_each_broken_schedule_config() {
    if !formal_requested() {
        return;
    }
    for (config, invariant) in CHECKER_BROKEN {
        let output = run_checker(config, config);
        let report = text(&output);
        assert!(!output.status.success(), "{config} was accepted:\n{report}");
        assert!(
            reports_invariant_violation(&report, invariant),
            "{config}:\n{report}"
        );
    }
}

fn lean_theorems(model: &str) -> Vec<String> {
    model
        .lines()
        .filter_map(|line| line.strip_prefix("theorem "))
        .map(|rest| rest.split([' ', ':']).next().unwrap_or(rest).to_string())
        .collect()
}

fn assert_broken_lean_variants(model_file: &str, names: &[&str]) {
    let formal = repo().join("formal");
    let model = read(&formal.join(model_file));
    let theorems = lean_theorems(&model);
    let expected: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    assert_eq!(theorems, expected, "{model_file}");
    for name in names {
        let broken = read(&formal.join("broken").join(format!("{name}.lean")));
        assert!(broken.contains(&format!("theorem {name}")), "{name}");
        assert_ne!(&broken, &model, "{name} repeats {model_file}");
    }
}

fn assert_lean_model(model_file: &str, names: &[&str]) {
    let formal = repo().join("formal");
    let good = run_lean(&formal, model_file);
    assert!(good.status.success(), "{}", text(&good));
    assert_broken_lean_rejected(&formal, names);
}

/// Build a Lake library that imports its `ComparatorChallenges` model.
/// Lake builds share `formal/.lake`, so they run one at a time.
fn lake_build(formal: &Path, library: &str) -> Output {
    static LAKE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = LAKE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let lake = std::env::var("LAKE").unwrap_or_else(|_| "lake".to_string());
    run(Command::new(lake)
        .args(["build", library])
        .current_dir(formal))
}

fn assert_lake_model(library: &str, names: &[&str]) {
    let formal = repo().join("formal");
    let good = lake_build(&formal, library);
    assert!(good.status.success(), "{}", text(&good));
    assert_broken_lean_rejected(&formal, names);
}

fn assert_broken_lean_rejected(formal: &Path, names: &[&str]) {
    for name in names {
        let file = format!("broken/{name}.lean");
        let broken = run_lean(formal, &file);
        let output = text(&broken);
        assert!(!broken.status.success(), "{file} was accepted:\n{output}");
        assert!(
            output.contains("is false"),
            "{file} failed for another reason:\n{output}"
        );
    }
}

fn assert_model(model: &str, config: &str, label: &str) {
    let output = run_model(model, config, label);
    let report = text(&output);
    assert!(output.status.success(), "{report}");
    assert!(
        report.contains("Model checking completed. No error has been found."),
        "{report}"
    );
}

/// The Temporal Logic of Actions checker names a later-state violation and an
/// initial-state violation differently.
fn reports_invariant_violation(report: &str, invariant: &str) -> bool {
    report.contains(&format!("Invariant {invariant} is violated."))
        || report.contains(&format!(
            "Invariant {invariant} is violated by the initial state"
        ))
}

fn assert_broken_configs(model: &str, pairs: &[(&str, &str)]) {
    for (config, invariant) in pairs {
        let output = run_model(model, config, config);
        let report = text(&output);
        assert!(!output.status.success(), "{config} was accepted:\n{report}");
        assert!(
            reports_invariant_violation(&report, invariant),
            "{config}:\n{report}"
        );
    }
}

#[test]
fn every_depwalk_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("DepWalk.lean", &DEPWALK_LEAN_BROKEN);
}

#[test]
fn depwalk_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("DepWalk.tla"));
    let good = read(&formal.join("DepWalk.cfg"));
    for invariant in [
        "UnknownDirDescended",
        "UnknownFileKept",
        "UnknownSymlinkSkipped",
        "UnknownOtherSkipped",
        "SymlinkNotFollowed",
        "KnownNoStat",
        "VisitBound",
    ] {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
    for (guard, value) in [
        ("StatUnknown", "TRUE"),
        ("FollowSymlink", "FALSE"),
        ("AdmitPast", "FALSE"),
        ("StatKnown", "FALSE"),
        ("SkipUnknownFile", "FALSE"),
        ("FollowUnknownSymlink", "FALSE"),
        ("KeepUnknownOther", "FALSE"),
    ] {
        assert!(
            good.contains(&format!("CONSTANT {guard} = {value}")),
            "{guard}"
        );
    }
    let pairs = [
        ("DepWalk-broken-unknown.cfg", "StatUnknown", "FALSE"),
        ("DepWalk-broken-file.cfg", "SkipUnknownFile", "TRUE"),
        (
            "DepWalk-broken-unknown-symlink.cfg",
            "FollowUnknownSymlink",
            "TRUE",
        ),
        ("DepWalk-broken-other.cfg", "KeepUnknownOther", "TRUE"),
        ("DepWalk-broken-symlink.cfg", "FollowSymlink", "TRUE"),
        ("DepWalk-broken-known.cfg", "StatKnown", "TRUE"),
        ("DepWalk-broken-bound.cfg", "AdmitPast", "TRUE"),
    ];
    for (config, guard, value) in pairs {
        let text = read(&formal.join(config));
        assert!(
            text.contains(&format!("CONSTANT {guard} = {value}")),
            "{config}"
        );
    }
    assert!(
        !formal.join("check.sh").exists(),
        "tests/formal_checks.rs is the one formal entry point"
    );
}

#[test]
fn lean_accepts_the_dependency_walk_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lean_model("DepWalk.lean", &DEPWALK_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_dependency_walk_model() {
    if !formal_requested() {
        return;
    }
    assert_model("DepWalk.tla", "DepWalk.cfg", "depwalk-good");
}

#[test]
fn checker_rejects_each_broken_dependency_walk_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("DepWalk.tla", &DEPWALK_CHECKER_BROKEN);
}

#[test]
fn every_filelist_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("FileList.lean", &FILELIST_LEAN_BROKEN);
}

#[test]
fn filelist_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("FileList.tla"));
    let good = read(&formal.join("FileList.cfg"));
    for invariant in [
        "UnknownDirDescended",
        "UnknownFileRecorded",
        "UnknownSymlinkDirInside",
        "UnknownOtherRecorded",
        "UnknownEscapingSymlinkSkipped",
        "KnownNeedsNoStat",
        "SymlinkDirInside",
        "EscapingSymlinkSkipped",
        "SymlinkFileInside",
    ] {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
    for guard in [
        "StatKnown",
        "RecordUnknownDir",
        "DescendUnknownFile",
        "SkipUnknownSymlink",
        "FollowOutside",
        "SkipInside",
        "DescendSymlinkFile",
        "SkipUnknownOther",
        "FollowUnknownOutside",
    ] {
        assert!(
            good.contains(&format!("CONSTANT {guard} = FALSE")),
            "{guard}"
        );
    }
    let pairs = [
        ("FileList-broken-unknown.cfg", "RecordUnknownDir"),
        ("FileList-broken-file.cfg", "DescendUnknownFile"),
        ("FileList-broken-symlink.cfg", "SkipUnknownSymlink"),
        ("FileList-broken-other.cfg", "SkipUnknownOther"),
        (
            "FileList-broken-unknown-outside.cfg",
            "FollowUnknownOutside",
        ),
        ("FileList-broken-stat.cfg", "StatKnown"),
        ("FileList-broken-inside.cfg", "SkipInside"),
        ("FileList-broken-outside.cfg", "FollowOutside"),
        ("FileList-broken-linkfile.cfg", "DescendSymlinkFile"),
    ];
    for (config, guard) in pairs {
        let text = read(&formal.join(config));
        assert!(
            text.contains(&format!("CONSTANT {guard} = TRUE")),
            "{config}"
        );
    }
}

#[test]
fn lean_accepts_the_file_list_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lean_model("FileList.lean", &FILELIST_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_file_list_model() {
    if !formal_requested() {
        return;
    }
    assert_model("FileList.tla", "FileList.cfg", "filelist-good");
}

#[test]
fn checker_rejects_each_broken_file_list_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("FileList.tla", &FILELIST_CHECKER_BROKEN);
}

#[test]
fn every_dirflush_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("DirFlush.lean", &DIRFLUSH_LEAN_BROKEN);
}

#[test]
fn dirflush_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("DirFlush.tla"));
    let good = read(&formal.join("DirFlush.cfg"));
    for invariant in [
        "DirectoryIsFlushed",
        "FifoFlushReturns",
        "RegularFlushIsRefused",
        "RegularLockIsTaken",
        "FifoLockReturns",
    ] {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
    for guard in [
        "DropNonblock",
        "DropDirectory",
        "FlushRegular",
        "BlockLock",
        "RefuseDir",
        "RefuseLock",
        "BlockFlush",
        "JoinLock",
    ] {
        assert!(
            good.contains(&format!("CONSTANT {guard} = FALSE")),
            "{guard}"
        );
    }
}

#[test]
fn lean_accepts_the_directory_flush_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lean_model("DirFlush.lean", &DIRFLUSH_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_directory_flush_model() {
    if !formal_requested() {
        return;
    }
    assert_model("DirFlush.tla", "DirFlush.cfg", "dirflush-good");
}

#[test]
fn checker_rejects_each_broken_directory_flush_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("DirFlush.tla", &DIRFLUSH_CHECKER_BROKEN);
}

#[test]
fn every_lock_reopen_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("LockReopen.lean", &LOCKREOPEN_LEAN_BROKEN);
}

#[test]
fn lock_reopen_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("LockReopen.tla"));
    let good = read(&formal.join("LockReopen.cfg"));
    for invariant in [
        "FifoIsRefused",
        "RegularIsTaken",
        "AbsentUsesRequestedMode",
        "RecordFollowsClassify",
    ] {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
    for guard in [
        "ProcOnly",
        "ReopenByPath",
        "PrivateMode",
        "JoinFifo",
        "SkipRecordClassify",
    ] {
        assert!(
            good.contains(&format!("CONSTANT {guard} = FALSE")),
            "{guard}"
        );
    }
}

#[test]
fn lean_accepts_the_lock_reopen_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lake_model("LockReopen", &LOCKREOPEN_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_lock_reopen_model() {
    if !formal_requested() {
        return;
    }
    assert_model("LockReopen.tla", "LockReopen.cfg", "lockreopen-good");
}

#[test]
fn checker_rejects_each_broken_lock_reopen_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("LockReopen.tla", &LOCKREOPEN_CHECKER_BROKEN);
}

#[test]
fn every_retry_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("ScheduleRetry.lean", &RETRY_LEAN_BROKEN);
}

#[test]
fn retry_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("ScheduleRetry.tla"));
    let good = read(&formal.join("ScheduleRetry.cfg"));
    assert!(
        model.contains(r#"after' = IF t \in Tasks THEN state'[t] ELSE "unknown""#),
        "after'"
    );
    assert!(
        model.contains(r#"afterCount' = IF t \in Tasks THEN retries'[t] ELSE 0"#),
        "afterCount'"
    );
    assert!(!model.contains(r#"after' = "open""#), "after'");
    assert!(!model.contains("after' = Seen(t)"), "after'");
    for (_, invariant) in RETRY_CHECKER_BROKEN {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
    let pairs = [
        ("ScheduleRetry-broken-failed.cfg", "RefuseFailed"),
        ("ScheduleRetry-broken-done.cfg", "RetryDone"),
        ("ScheduleRetry-broken-held.cfg", "RetryHeld"),
        ("ScheduleRetry-broken-open.cfg", "RetryOpen"),
        ("ScheduleRetry-broken-unknown.cfg", "RetryUnknown"),
        ("ScheduleRetry-broken-count.cfg", "ForgetCount"),
        ("ScheduleRetry-broken-refused-count.cfg", "CountRefusal"),
        ("ScheduleRetry-broken-needs.cfg", "IgnoreNeeds"),
        ("ScheduleRetry-broken-mark-done.cfg", "MarkDone"),
        ("ScheduleRetry-broken-free-held.cfg", "FreeHeld"),
        ("ScheduleRetry-broken-partial.cfg", "CommitPartial"),
        ("ScheduleRetry-broken-write.cfg", "WriteOnRefuse"),
        ("ScheduleRetry-broken-same-call.cfg", "DropSameCall"),
    ];
    for (config, guard) in pairs {
        assert!(
            good.contains(&format!("CONSTANT {guard} = FALSE")),
            "{guard}"
        );
        let text = read(&formal.join(config));
        assert!(
            text.contains(&format!("CONSTANT {guard} = TRUE")),
            "{config}"
        );
    }
}

#[test]
fn lean_accepts_the_retry_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lake_model("ScheduleRetry", &RETRY_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_retry_model() {
    if !formal_requested() {
        return;
    }
    assert_model("ScheduleRetry.tla", "ScheduleRetry.cfg", "retry-good");
}

#[test]
fn checker_rejects_each_broken_retry_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("ScheduleRetry.tla", &RETRY_CHECKER_BROKEN);
}

#[test]
fn every_fuzz_inputs_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("FuzzInputs.lean", &FUZZ_LEAN_BROKEN);
}

#[test]
fn fuzz_inputs_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("FuzzInputs.tla"));
    let good = read(&formal.join("FuzzInputs.cfg"));
    for (_, invariant) in FUZZ_CHECKER_BROKEN {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
}

#[test]
fn lean_accepts_the_fuzz_inputs_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lake_model("FuzzInputs", &FUZZ_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_fuzz_inputs_model() {
    if !formal_requested() {
        return;
    }
    assert_model("FuzzInputs.tla", "FuzzInputs.cfg", "fuzz-inputs-good");
}

#[test]
fn checker_rejects_each_broken_fuzz_inputs_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("FuzzInputs.tla", &FUZZ_CHECKER_BROKEN);
}

const OPEN_SERIES_CHECKER_BROKEN: [(&str, &str); 3] = [
    ("OpenSeries-broken-type.cfg", "TypeOK"),
    ("OpenSeries-broken-earlier.cfg", "OpenSeriesBelowEarlier"),
    ("OpenSeries-broken-inside.cfg", "OpenSeriesKeepsInside"),
];

#[test]
fn open_series_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("OpenSeries.tla"));
    let good = read(&formal.join("OpenSeries.cfg"));
    for (_, invariant) in OPEN_SERIES_CHECKER_BROKEN {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
}

#[test]
fn checker_accepts_the_open_series_model() {
    if !formal_requested() {
        return;
    }
    assert_model("OpenSeries.tla", "OpenSeries.cfg", "open-series-good");
}

#[test]
fn checker_rejects_each_broken_open_series_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("OpenSeries.tla", &OPEN_SERIES_CHECKER_BROKEN);
}

const PATCH_STRIP_CHECKER_BROKEN: [(&str, &str); 4] = [
    ("PatchStrip-broken-type.cfg", "TypeOK"),
    ("PatchStrip-broken-dot.cfg", "DotCountsAsStrip"),
    ("PatchStrip-broken-resolve.cfg", "DotResolvesHere"),
    ("PatchStrip-broken-climb.cfg", "ClimbRefused"),
];

#[test]
fn patch_strip_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("PatchStrip.tla"));
    let good = read(&formal.join("PatchStrip.cfg"));
    for (_, invariant) in PATCH_STRIP_CHECKER_BROKEN {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
    }
}

#[test]
fn checker_accepts_the_patch_strip_model() {
    if !formal_requested() {
        return;
    }
    assert_model("PatchStrip.tla", "PatchStrip.cfg", "patch-strip-good");
}

#[test]
fn checker_rejects_each_broken_patch_strip_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("PatchStrip.tla", &PATCH_STRIP_CHECKER_BROKEN);
}

const PROGRESS_LEAN_BROKEN: [&str; 6] = [
    "each_task_has_one_status",
    "counts_sum_to_the_total",
    "blocked_is_the_closure_of_failed",
    "ready_matches_next",
    "overlapping_maps_take_one_status",
    "another_plan_is_refused",
];

const PROGRESS_CHECKER_BROKEN: [(&str, &str); 7] = [
    ("StackProgress-broken-type.cfg", "TypeOK"),
    ("StackProgress-broken-one.cfg", "OneStatusEach"),
    ("StackProgress-broken-sum.cfg", "CountsSumToTotal"),
    ("StackProgress-broken-closure.cfg", "BlockedIsClosure"),
    ("StackProgress-broken-ready.cfg", "ReadyMatchesNext"),
    ("StackProgress-broken-plan.cfg", "OtherPlanRefused"),
    ("StackProgress-broken-write.cfg", "WritesNothing"),
];

#[test]
fn every_progress_theorem_has_a_broken_variant() {
    assert_broken_lean_variants("StackProgress.lean", &PROGRESS_LEAN_BROKEN);
}

#[test]
fn progress_model_keeps_its_invariants() {
    let formal = repo().join("formal");
    let model = read(&formal.join("StackProgress.tla"));
    let good = read(&formal.join("StackProgress.cfg"));
    for (config, invariant) in PROGRESS_CHECKER_BROKEN {
        assert!(model.contains(&format!("{invariant} ==")), "{invariant}");
        assert!(
            good.contains(&format!("INVARIANT {invariant}")),
            "{invariant}"
        );
        let broken = read(&formal.join(config));
        assert!(broken.contains("INVARIANT TypeOK"), "{config}");
        assert!(
            broken.contains(&format!("INVARIANT {invariant}")),
            "{config}"
        );
    }
}

#[test]
fn lean_accepts_the_progress_and_rejects_each_broken_variant() {
    if !formal_requested() {
        return;
    }
    assert_lake_model("StackProgress", &PROGRESS_LEAN_BROKEN);
}

#[test]
fn checker_accepts_the_progress_model() {
    if !formal_requested() {
        return;
    }
    assert_model("StackProgress.tla", "StackProgress.cfg", "progress-good");
}

#[test]
fn checker_rejects_each_broken_progress_config() {
    if !formal_requested() {
        return;
    }
    assert_broken_configs("StackProgress.tla", &PROGRESS_CHECKER_BROKEN);
}
