//! Comparator checks of the Lean 4 challenges in `formal/ComparatorChallenges/`.
//!
//! `EB_STACK_COMPARATOR_MODE` selects the check. `comparator` requires the
//! Comparator binary named by `COMPARATOR`, or `comparator` on `PATH`.
//! `fallback` exports both statements with `formal/ExportStatement.lean` and
//! compares them. `auto`, the default, uses Comparator when it is installed.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CONFIGS: [&str; 11] = [
    "ComparatorChallenges/Scratch.json",
    "ComparatorChallenges/FuzzStep.json",
    "ComparatorChallenges/Codecs.json",
    "ComparatorChallenges/Paths.json",
    "ComparatorChallenges/ScheduleRetry.json",
    "ComparatorChallenges/LockReopen.json",
    "ComparatorChallenges/StackProgress.json",
    "ComparatorChallenges/DepWalk.json",
    "ComparatorChallenges/FileList.json",
    "ComparatorChallenges/DirFlush.json",
    "ComparatorChallenges/SolverChoice.json",
];

const SOLUTIONS: [&str; 8] = [
    "FuzzInputs",
    "ScheduleRetry",
    "LockReopen",
    "StackProgress",
    "DepWalk",
    "FileList",
    "DirFlush",
    "SolverChoice",
];

const PERMITTED: [&str; 3] = ["propext", "Quot.sound", "Classical.choice"];

#[derive(Debug, Deserialize)]
struct Config {
    challenge_module: String,
    solution_module: String,
    theorem_names: Vec<String>,
    permitted_axioms: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    Comparator,
    Fallback,
}

fn formal() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("formal")
}

fn read_config(path: &str) -> Config {
    let text = fs::read_to_string(formal().join(path))
        .unwrap_or_else(|error| panic!("read {path}: {error}"));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("parse {path}: {error}"))
}

fn mode() -> Mode {
    match std::env::var("EB_STACK_COMPARATOR_MODE").as_deref() {
        Ok("comparator") => Mode::Comparator,
        Ok("fallback") => Mode::Fallback,
        Ok("auto") | Err(_) => Mode::Auto,
        Ok(other) => panic!("EB_STACK_COMPARATOR_MODE {other} is not auto, comparator or fallback"),
    }
}

fn formal_requested() -> bool {
    match std::env::var("EB_STACK_FORMAL") {
        Ok(value) => value == "1",
        Err(_) => {
            eprintln!("EB_STACK_FORMAL is unset; the Comparator checks did not run");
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

fn checked(command: &mut Command) -> String {
    let output = run(command);
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}",
        text(&output)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn lake() -> String {
    std::env::var("LAKE").unwrap_or_else(|_| "lake".to_string())
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn find_program(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return is_executable(&path).then_some(path);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

/// The lines of an export that state the theorem, without its axiom lines.
fn statement_lines(export: &str) -> Vec<&str> {
    export
        .lines()
        .filter(|line| !line.starts_with("axiom "))
        .collect()
}

/// The axioms an export records.
fn exported_axioms(export: &str) -> Vec<&str> {
    export
        .lines()
        .filter_map(|line| line.strip_prefix("axiom "))
        .collect()
}

fn export_module(module: &str, theorems: &[String]) -> String {
    checked(
        Command::new(lake())
            .args(["env", "lean", "--run", "ExportStatement.lean", module])
            .args(theorems)
            .current_dir(formal()),
    )
}

fn check_axioms(config: &Config, export: &str) {
    let theorems = export
        .lines()
        .filter(|line| line.starts_with("theorem "))
        .count();
    assert_eq!(
        theorems,
        config.theorem_names.len(),
        "{} exported {theorems} theorems",
        config.solution_module
    );
    for axiom in exported_axioms(export) {
        assert!(
            PERMITTED.contains(&axiom) && config.permitted_axioms.iter().any(|a| a == axiom),
            "{} uses the axiom {axiom}",
            config.solution_module
        );
    }
}

fn fallback(config: &Config, index: usize) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("comparator-fallback");
    fs::create_dir_all(&dir).expect("fallback directory");
    let challenge = export_module(&config.challenge_module, &config.theorem_names);
    let solution = export_module(&config.solution_module, &config.theorem_names);
    fs::write(dir.join(format!("{index}-challenge.txt")), &challenge).expect("challenge export");
    fs::write(dir.join(format!("{index}-solution.txt")), &solution).expect("solution export");
    assert_eq!(
        statement_lines(&challenge),
        statement_lines(&solution),
        "{} does not state the theorems of {}",
        config.solution_module,
        config.challenge_module
    );
    check_axioms(config, &solution);
    eprintln!(
        "comparator-check: fallback accepted {} against {}",
        config.solution_module, config.challenge_module
    );
}

fn comparator(binary: &Path, path: &str) {
    let output = checked(
        Command::new(lake())
            .args(["env"])
            .arg(binary)
            .arg(path)
            .current_dir(formal()),
    );
    eprint!("{output}");
    eprintln!("comparator-check: Comparator accepted {path}");
}

#[test]
fn every_challenge_permits_only_the_standard_axioms() {
    let mut challenged: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for path in CONFIGS {
        let config = read_config(path);
        assert!(
            SOLUTIONS.contains(&config.solution_module.as_str()),
            "{path}"
        );
        for axiom in &config.permitted_axioms {
            assert!(
                PERMITTED.contains(&axiom.as_str()),
                "{path} permits {axiom}"
            );
        }
        let module = config.challenge_module.replace('.', "/") + ".lean";
        let challenge = fs::read_to_string(formal().join(&module)).expect("challenge module");
        for name in &config.theorem_names {
            assert!(
                challenge.contains(&format!("theorem {name} ")),
                "{module} has no {name}"
            );
        }
        challenged
            .entry(config.solution_module)
            .or_default()
            .extend(config.theorem_names);
    }
    for module in SOLUTIONS {
        let solution = fs::read_to_string(formal().join(format!("{module}.lean")))
            .unwrap_or_else(|error| panic!("read {module}.lean: {error}"));
        let mut proved: Vec<String> = solution
            .lines()
            .filter_map(|line| line.strip_prefix("theorem "))
            .map(|rest| rest.split([' ', ':']).next().unwrap_or(rest).to_string())
            .collect();
        proved.sort();
        let mut named = challenged.remove(module).unwrap_or_default();
        named.sort();
        assert_eq!(named, proved, "every {module} theorem is challenged once");
    }
}

#[test]
fn statement_lines_drop_the_axiom_lines() {
    let export = "theorem t\ntype x\naxiom propext\nend\n";
    assert_eq!(statement_lines(export), ["theorem t", "type x", "end"]);
    assert_eq!(exported_axioms(export), ["propext"]);
}

#[test]
fn comparator_checks_every_challenge() {
    if !formal_requested() {
        return;
    }
    let mode = mode();
    let named = std::env::var("COMPARATOR").unwrap_or_else(|_| "comparator".to_string());
    let binary = if mode == Mode::Fallback {
        None
    } else {
        find_program(&named)
    };
    if mode == Mode::Comparator {
        assert!(binary.is_some(), "{named} is absent from PATH");
    }
    checked(
        Command::new(lake())
            .arg("build")
            .args(SOLUTIONS)
            .arg("ComparatorChallenges")
            .current_dir(formal()),
    );
    for (index, path) in CONFIGS.iter().enumerate() {
        let config = read_config(path);
        match &binary {
            Some(binary) => comparator(binary, path),
            None => fallback(&config, index),
        }
    }
}
