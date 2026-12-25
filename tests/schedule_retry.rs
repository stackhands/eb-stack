//! `stack next --retry` on the command line.
//! `stack fill --help` names `--retry`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
}

fn plan() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "schedule-retry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("plan directory");
    let schedule = r#"{
  "schema_version": 1,
  "tasks": [
    {
      "id": "L1",
      "kind": "line",
      "module": "A/1",
      "text": "A-1.eb",
      "modules": ["A/1"],
      "weight": 2,
      "inodes": 10,
      "needs": []
    },
    {
      "id": "L2",
      "kind": "line",
      "module": "B/1",
      "text": "B-1.eb",
      "modules": ["B/1"],
      "weight": 1,
      "inodes": 10,
      "needs": ["L1"]
    }
  ]
}
"#;
    fs::write(dir.join("schedule.json"), schedule).expect("schedule.json");
    dir
}

fn output(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut command = bin();
    command
        .args(["stack", "next", "--plan-dir"])
        .arg(dir)
        .args([
            "--worker",
            "w1",
            "--workers",
            "1",
            "--now",
            "2026-01-01T00:00:00Z",
        ])
        .args(extra);
    command.output().expect("stack next")
}

fn fill(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut command = bin();
    command
        .args(["stack", "fill", "--plan-dir"])
        .arg(dir)
        .args([
            "--worker",
            "n1",
            "--cores",
            "1",
            "--now",
            "2026-01-01T00:00:00Z",
        ])
        .args(extra);
    command.output().expect("stack fill")
}

fn help(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(args)
        .arg("--help")
        .output()
        .expect("run eb-stack");
    assert!(output.status.success(), "{args:?} help failed");
    String::from_utf8(output.stdout).expect("help is utf-8")
}

#[test]
fn stack_next_help_names_retry() {
    let text = help(&["stack", "next"]);
    assert!(
        text.contains("--retry"),
        "stack next --help does not name --retry:\n{text}"
    );
    assert!(
        text.contains("failed task to return to the ready set"),
        "{text}"
    );
}

#[test]
fn stack_fill_help_names_retry() {
    let text = help(&["stack", "fill"]);
    assert!(
        text.contains("--retry"),
        "stack fill --help does not name --retry:\n{text}"
    );
    assert!(
        text.contains("failed task to return to the ready set"),
        "{text}"
    );
}

#[test]
fn retry_returns_a_failed_task_and_refuses_the_other_cases() {
    let dir = plan();
    let started = output(&dir, &[]);
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    assert_eq!(
        String::from_utf8(started.stdout).expect("utf8").trim(),
        "L1\tA-1.eb"
    );

    let held = fs::read(dir.join("schedule-state.json")).expect("state");
    let running = output(&dir, &["--retry", "L1"]);
    assert_eq!(
        running.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&running.stderr)
    );
    let running_err = String::from_utf8_lossy(&running.stderr);
    assert!(
        running_err.contains("held by w1, not failed"),
        "{running_err}"
    );
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        held
    );

    let unknown = output(&dir, &["--retry", "missing"]);
    assert_eq!(unknown.status.code(), Some(1));
    let unknown_err = String::from_utf8_lossy(&unknown.stderr);
    assert!(unknown_err.contains("not in the plan"), "{unknown_err}");
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        held
    );

    let failed = output(&dir, &["--failed", "L1"]);
    assert_eq!(
        failed.status.code(),
        Some(77),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let failed_err = String::from_utf8_lossy(&failed.stderr);
    assert!(failed_err.contains("status=stuck"), "{failed_err}");

    let bytes = fs::read(dir.join("schedule-state.json")).expect("state");
    let waiting = output(&dir, &["--retry", "L2"]);
    assert_eq!(waiting.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&waiting.stderr).contains("is not failed"));
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        bytes
    );

    let retried = output(&dir, &["--retry", "L1", "--stop"]);
    assert!(
        retried.status.success(),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    let summary = String::from_utf8_lossy(&retried.stderr);
    assert!(summary.contains("status=stopped"), "{summary}");
    assert!(summary.contains("failed=0"), "{summary}");
    let state = fs::read_to_string(dir.join("schedule-state.json")).expect("state");
    let value: serde_json::Value = serde_json::from_str(&state).expect("json");
    assert!(value["failed"].get("L1").is_none(), "{state}");
    assert_eq!(value["retries"]["L1"], 1, "{state}");
    assert!(value["done"].get("L1").is_none(), "{state}");
    assert!(value["running"].get("L1").is_none(), "{state}");

    let again = output(&dir, &[]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert_eq!(
        String::from_utf8(again.stdout).expect("utf8").trim(),
        "L1\tA-1.eb"
    );

    let built = output(&dir, &["--done", "L1", "--seconds", "4"]);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    assert_eq!(
        String::from_utf8(built.stdout).expect("utf8").trim(),
        "L2\tB-1.eb"
    );
    let done_bytes = fs::read(dir.join("schedule-state.json")).expect("state");
    let refuse_done = output(&dir, &["--retry", "L1"]);
    assert_eq!(refuse_done.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refuse_done.stderr).contains("done, not failed"));
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        done_bytes
    );
    let done: serde_json::Value = serde_json::from_slice(&done_bytes).expect("json");
    assert_eq!(done["done"]["L1"]["seconds"], 4);
}

#[test]
fn fill_returns_a_failed_task_and_refuses_the_other_cases() {
    let dir = plan();
    let started = fill(&dir, &[]);
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    assert_eq!(
        String::from_utf8(started.stdout).expect("utf8").trim(),
        "L1\t1\t3072\tA-1.eb"
    );

    let held = fs::read(dir.join("schedule-state.json")).expect("state");
    let running = fill(&dir, &["--retry", "L1"]);
    assert_eq!(
        running.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&running.stderr)
    );
    let running_err = String::from_utf8_lossy(&running.stderr);
    assert!(
        running_err.contains("held by n1, not failed"),
        "{running_err}"
    );
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        held
    );

    let unknown = fill(&dir, &["--retry", "missing"]);
    assert_eq!(unknown.status.code(), Some(1));
    let unknown_err = String::from_utf8_lossy(&unknown.stderr);
    assert!(unknown_err.contains("not in the plan"), "{unknown_err}");
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        held
    );

    let failed = fill(&dir, &["--failed", "L1"]);
    assert_eq!(
        failed.status.code(),
        Some(77),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let failed_err = String::from_utf8_lossy(&failed.stderr);
    assert!(failed_err.contains("status=stuck"), "{failed_err}");

    let bytes = fs::read(dir.join("schedule-state.json")).expect("state");
    let waiting = fill(&dir, &["--retry", "L2"]);
    assert_eq!(waiting.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&waiting.stderr).contains("is not failed"));
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        bytes
    );

    let retried = fill(&dir, &["--retry", "L1", "--stop"]);
    assert!(
        retried.status.success(),
        "{}",
        String::from_utf8_lossy(&retried.stderr)
    );
    let summary = String::from_utf8_lossy(&retried.stderr);
    assert!(summary.contains("status=stopped"), "{summary}");
    assert!(summary.contains("failed=0"), "{summary}");
    let state = fs::read_to_string(dir.join("schedule-state.json")).expect("state");
    let value: serde_json::Value = serde_json::from_str(&state).expect("json");
    assert!(value["failed"].get("L1").is_none(), "{state}");
    assert_eq!(value["retries"]["L1"], 1, "{state}");
    assert!(value["done"].get("L1").is_none(), "{state}");
    assert!(value["running"].get("L1").is_none(), "{state}");

    let again = fill(&dir, &[]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert_eq!(
        String::from_utf8(again.stdout).expect("utf8").trim(),
        "L1\t1\t3072\tA-1.eb"
    );

    let built = fill(&dir, &["--done", "L1=4"]);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    assert_eq!(
        String::from_utf8(built.stdout).expect("utf8").trim(),
        "L2\t1\t3072\tB-1.eb"
    );
    let done_bytes = fs::read(dir.join("schedule-state.json")).expect("state");
    let refuse_done = fill(&dir, &["--retry", "L1"]);
    assert_eq!(refuse_done.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refuse_done.stderr).contains("done, not failed"));
    assert_eq!(
        fs::read(dir.join("schedule-state.json")).expect("state"),
        done_bytes
    );
    let done: serde_json::Value = serde_json::from_slice(&done_bytes).expect("json");
    assert_eq!(done["done"]["L1"]["seconds"], 4);
    let held_by = serde_json::from_slice::<serde_json::Value>(&held).expect("json");
    assert_eq!(held_by["running"]["L1"]["worker"], "n1");
}
