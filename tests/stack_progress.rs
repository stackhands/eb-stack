//! `stack progress` on the command line and over MCP.

use eb_stack::schedule::{
    Ended, Held, Limits, Next, Progress, ProgressStatus, RunState, Task, TaskGraph, TaskKind,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/stack_progress_fixtures")
}

fn copy_of_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("plan directory");
    for name in ["schedule.json", "schedule-state.json"] {
        fs::copy(fixture().join(name), dir.path().join(name)).expect("copy fixture");
    }
    dir
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .expect("plan directory")
        .map(|entry| {
            let entry = entry.expect("entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).expect("file"),
            )
        })
        .collect()
}

fn progress(dir: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["stack", "progress", "--plan-dir"])
        .arg(dir)
        .args(extra)
        .output()
        .expect("stack progress")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf-8 stderr")
}

fn mcp(dir: &Path, arguments: Value) -> Value {
    let scope = eb_stack::mcp::ServerScope {
        workspace: Some(dir.to_path_buf()),
        read_roots: Vec::new(),
        target_configs: Vec::new(),
    };
    mcp_scoped(&scope, arguments)
}

#[cfg(unix)]
fn refusal(response: &Value) -> String {
    assert_eq!(response["result"]["isError"], true, "{response}");
    response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text")
        .to_string()
}

fn mcp_scoped(scope: &eb_stack::mcp::ServerScope, arguments: Value) -> Value {
    eb_stack::mcp::handle_message_scoped(
        scope,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "eb_stack_progress", "arguments": arguments}
        }),
    )
    .expect("tool response")
}

const LINES: &str = "M:zlib/1.3.1\tdone\tnode1\t0\t120\n\
L1\trunning\tnode1\t0\t-\n\
L2\tfailed\tnode2\t1\t-\n\
L3\twaiting\t-\t0\t-\n\
L4\tblocked\t-\t0\t-\n\
L5\tblocked\t-\t0\t-\n\
L6\tready\t-\t0\t-\n";

const SUMMARY: &str = "tasks=7 done=1 running=1 failed=1 ready=1 waiting=1 blocked=2\n";

#[test]
fn stack_progress_prints_one_line_per_task_and_writes_nothing() {
    let dir = copy_of_fixture();
    let before = files(dir.path());
    let output = progress(dir.path(), &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stdout(&output), LINES);
    assert_eq!(stderr(&output), SUMMARY);
    assert_eq!(files(dir.path()), before);
}

#[test]
fn stack_progress_json_carries_the_counts_and_the_tasks() {
    let dir = copy_of_fixture();
    let output = progress(dir.path(), &["--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let report: Progress = serde_json::from_str(&stdout(&output)).expect("progress JSON");
    assert_eq!(report.total, 7);
    assert_eq!(report.counts.total(), 7);
    assert_eq!(report.counts.blocked, 2);
    assert_eq!(report.tasks[0].status, ProgressStatus::Done);
    assert_eq!(report.tasks[0].seconds, Some(120));
    assert_eq!(report.tasks[2].retries, 1);
    assert_eq!(report.tasks[6].status, ProgressStatus::Ready);
    assert_eq!(stderr(&output), SUMMARY);
}

#[test]
fn a_plan_without_a_state_file_has_not_started() {
    let dir = tempfile::tempdir().expect("plan directory");
    fs::copy(
        fixture().join("schedule.json"),
        dir.path().join("schedule.json"),
    )
    .expect("copy");
    let before = files(dir.path());
    let output = progress(dir.path(), &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "tasks=7 done=0 running=0 failed=0 ready=1 waiting=6 blocked=0\n"
    );
    assert_eq!(files(dir.path()), before);
}

#[test]
fn a_state_of_another_plan_is_refused() {
    let dir = copy_of_fixture();
    let path = dir.path().join("schedule-state.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&path).expect("state")).expect("JSON");
    state["graph_sha256"] = json!("0".repeat(64));
    fs::write(&path, state.to_string()).expect("write state");
    let before = files(dir.path());
    let output = progress(dir.path(), &[]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("the plan changed"),
        "{}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "");
    assert_eq!(files(dir.path()), before);
    let response = mcp(dir.path(), json!({"plan_dir": dir.path()}));
    assert_eq!(response["result"]["isError"], true, "{response}");
}

#[test]
fn stack_progress_needs_a_plan_dir() {
    let output = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["stack", "progress"])
        .output()
        .expect("stack progress");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_missing_schedule_is_status_1() {
    let dir = tempfile::tempdir().expect("plan directory");
    let output = progress(dir.path(), &[]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("schedule.json"),
        "{}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "");
}

/// `plan_dir` is a read. A path outside the workspace and the read roots is
/// refused before the plan is opened, and a read root is reported.
#[cfg(unix)]
#[test]
fn eb_stack_progress_stays_inside_the_workspace_and_the_read_roots() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let read_root = temp.path().join("read-root");
    let outside = temp.path().join("outside");
    for dir in [&workspace, &read_root, &outside] {
        fs::create_dir_all(dir).expect("dir");
    }
    for name in ["schedule.json", "schedule-state.json"] {
        fs::copy(fixture().join(name), read_root.join(name)).expect("copy");
        fs::copy(fixture().join(name), outside.join(name)).expect("copy");
    }
    fs::write(outside.join("marker.txt"), "progress-confinement-secret").expect("marker");
    std::os::unix::fs::symlink(&outside, workspace.join("link")).expect("symlink");
    let scope = eb_stack::mcp::ServerScope {
        workspace: Some(workspace.clone()),
        read_roots: vec![read_root.clone()],
        target_configs: Vec::new(),
    };
    let outside_before = files(&outside);
    let read_before = files(&read_root);

    let text = refusal(&mcp_scoped(&scope, json!({"plan_dir": &outside})));
    assert!(
        text.starts_with(
            "argument plan_dir: path is outside the workspace root and the read roots"
        ),
        "{text}"
    );
    assert!(!text.contains("progress-confinement-secret"), "{text}");
    assert!(!text.contains("zlib"), "{text}");

    let linked = refusal(&mcp_scoped(
        &scope,
        json!({"plan_dir": workspace.join("link")}),
    ));
    assert!(linked.starts_with("argument plan_dir: "), "{linked}");
    assert!(!linked.contains("progress-confinement-secret"), "{linked}");

    let allowed = mcp_scoped(&scope, json!({"plan_dir": &read_root}));
    assert_eq!(allowed["result"]["isError"], false, "{allowed}");
    assert_eq!(allowed["result"]["structuredContent"]["total"], 7);
    assert_eq!(files(&outside), outside_before);
    assert_eq!(files(&read_root), read_before);
}

#[test]
fn eb_stack_progress_matches_the_command() {
    let dir = copy_of_fixture();
    let before = files(dir.path());
    let response = mcp(dir.path(), json!({"plan_dir": dir.path()}));
    assert_eq!(response["result"]["isError"], false, "{response}");
    let body = &response["result"]["structuredContent"];
    let lines: Vec<&str> = body["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(lines.join("\n") + "\n", LINES);
    assert_eq!(body["text"], SUMMARY.trim_end());
    assert_eq!(body["total"], 7);
    assert_eq!(body["counts"]["ready"], 1);
    let cli = stdout(&progress(dir.path(), &["--json"]));
    let response = mcp(dir.path(), json!({"plan_dir": dir.path(), "json": true}));
    assert_eq!(
        response["result"]["structuredContent"]["text"],
        cli.trim_end()
    );
    assert_eq!(files(dir.path()), before);
}

fn task(id: &str, needs: &[&str], exclusive: bool) -> Task {
    Task {
        id: id.to_string(),
        kind: TaskKind::Line,
        line: None,
        module: id.to_string(),
        text: format!("{id}.eb"),
        modules: vec![id.to_string()],
        weight: 1,
        inodes: 1,
        needs: needs.iter().map(|need| (*need).to_string()).collect(),
        exclusive,
        cpu: false,
    }
}

fn ended(worker: &str) -> Ended {
    Ended {
        worker: worker.to_string(),
        seconds: None,
    }
}

fn held(worker: &str) -> Held {
    Held {
        worker: worker.to_string(),
        since: "2026-01-01T00:00:00Z".to_string(),
        ..Held::default()
    }
}

fn status_of(report: &Progress, id: &str) -> ProgressStatus {
    report
        .tasks
        .iter()
        .find(|task| task.id == id)
        .expect("task")
        .status
}

#[test]
fn blocked_follows_the_needs_through_every_level() {
    let graph = TaskGraph {
        tasks: vec![
            task("L4", &["L3"], false),
            task("L3", &["L2"], false),
            task("L2", &["L1"], false),
            task("L1", &[], false),
            task("L5", &[], false),
        ],
    };
    let mut state = RunState::default();
    state.failed.insert("L1".to_string(), ended("w1"));
    let report = state.progress(&graph).expect("progress");
    for id in ["L2", "L3", "L4"] {
        assert_eq!(status_of(&report, id), ProgressStatus::Blocked, "{id}");
    }
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Failed);
    assert_eq!(status_of(&report, "L5"), ProgressStatus::Ready);
    state.retry(&graph, "L1").expect("retry");
    let report = state.progress(&graph).expect("progress");
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Ready);
    assert_eq!(status_of(&report, "L4"), ProgressStatus::Waiting);
    assert_eq!(report.counts.blocked, 0);
}

#[test]
fn ready_matches_what_stack_next_hands_out() {
    let graph = TaskGraph {
        tasks: vec![
            task("L1", &[], false),
            task("L2", &["L1"], false),
            task("L3", &[], false),
            task("L4", &[], true),
        ],
    };
    let limits = Limits {
        workers: 8,
        inode_budget: None,
    };
    let mut states = vec![RunState::default()];
    let mut state = RunState::default();
    state.done.insert("L1".to_string(), ended("w1"));
    states.push(state.clone());
    state.running.insert("L3".to_string(), held("w2"));
    states.push(state.clone());
    let mut alone = RunState::default();
    alone.running.insert("L4".to_string(), held("w3"));
    states.push(alone);
    for state in states {
        let report = state.progress(&graph).expect("progress");
        let ready: Vec<String> = report
            .tasks
            .iter()
            .filter(|task| task.status == ProgressStatus::Ready)
            .map(|task| task.id.clone())
            .collect();
        let mut taken = state.clone();
        match taken.next(&graph, limits, "probe", "2026-01-01T00:00:00Z") {
            Ok(Next::Start { task, .. }) => {
                assert!(ready.contains(&graph.tasks[task].id), "{report:?}");
            }
            Ok(other) => assert!(ready.is_empty(), "{other:?} {report:?}"),
            Err(error) => panic!("{error}"),
        }
        for id in &ready {
            let mut only = state.clone();
            for other in ready.iter().filter(|other| *other != id) {
                only.running.insert(other.clone(), held("other"));
            }
            let again = only.progress(&graph).expect("progress");
            if status_of(&again, id) == ProgressStatus::Ready {
                match only.next(&graph, limits, "probe", "2026-01-01T00:00:00Z") {
                    Ok(Next::Start { task, .. }) => assert_eq!(&graph.tasks[task].id, id),
                    other => panic!("{id} was ready, and next gave {other:?}"),
                }
            }
        }
    }
}

#[test]
fn a_task_in_several_maps_has_one_status() {
    let graph = TaskGraph {
        tasks: vec![task("L1", &[], false), task("L2", &[], false)],
    };
    let mut state = RunState::default();
    state.done.insert(
        "L1".to_string(),
        Ended {
            worker: "done-worker".to_string(),
            seconds: Some(5),
        },
    );
    state.running.insert("L1".to_string(), held("run-worker"));
    state.failed.insert(
        "L1".to_string(),
        Ended {
            worker: "fail-worker".to_string(),
            seconds: Some(9),
        },
    );
    state.running.insert("L2".to_string(), held("run-worker"));
    state.failed.insert(
        "L2".to_string(),
        Ended {
            worker: "fail-worker".to_string(),
            seconds: Some(9),
        },
    );
    let report = state.progress(&graph).expect("progress");
    assert_eq!(report.tasks.len(), 2);
    assert_eq!(report.counts.total(), 2);
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Done);
    assert_eq!(report.tasks[0].worker.as_deref(), Some("done-worker"));
    assert_eq!(report.tasks[0].seconds, Some(5));
    assert_eq!(status_of(&report, "L2"), ProgressStatus::Running);
    assert_eq!(report.tasks[1].worker.as_deref(), Some("run-worker"));
    assert_eq!(report.tasks[1].seconds, None);

    let chain = TaskGraph {
        tasks: vec![
            task("A", &[], false),
            task("B", &["A"], false),
            task("C", &["B"], false),
        ],
    };
    let mut state = RunState::default();
    state.failed.insert("A".to_string(), ended("w"));
    state.done.insert("B".to_string(), ended("w"));
    let report = state.progress(&chain).expect("progress");
    assert_eq!(status_of(&report, "A"), ProgressStatus::Failed);
    assert_eq!(status_of(&report, "B"), ProgressStatus::Done);
    assert_eq!(status_of(&report, "C"), ProgressStatus::Ready);
    state.failed.insert("B".to_string(), ended("w"));
    let report = state.progress(&chain).expect("progress");
    assert_eq!(status_of(&report, "B"), ProgressStatus::Done);
    assert_eq!(status_of(&report, "C"), ProgressStatus::Blocked);
    state.done.remove("B");
    state.failed.remove("B");
    state.running.insert("B".to_string(), held("w"));
    let report = state.progress(&chain).expect("progress");
    assert_eq!(status_of(&report, "B"), ProgressStatus::Running);
    assert_eq!(status_of(&report, "C"), ProgressStatus::Blocked);
}

#[test]
fn an_exclusive_task_waits_until_the_plan_is_idle() {
    let graph = TaskGraph {
        tasks: vec![task("L1", &[], false), task("L2", &[], true)],
    };
    let limits = Limits {
        workers: 4,
        inode_budget: None,
    };
    let idle = RunState::default();
    let report = idle.progress(&graph).expect("progress");
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Ready);
    assert_eq!(status_of(&report, "L2"), ProgressStatus::Ready);
    let mut plain = RunState::default();
    plain.running.insert("L1".to_string(), held("w1"));
    let report = plain.progress(&graph).expect("progress");
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Running);
    assert_eq!(status_of(&report, "L2"), ProgressStatus::Waiting);
    let mut taken = plain.clone();
    assert!(matches!(
        taken
            .next(&graph, limits, "probe", "2026-01-01T00:00:00Z")
            .expect("next"),
        Next::Wait
    ));
    let mut exclusive = RunState::default();
    exclusive.running.insert("L2".to_string(), held("w2"));
    let report = exclusive.progress(&graph).expect("progress");
    assert_eq!(status_of(&report, "L2"), ProgressStatus::Running);
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Waiting);
    let mut taken = exclusive.clone();
    assert!(matches!(
        taken
            .next(&graph, limits, "probe", "2026-01-01T00:00:00Z")
            .expect("next"),
        Next::Wait
    ));
}

#[test]
fn blocked_follows_every_need_listed_ahead_of_that_need() {
    let graph = TaskGraph {
        tasks: vec![
            task("L4", &["L2", "L3"], false),
            task("L3", &["L1"], false),
            task("L2", &["L1"], false),
            task("L1", &[], false),
            task("L5", &["L1"], false),
            task("L6", &[], false),
        ],
    };
    let mut state = RunState::default();
    state.failed.insert("L1".to_string(), ended("w1"));
    state.done.insert("L5".to_string(), ended("w2"));
    let report = state.progress(&graph).expect("progress");
    for id in ["L2", "L3", "L4"] {
        assert_eq!(status_of(&report, id), ProgressStatus::Blocked, "{id}");
    }
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Failed);
    assert_eq!(status_of(&report, "L5"), ProgressStatus::Done);
    assert_eq!(status_of(&report, "L6"), ProgressStatus::Ready);
    assert_eq!(report.counts.blocked, 3);
    assert_eq!(report.counts.total(), graph.tasks.len());
}

#[test]
fn an_empty_graph_reports_no_tasks() {
    let graph = TaskGraph { tasks: Vec::new() };
    let limits = Limits {
        workers: 2,
        inode_budget: None,
    };
    let state = RunState::default();
    let report = state.progress(&graph).expect("progress");
    assert_eq!(report.total, 0);
    assert!(report.tasks.is_empty());
    assert_eq!(report.counts.total(), 0);
    assert!(report.lines().is_empty());
    assert_eq!(
        report.summary(),
        "tasks=0 done=0 running=0 failed=0 ready=0 waiting=0 blocked=0"
    );
    let mut taken = state.clone();
    assert!(matches!(
        taken
            .next(&graph, limits, "probe", "2026-01-01T00:00:00Z")
            .expect("next"),
        Next::Complete
    ));
    let mut outside = RunState::default();
    outside.failed.insert("ghost".to_string(), ended("w1"));
    outside.running.insert("ghost".to_string(), held("w1"));
    outside.done.insert("other".to_string(), ended("w2"));
    outside.retries.insert("ghost".to_string(), 4);
    let report = outside.progress(&graph).expect("progress");
    assert_eq!(report.total, 0);
    assert!(report.tasks.is_empty());
    assert_eq!(report.counts.total(), 0);
    let mut taken = outside.clone();
    assert!(matches!(
        taken
            .next(&graph, limits, "probe", "2026-01-01T00:00:00Z")
            .expect("next"),
        Next::Wait
    ));
}

#[test]
fn state_entries_outside_the_plan_stay_out_of_the_report() {
    let graph = TaskGraph {
        tasks: vec![
            task("L1", &[], false),
            task("L2", &["L1"], false),
            task("L3", &[], true),
        ],
    };
    let limits = Limits {
        workers: 4,
        inode_budget: None,
    };
    let mut state = RunState::default();
    state.done.insert("gone".to_string(), ended("w1"));
    state.failed.insert("missing".to_string(), ended("w2"));
    state.running.insert("extra".to_string(), held("w3"));
    state.retries.insert("missing".to_string(), 9);
    state.retries.insert("L2".to_string(), 3);
    let report = state.progress(&graph).expect("progress");
    assert_eq!(report.tasks.len(), 3);
    assert_eq!(report.counts.total(), 3);
    assert!(report
        .tasks
        .iter()
        .all(|task| !matches!(task.id.as_str(), "gone" | "missing" | "extra")));
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Ready);
    assert_eq!(status_of(&report, "L2"), ProgressStatus::Waiting);
    assert_eq!(status_of(&report, "L3"), ProgressStatus::Waiting);
    assert_eq!(
        report
            .tasks
            .iter()
            .find(|task| task.id == "L2")
            .expect("L2")
            .retries,
        3
    );
    assert_eq!(report.counts.blocked, 0);
    let mut taken = state.clone();
    match taken
        .next(&graph, limits, "probe", "2026-01-01T00:00:00Z")
        .expect("next")
    {
        Next::Start { task, .. } => assert_eq!(graph.tasks[task].id, "L1"),
        other => panic!("next handed {other:?}"),
    }
}

#[test]
fn a_finished_lease_stays_running() {
    let graph = TaskGraph {
        tasks: vec![task("L1", &[], false)],
    };
    let mut state = RunState::default();
    let mut held = held("w1");
    held.lease_until = Some("2000-01-01T00:00:00Z".to_string());
    state.running.insert("L1".to_string(), held);
    let report = state.progress(&graph).expect("progress");
    assert_eq!(status_of(&report, "L1"), ProgressStatus::Running);
    assert!(state.running.contains_key("L1"));
    let mut expired = state.clone();
    assert_eq!(
        expired.expire("2026-01-01T00:00:00Z"),
        vec!["L1".to_string()]
    );
}
