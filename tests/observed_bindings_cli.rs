//! `--bindings` on `component-reach` and `rebuild-set`: the declared closure
//! joined with what `eb-local consumers --json` observed.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bindings")
}

fn bindings() -> PathBuf {
    fixtures().join("consumers-forwarder.json")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn reach(out: &Path, extra: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
    command
        .env_remove("EASYBUILD_FILTER_DEPS")
        .args([
            "component-reach",
            "--component",
            "libfoo",
            "--version",
            "2.1",
            "--generation",
            "2026.1",
            "--generated-at",
            "2026-10-22T12:00:00Z",
            "--easyconfigs",
        ])
        .arg(fixtures().join("easyconfigs"))
        .arg("--out-dir")
        .arg(out);
    for path in extra {
        command.arg("--bindings").arg(path);
    }
    command.output().expect("run")
}

fn rebuild(out: &Path, installed: &Path, extra: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
    command
        .env_remove("EASYBUILD_FILTER_DEPS")
        .args([
            "rebuild-set",
            "--changed",
            "libfoo-2.1-GCCcore-15.2.0.eb",
            "--generated-at",
            "2026-10-22T12:00:00Z",
            "--easyconfigs",
        ])
        .arg(fixtures().join("easyconfigs"))
        .arg("--installed")
        .arg(installed)
        .arg("--out-dir")
        .arg(out);
    for path in extra {
        command.arg("--bindings").arg(path);
    }
    command.output().expect("run")
}

fn installed_list(dir: &Path) -> PathBuf {
    let path = dir.join("installed.txt");
    let mut lines = Vec::new();
    for entry in std::fs::read_dir(fixtures().join("easyconfigs")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let stem = name.strip_suffix("-GCCcore-15.2.0.eb").unwrap().to_string();
        let (module, version) = stem.rsplit_once('-').unwrap();
        lines.push(format!("{module}/{version}-GCCcore-15.2.0"));
    }
    lines.sort();
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    path
}

fn row<'a>(rows: &'a [Value], dependent: &str) -> &'a Value {
    rows.iter()
        .find(|row| row["dependent"] == dependent)
        .unwrap_or_else(|| panic!("no row for {dependent}"))
}

fn assert_actions(rows: &[Value]) {
    let want = [
        ("libfoo/2.1-GCCcore-15.2.0", None, "rebuild"),
        (
            "demo/1.0-GCCcore-15.2.0",
            Some("through-forwarder"),
            "switch",
        ),
        (
            "localfirst/1.0-GCCcore-15.2.0",
            Some("through-forwarder"),
            "switch",
        ),
        (
            "plotter/2.0-GCCcore-15.2.0",
            Some("bound-to-base"),
            "rebuild",
        ),
        (
            "basefirst/1.0-GCCcore-15.2.0",
            Some("bound-to-base"),
            "rebuild",
        ),
        ("viewer/1.3-GCCcore-15.2.0", Some("follows-name"), "reload"),
        ("packer/0.9-GCCcore-15.2.0", Some("declared-only"), "review"),
        ("ghost/1.0-GCCcore-15.2.0", Some("not-installed"), "none"),
    ];
    for (dependent, observed, action) in want {
        let found = row(rows, dependent);
        assert_eq!(found["observed"].as_str(), observed, "{dependent}: {found}");
        assert_eq!(found["action"], action, "{dependent}: {found}");
        assert!(
            found["action_reason"]
                .as_str()
                .is_some_and(|text| !text.is_empty()),
            "{dependent}: {found}"
        );
    }
}

fn without_new_fields(rows: &[Value]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            let mut row = row.clone();
            let object = row.as_object_mut().unwrap();
            for key in ["observed", "action", "action_reason"] {
                object.remove(key);
            }
            row
        })
        .collect()
}

#[test]
fn component_reach_joins_the_closure_with_the_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    let joined = dir.path().join("joined");
    assert!(reach(&plain, &[]).status.success());
    let output = reach(&joined, &[&bindings()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(
            "action-switch=2 action-rebuild=3 action-reload=1 action-review=1 action-none=1 observed-only=1"
        ),
        "{stdout}"
    );
    let before = read_json(&plain.join("component-reach.json"));
    let after = read_json(&joined.join("component-reach.json"));
    assert_eq!(before["schema_version"], 2);
    assert_eq!(after["schema_version"], 3);
    let rows = after["closure_rows"].as_array().unwrap();
    assert_actions(rows);
    assert_eq!(
        without_new_fields(rows),
        before["closure_rows"].as_array().unwrap().clone(),
        "class and reason stay as the declared graph set them"
    );
    assert_eq!(
        after["action_counts"],
        serde_json::json!({"switch": 2, "rebuild": 3, "reload": 1, "review": 1, "none": 1})
    );
    let only = after["observed_only"].as_array().unwrap();
    assert_eq!(only.len(), 1, "{only:?}");
    assert_eq!(only[0]["consumer"], "scratch/0.1-GCCcore-15.2.0");
    assert_eq!(only[0]["observed"], "bound-to-base");
    assert_eq!(
        only[0]["provider"],
        "/opt/base/software/libfoo/2.1-GCCcore-15.2.0"
    );
    let markdown = std::fs::read_to_string(joined.join("component-reach.md")).unwrap();
    assert!(
        markdown.contains("## Bound in the installed files, not declared"),
        "{markdown}"
    );
    assert!(markdown.contains("| Observed | Action | Action reason |"));
    let toml = std::fs::read_to_string(joined.join("component-reach.toml")).unwrap();
    assert!(toml.contains("observed_only"), "{toml}");
}

#[test]
fn component_reach_without_bindings_has_none_of_the_new_fields() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    assert!(reach(&out, &[]).status.success());
    let text = std::fs::read_to_string(out.join("component-reach.json")).unwrap();
    for word in ["observed", "action"] {
        assert!(!text.contains(word), "{word} in the unflagged document");
    }
    let markdown = std::fs::read_to_string(out.join("component-reach.md")).unwrap();
    assert!(!markdown.contains("Bound in the installed files"));
    assert!(markdown.contains("| Changed easyconfig | Dependent | Edge kind | Class | Reason |\n"));
}

#[test]
fn rebuild_set_joins_the_closure_with_the_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let installed = installed_list(dir.path());
    let plain = dir.path().join("plain");
    let joined = dir.path().join("joined");
    assert!(rebuild(&plain, &installed, &[]).status.success());
    let output = rebuild(&joined, &installed, &[&bindings()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(
            "action-switch=2 action-rebuild=3 action-reload=1 action-review=1 action-none=1 observed-only=1"
        ),
        "{stdout}"
    );
    let before = read_json(&plain.join("rebuild-set.json"));
    let after = read_json(&joined.join("rebuild-set.json"));
    assert_eq!(before["schema_version"], 5);
    assert_eq!(after["schema_version"], 6);
    let rows = after["rows"].as_array().unwrap();
    assert_actions(rows);
    assert_eq!(
        without_new_fields(rows),
        before["rows"].as_array().unwrap().clone()
    );
    assert_eq!(before["counts"], after["counts"]);
    assert_eq!(
        after["observed_only"][0]["consumer"],
        "scratch/0.1-GCCcore-15.2.0"
    );
    let markdown = std::fs::read_to_string(joined.join("rebuild-set.md")).unwrap();
    assert!(markdown.contains("## Bound in the installed files, not declared"));
    let rebuilds = |out: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(out.join("rebuilds"))
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().to_owned(),
                    std::fs::read_to_string(path).unwrap(),
                )
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(rebuilds(&plain), rebuilds(&joined));
}

#[test]
fn rebuild_set_without_bindings_has_none_of_the_new_fields() {
    let dir = tempfile::tempdir().unwrap();
    let installed = installed_list(dir.path());
    let out = dir.path().join("out");
    let output = rebuild(&out, &installed, &[]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("action-"), "{stdout}");
    let text = std::fs::read_to_string(out.join("rebuild-set.json")).unwrap();
    for word in ["observed", "action"] {
        assert!(!text.contains(word), "{word} in the unflagged document");
    }
    let markdown = std::fs::read_to_string(out.join("rebuild-set.md")).unwrap();
    assert!(!markdown.contains("Bound in the installed files"));
}

#[test]
fn a_file_that_is_not_a_consumers_document_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("not-consumers.json");
    std::fs::write(&bad, "{\"providers\": 3}").unwrap();
    let output = reach(&dir.path().join("out"), &[&bad]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(&bad.display().to_string()), "{stderr}");
    assert!(
        stderr.contains("expected the JSON of `eb-local consumers NAME/VERSION --json`"),
        "{stderr}"
    );
    let installed = installed_list(dir.path());
    let output = rebuild(&dir.path().join("out2"), &installed, &[&bad]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains(&bad.display().to_string()));
}

#[test]
fn a_newer_schema_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let text = std::fs::read_to_string(bindings())
        .unwrap()
        .replace("\"schema_version\": 1", "\"schema_version\": 2");
    let newer = dir.path().join("newer.json");
    std::fs::write(&newer, text).unwrap();
    let output = reach(&dir.path().join("out"), &[&newer]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("schema_version 2 is not supported"),
        "{stderr}"
    );
}
