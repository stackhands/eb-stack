//! `forward` and `unforward` records as eb-staged-rebuild publishes them,
//! the provider query over them, and the link rule on append and on verify.

use eb_stack::ledger;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MODULE: &str = "PETSc/3.25.0-foss-2026.1";
const LIVE: &str = "/project/mygroup/eb-overlay/software/PETSc/3.25.0-foss-2026.1";
const MODULE_FILE: &str = "/project/mygroup/eb-overlay/modules/all/PETSc/3.25.0-foss-2026.1.lua";
const BASE: &str = "/cvmfs/software.example.org/versions/2026.06/software/linux/x86_64/amd/zen4/software/PETSc/3.25.0-foss-2026.1";
const GENERATION: &str = "/project/mygroup/eb-overlay/state/generations/20261103T100000Z-4f2a/software/PETSc/3.25.0-foss-2026.1";
const RUN: &str = "20261103T100000Z-4f2a";
const END: &str = "the base stack carries PETSc 3.25.1";

struct Fixture {
    _temp: tempfile::TempDir,
    log: PathBuf,
    key: PathBuf,
    public: PathBuf,
    work: PathBuf,
}

/// A log directory, and a key directory that is not inside it.
fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("tempdir");
    let ledger_dir = temp.path().join("ledger");
    let keys = temp.path().join("keys");
    let work = temp.path().join("work");
    for dir in [&ledger_dir, &keys, &work] {
        std::fs::create_dir_all(dir).expect("mkdir");
    }
    let signing = SigningKey::from_bytes(&[13u8; 32]);
    let key = keys.join("ledger.pem");
    std::fs::write(
        &key,
        signing
            .to_pkcs8_pem(LineEnding::LF)
            .expect("pkcs8 pem")
            .as_bytes(),
    )
    .expect("write key");
    let public = work.join("ledger.pub");
    std::fs::write(
        &public,
        signing
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("spki pem"),
    )
    .expect("write public key");
    Fixture {
        log: ledger_dir.join("2026.06.jsonl"),
        key,
        public,
        work,
        _temp: temp,
    }
}

fn eb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(args)
        .output()
        .expect("run eb-stack")
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn failed(output: &Output) -> String {
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected a failed check\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn s(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn try_append(fixture: &Fixture, value: &Value, head: &Path) -> Output {
    let file = fixture.work.join("record.json");
    std::fs::write(&file, serde_json::to_string_pretty(value).unwrap()).expect("record");
    eb(&[
        "ledger",
        "append",
        s(&file),
        "--log",
        s(&fixture.log),
        "--key",
        s(&fixture.key),
        "--head-out",
        s(head),
    ])
}

/// Append `value`, write the signed head to `head`, and return the record id.
fn append(fixture: &Fixture, value: &Value, head: &Path) -> String {
    let out = ok(&try_append(fixture, value, head));
    let id = out
        .split(" id ")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("id in the append line")
        .to_string();
    assert_eq!(id.len(), 64, "{out}");
    id
}

/// One record as `forwardRecords` in eb-staged-rebuild's `zig/publish.zig`
/// builds it (lines 373 to 435 at commit aa33855). The `build` members are
/// those of lines 393 to 407: `event_id`, `run_id`, `module_file`, `tool`,
/// `old_kind`, `old_target`, `new_target`, `old_libs`, `new_libs`,
/// `base_module_sha256`, `end_condition`, and `abi_override` only when the
/// journal sets it. The record members are those of lines 410 to 424: `ts`,
/// `actor`, `stack`, `target`, `module`, `location`, `action`, `stage`,
/// `modulefile` with `path` and `sha256`, and `build`. Lines 425 to 431 add
/// `corrects` and the rollback `reason` to an `unforward`, and the journal's
/// `reason` to a `forward`. The event stage of an `unforward` is the stage
/// with `rollback-` before it (line 391), and the library digests are one
/// SHA-256 per soname.
fn forward_record(stage: &str, ts: &str, corrects: Option<&str>) -> Value {
    let event_stage = match corrects {
        Some(_) => format!("rollback-{stage}"),
        None => stage.to_string(),
    };
    let mut record = json!({
        "ts": ts,
        "actor": "site-maintainer/forward",
        "stack": "2026.06",
        "target": "x86_64/amd/zen4",
        "module": MODULE,
        "location": LIVE,
        "action": if corrects.is_some() { "unforward" } else { "forward" },
        "stage": stage,
        "modulefile": {"path": MODULE_FILE, "sha256": "5a".repeat(32)},
        "build": {
            "event_id": format!("eb-staged-rebuild/0123456789abcdef/{RUN}/{MODULE}/{event_stage}"),
            "run_id": RUN,
            "module_file": MODULE_FILE,
            "tool": "eb-staged-rebuild",
            "old_kind": "link",
            "old_target": BASE,
            "new_target": GENERATION,
            "old_libs": {"libpetsc.so.3.25": "1b".repeat(32)},
            "new_libs": {"libpetsc.so.3.25": "2c".repeat(32)},
            "base_module_sha256": "3d".repeat(32),
            "end_condition": END,
        },
    });
    match corrects {
        Some(id) => {
            record["corrects"] = json!(id);
            record["reason"] = json!(format!("run {RUN} was rolled back"));
        }
        None => record["reason"] = json!("take over PETSc until the base stack is rebuilt"),
    }
    record
}

fn provider(fixture: &Fixture, at: Option<&str>) -> Value {
    let mut args = vec![
        "ledger",
        "show",
        "--log",
        s(&fixture.log),
        "--provider",
        MODULE,
        "--json",
    ];
    if let Some(at) = at {
        args.extend(["--at", at]);
    }
    serde_json::from_str(&ok(&eb(&args))).expect("provider json")
}

fn head(fixture: &Fixture, n: usize) -> PathBuf {
    fixture.work.join(format!("head-{n}.json"))
}

/// A take over and its rollback: `forward` started and finished, then an
/// `unforward` started and finished that corrects the finished `forward`.
/// Returns the ids of the four records.
fn take_over_and_roll_back(fixture: &Fixture) -> [String; 4] {
    let started = append(
        fixture,
        &forward_record("started", "2026-11-03T10:00:00Z", None),
        &head(fixture, 0),
    );
    let finished = append(
        fixture,
        &forward_record("finished", "2026-11-03T10:00:05Z", None),
        &head(fixture, 1),
    );
    let undo_started = append(
        fixture,
        &forward_record("started", "2026-11-10T09:00:00Z", Some(&finished)),
        &head(fixture, 2),
    );
    let undo_finished = append(
        fixture,
        &forward_record("finished", "2026-11-10T09:00:04Z", Some(&finished)),
        &head(fixture, 3),
    );
    [started, finished, undo_started, undo_finished]
}

#[test]
fn a_forward_and_its_unforward_verify_and_answer_the_provider_query() {
    let fixture = fixture();
    let ids = take_over_and_roll_back(&fixture);

    let entries = ledger::read_log(&fixture.log).expect("read log");
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.record["action"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["forward", "forward", "unforward", "unforward"]
    );
    assert_eq!(entries[3].record["corrects"], ids[1].as_str());
    assert!(ledger::link_problems(&entries).is_empty());

    let inclusion = ok(&eb(&[
        "ledger",
        "verify",
        "--log",
        s(&fixture.log),
        "--public-key",
        s(&fixture.public),
        "--record",
        "3",
        "--head",
        s(&head(&fixture, 3)),
        "--links",
    ]));
    assert!(
        inclusion.contains("every link names an earlier record of the same module and target"),
        "{inclusion}"
    );
    ok(&eb(&[
        "ledger",
        "verify",
        "--log",
        s(&fixture.log),
        "--public-key",
        s(&fixture.public),
        "--from",
        s(&head(&fixture, 1)),
        "--to",
        s(&head(&fixture, 3)),
        "--links",
    ]));

    // Before the take over: no record decides the provider.
    let before = provider(&fixture, Some("2026-11-01T00:00:00Z"));
    assert_eq!(before["chain"], json!([]));
    assert_eq!(before["provider"], Value::Null);
    assert_eq!(before["target"], "x86_64/amd/zen4");

    // While the forward runs: it is open and is not the provider.
    let running = provider(&fixture, Some("2026-11-03T10:00:02Z"));
    assert_eq!(running["open"], json!([0]));
    assert_eq!(running["chain"][0]["status"], "open");
    assert_eq!(running["provider"], Value::Null);

    // Between the take over and its rollback: the site generation.
    let between = provider(&fixture, Some("2026-11-05T00:00:00Z"));
    assert_eq!(between["open"], json!([]));
    assert_eq!(between["chain"][0]["status"], "started");
    assert_eq!(between["chain"][1]["status"], "effective");
    assert_eq!(
        between["provider"],
        json!({
            "state": "forwarded",
            "location": LIVE,
            "leads_to": GENERATION,
            "end_condition": END,
            "index": 1,
            "id": ids[1],
            "action": "forward",
            "ts": "2026-11-03T10:00:05Z",
        })
    );

    // While the rollback runs: it is open and the forward still holds.
    let undoing = provider(&fixture, Some("2026-11-10T09:00:02Z"));
    assert_eq!(undoing["open"], json!([2]));
    assert_eq!(undoing["provider"]["index"], 1);
    assert_eq!(undoing["provider"]["leads_to"], GENERATION);

    // After the rollback: the link is back on the base tree.
    for after in [
        provider(&fixture, Some("2026-11-11T00:00:00Z")),
        provider(&fixture, None),
    ] {
        assert_eq!(after["open"], json!([]));
        assert_eq!(after["chain"][1]["status"], "corrected");
        assert_eq!(after["chain"][1]["corrected_by"], json!([3]));
        assert_eq!(
            after["provider"],
            json!({
                "state": "forwarded",
                "location": LIVE,
                "leads_to": BASE,
                "end_condition": null,
                "index": 3,
                "id": ids[3],
                "action": "unforward",
                "ts": "2026-11-10T09:00:04Z",
            })
        );
    }

    let table = ok(&eb(&[
        "ledger",
        "show",
        "--log",
        s(&fixture.log),
        "--provider",
        MODULE,
        "--at",
        "2026-11-05T00:00:00Z",
    ]));
    assert!(
        table.contains(&format!(
            "provider of {MODULE} on x86_64/amd/zen4 at 2026-11-05T00:00:00Z: forwarded {LIVE} -> {GENERATION}; end condition: {END}; record 1 id {}",
            ids[1]
        )),
        "{table}"
    );
}

/// A record of a rebuild run. With `takes_over` it is the record of a
/// rebuild of a forwarded module: the link went from the base tree to the
/// run's generation, and `build` says so.
fn rebuild_record(run: &str, stage: &str, ts: &str, takes_over: bool) -> Value {
    let mut record = forward_record(stage, ts, None);
    record["action"] = json!("rebuild-inplace");
    record["reason"] = json!("rebuild PETSc with the fix");
    let build = record["build"].as_object_mut().expect("build object");
    build.insert(
        "event_id".to_string(),
        json!(format!(
            "eb-staged-rebuild/0123456789abcdef/{run}/{MODULE}/{stage}"
        )),
    );
    build.insert("run_id".to_string(), json!(run));
    build.remove("old_kind");
    build.remove("base_module_sha256");
    if !takes_over {
        for member in [
            "old_target",
            "new_target",
            "old_libs",
            "new_libs",
            "end_condition",
        ] {
            build.remove(member);
        }
    }
    record
}

#[test]
fn a_rebuild_that_takes_a_forwarder_over_is_the_provider() {
    let fixture = fixture();
    let mut adopt = forward_record("finished", "2026-11-03T10:00:05Z", None);
    adopt["build"]["old_kind"] = json!("directory");
    adopt["build"]["old_target"] = Value::Null;
    adopt["build"]["new_target"] = json!(BASE);
    adopt["build"]["end_condition"] = Value::Null;
    append(&fixture, &adopt, &head(&fixture, 0));
    append(
        &fixture,
        &rebuild_record("fix", "started", "2026-11-04T10:00:00Z", true),
        &head(&fixture, 1),
    );
    let finished = append(
        &fixture,
        &rebuild_record("fix", "finished", "2026-11-04T10:00:09Z", true),
        &head(&fixture, 2),
    );

    // After the adopt: the stable path leads to the base tree.
    let adopted = provider(&fixture, Some("2026-11-03T12:00:00Z"));
    assert_eq!(adopted["provider"]["state"], "forwarded");
    assert_eq!(adopted["provider"]["leads_to"], BASE);

    // While the rebuild runs: the adopt still holds.
    let running = provider(&fixture, Some("2026-11-04T10:00:04Z"));
    assert_eq!(running["open"], json!([1]));
    assert_eq!(running["provider"]["index"], 0);
    assert_eq!(running["provider"]["leads_to"], BASE);

    // After it: the run's generation, with the end condition of the run.
    let taken = provider(&fixture, None);
    assert_eq!(taken["chain"][2]["new_target"], GENERATION);
    assert_eq!(taken["chain"][2]["old_target"], BASE);
    assert_eq!(
        taken["provider"],
        json!({
            "state": "forwarded",
            "location": LIVE,
            "leads_to": GENERATION,
            "end_condition": END,
            "index": 2,
            "id": finished,
            "action": "rebuild-inplace",
            "ts": "2026-11-04T10:00:09Z",
        })
    );
    let table = ok(&eb(&[
        "ledger",
        "show",
        "--log",
        s(&fixture.log),
        "--provider",
        MODULE,
    ]));
    assert!(
        table.contains(&format!(
            "rebuild-inplace\tfinished\teffective\t{LIVE}\t{GENERATION}\n"
        )),
        "{table}"
    );
    assert!(
        table.contains(&format!(
            "forwarded {LIVE} -> {GENERATION}; end condition: {END}; record 2 id {finished}"
        )),
        "{table}"
    );

    // A rebuild record that names no tree is an install in place: the
    // provider is the stable path itself and leads nowhere.
    append(
        &fixture,
        &rebuild_record("plain", "started", "2026-11-06T10:00:00Z", false),
        &head(&fixture, 3),
    );
    append(
        &fixture,
        &rebuild_record("plain", "finished", "2026-11-06T10:00:09Z", false),
        &head(&fixture, 4),
    );
    let plain = provider(&fixture, None);
    assert_eq!(plain["provider"]["state"], "installed");
    assert_eq!(plain["provider"]["leads_to"], Value::Null);
    assert_eq!(plain["provider"]["end_condition"], Value::Null);
    assert_eq!(plain["provider"]["index"], 4);
    assert_eq!(plain["chain"][4]["new_target"], Value::Null);
}

#[test]
fn a_forward_needs_its_targets_and_checks_the_optional_members() {
    let sealed = |record: &Value| ledger::seal_record(record, 0, "unused");
    let base = forward_record("finished", "2026-11-03T10:00:05Z", None);
    assert!(sealed(&base).is_ok());

    for (member, value, needle) in [
        ("new_target", json!(null), "build.new_target"),
        ("new_target", json!(""), "build.new_target"),
        ("old_target", json!(null), "build.old_target"),
        ("old_target", json!(""), "build.old_target"),
        ("old_kind", json!("file"), "build.old_kind"),
        ("end_condition", json!(7), "build.end_condition"),
        (
            "old_tree_sha256",
            json!("AB".repeat(32)),
            "build.old_tree_sha256",
        ),
        ("new_tree_sha256", json!("abc"), "build.new_tree_sha256"),
        ("abi", json!([1]), "build.abi"),
        ("abi", json!({"findings": [1]}), "build.abi.findings"),
        (
            "consumers",
            json!({"checked": -1}),
            "build.consumers.checked",
        ),
        (
            "consumers",
            json!({"checked": "all"}),
            "build.consumers.checked",
        ),
        (
            "consumers",
            json!({"bindings_sha256": "zz"}),
            "build.consumers.bindings_sha256",
        ),
    ] {
        let mut record = base.clone();
        record["build"][member] = value.clone();
        let error = sealed(&record).expect_err(member).to_string();
        assert!(error.contains(needle), "{member} = {value}: {error}");
    }

    let mut missing = base.clone();
    missing["build"]
        .as_object_mut()
        .unwrap()
        .remove("old_target");
    assert!(sealed(&missing).is_err());
    let mut plain = base.clone();
    plain["build"] = json!("log sha256:00");
    let error = sealed(&plain).unwrap_err().to_string();
    assert!(error.contains("requires a build object"), "{error}");

    // An adopted or converted path had no link text to record.
    for kind in ["missing", "directory"] {
        let mut record = base.clone();
        record["build"]["old_kind"] = json!(kind);
        record["build"]["old_target"] = json!(null);
        assert!(sealed(&record).is_ok(), "{kind}");
    }

    let mut measured = base.clone();
    measured["build"]["abi_override"] = json!(true);
    measured["build"]["old_tree_sha256"] = json!("4e".repeat(32));
    measured["build"]["new_tree_sha256"] = json!("5f".repeat(32));
    measured["build"]["abi"] = json!({"missing_symbols": 0, "compatible": true, "tool": "abi"});
    measured["build"]["consumers"] =
        json!({"checked": 12, "affected": 0, "bindings_sha256": "6a".repeat(32)});
    assert!(sealed(&measured).is_ok());

    let mut unlinked = forward_record("finished", "2026-11-10T09:00:04Z", Some(&"7b".repeat(32)));
    unlinked.as_object_mut().unwrap().remove("corrects");
    let error = sealed(&unlinked).unwrap_err().to_string();
    assert!(error.contains("corrects"), "{error}");
}

#[test]
fn append_refuses_a_link_that_is_not_an_earlier_record_of_the_module() {
    let fixture = fixture();
    let ids = take_over_and_roll_back(&fixture);
    let spare = head(&fixture, 9);

    let unknown = forward_record("aborted", "2026-11-12T09:00:00Z", Some(&"7b".repeat(32)));
    let error = failed(&try_append(&fixture, &unknown, &spare));
    assert!(error.contains("names no record in this log"), "{error}");

    let mut other_module = forward_record("aborted", "2026-11-12T09:00:00Z", Some(&ids[1]));
    other_module["module"] = json!("PETSc/3.25.1-foss-2026.1");
    let error = failed(&try_append(&fixture, &other_module, &spare));
    assert!(error.contains("of module"), "{error}");

    let mut other_target = forward_record("aborted", "2026-11-12T09:00:00Z", Some(&ids[1]));
    other_target["target"] = json!("x86_64/intel/skylake_avx512");
    let error = failed(&try_append(&fixture, &other_target, &spare));
    assert!(error.contains("of target"), "{error}");

    assert_eq!(ledger::read_log(&fixture.log).expect("read log").len(), 4);
}

#[test]
fn verify_reports_a_wrong_link_only_with_links() {
    let fixture = fixture();
    // A log from a writer without the link rule: the retirement of one
    // module names the install of another as its destination.
    let install = |module: &str| {
        json!({
            "ts": "2026-11-03T10:00:00Z",
            "actor": "jenkins/run/7",
            "stack": "2026.06",
            "target": "x86_64/amd/zen4",
            "module": module,
            "location": format!("/project/mygroup/eb-overlay/software/{module}"),
            "action": "install",
        })
    };
    let first = append(
        &fixture,
        &install("zlib/1.3.1-GCCcore-15.2.0"),
        &head(&fixture, 8),
    );
    let mut retire = install(MODULE);
    retire["action"] = json!("retire");
    retire["moved_to"] = json!(first);
    let second = ledger::seal_record(&retire, 1, "").expect("seal");
    let mut text = std::fs::read_to_string(&fixture.log).expect("log");
    text.push_str(&second.line);
    text.push('\n');
    std::fs::write(&fixture.log, text).expect("log");
    let signed = head(&fixture, 0);
    ok(&eb(&[
        "ledger",
        "head",
        "--log",
        s(&fixture.log),
        "--key",
        s(&fixture.key),
        "--out",
        s(&signed),
    ]));

    let problems = ledger::link_problems(&ledger::read_log(&fixture.log).expect("read log"));
    assert_eq!(problems.len(), 1);
    assert_eq!(
        (problems[0].index, problems[0].field.as_str()),
        (1, "moved_to")
    );

    let verify = |links: bool| {
        let mut args = vec![
            "ledger",
            "verify",
            "--log",
            s(&fixture.log),
            "--public-key",
            s(&fixture.public),
            "--record",
            "1",
            "--head",
            s(&signed),
        ];
        if links {
            args.push("--links");
        }
        eb(&args)
    };
    let quiet = ok(&verify(false));
    assert!(!quiet.contains("link"), "{quiet}");
    let loud = verify(true);
    let error = failed(&loud);
    let stdout = String::from_utf8_lossy(&loud.stdout);
    assert!(
        stdout.contains(&format!(
            "link problem: record 1 moved_to {first} names record 0 of module"
        )),
        "{stdout}"
    );
    assert!(error.contains("1 ledger links do not name"), "{error}");
}

fn mcp(name: &str, arguments: Value) -> Value {
    let response = eb_stack::mcp::handle_message_scoped(
        &mcp_scope(),
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        }),
    )
    .expect("tools/call response");
    response["result"].clone()
}

#[test]
fn mcp_show_answers_the_provider_query() {
    let fixture = fixture();
    let ids = take_over_and_roll_back(&fixture);
    let shown = mcp(
        "eb_ledger_show",
        json!({"log": s(&fixture.log), "provider": MODULE, "at": "2026-11-05T00:00:00Z"}),
    );
    assert_ne!(shown["isError"], true, "{shown}");
    let body = &shown["structuredContent"];
    assert_eq!(body["provider"]["id"], ids[1].as_str(), "{shown}");
    assert_eq!(body["provider"]["leads_to"], GENERATION, "{shown}");

    let verified = mcp(
        "eb_ledger_verify",
        json!({
            "log": s(&fixture.log),
            "public_key": s(&fixture.public),
            "record": 3,
            "head": s(&head(&fixture, 3)),
            "links": true,
        }),
    );
    assert_ne!(verified["isError"], true, "{verified}");
}

/// The scope of the MCP server these tests call: it writes under the system
/// temporary directory, where each test keeps its files, and may read the
/// checkout for the fixtures.
fn mcp_scope() -> eb_stack::mcp::ServerScope {
    eb_stack::mcp::ServerScope {
        workspace: Some(std::env::temp_dir()),
        read_roots: vec![std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))],
        target_configs: Vec::new(),
    }
}
