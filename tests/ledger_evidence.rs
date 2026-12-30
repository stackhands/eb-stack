//! Exercise both evidence roles with the installed OpenSSL provider.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use eb_stack::ledger;
use serde_json::json;

fn provider() -> &'static str {
    option_env!("EB_STACK_TEST_OPENSSL").unwrap_or("/usr/bin/openssl")
}

fn pair(root: &Path, stem: &str, algo: &str) {
    let key = root.join(format!("{stem}.key"));
    let public = root.join(format!("{stem}.pub"));
    assert!(Command::new(provider())
        .args(["genpkey", "-algorithm", algo, "-out"])
        .arg(&key)
        .status()
        .unwrap()
        .success());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Command::new(provider())
        .args(["pkey", "-in"])
        .arg(&key)
        .args(["-pubout", "-out"])
        .arg(public)
        .status()
        .unwrap()
        .success());
}

fn receipt(tree: &str) -> serde_json::Value {
    json!({
        "ts":"2026-06-01T10:00:00Z", "actor":"builder", "action":"install", "stack":tree,
        "target":"cpu", "module":"Example/1", "location":"/opt/Example/1",
        "build":{"event_id":"ab".repeat(32), "run":"run1"},
        "sources":{"schema":"eb-sources/1","items":[],"unverified":[],"unresolved":0}
    })
}

fn record(root: &Path, tree: &str) {
    let value = receipt(tree);
    let line = ledger::canonical(&value).unwrap() + "\n";
    fs::write(root.join("receipt"), line).unwrap();
}

fn command(root: &Path, role: &str, sign: bool, tree: &str, origin: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
    cmd.current_dir(root).args([
        "ledger",
        if sign {
            "sign-evidence"
        } else {
            "verify-evidence"
        },
        "--origin",
        origin,
        "--tree",
        tree,
        "--openssl",
        provider(),
        "--public-key",
        "evidence.pub",
        "--signature",
        "envelope.json",
    ]);
    if sign {
        cmd.args(["--key", "evidence.key"]);
    }
    if role == "receipt" {
        cmd.args(["--receipt", "receipt"]);
    } else {
        cmd.args([
            "--head",
            "head",
            "--log",
            "history",
            "--ledger-key",
            "publisher.pub",
        ]);
    }
    cmd
}

fn run(mut command: Command, ok: bool) {
    let out = command.output().unwrap();
    assert_eq!(
        out.status.success(),
        ok,
        "{command:?}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if ok {
        let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["algorithm"], "ML-DSA-65");
        assert_eq!(result["tree"], "release1");
        assert_eq!(result["origin"], "test.example");
    }
}

fn cmd(root: &Path, role: &str, sign: bool) -> Command {
    command(root, role, sign, "release1", "test.example")
}

#[test]
fn receipt_accepts_only_staged_rollback_corrections() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pair(root, "evidence", "ML-DSA-65");
    let rollback = json!({
        "action":"correction", "actor":"builder", "ts":"2026-06-01T11:00:00Z",
        "stack":"release1", "target":"cpu", "module":"Example/1", "location":"/opt/site/Example/1",
        "reason":"run backup was rolled back", "stage":"started", "corrects":"cd".repeat(32),
        "build":{"tool":"eb-staged-rebuild", "run_id":"backup",
                 "module_file":"all/Example/1.lua", "event_id":"ab".repeat(32)},
        "modulefile":{"path":"/opt/site/modules/all/Example/1.lua",
                      "previous_sha256":"de".repeat(32),"sha256":"ef".repeat(32)}
    });
    let write = |record: &serde_json::Value| {
        fs::write(
            root.join("receipt"),
            ledger::canonical(record).unwrap() + "\n",
        )
        .unwrap();
    };
    for (field, replacement) in [
        ("/action", "finding"),
        ("/corrects", "short"),
        ("/stage", "aborted"),
        ("/reason", "administrative edit"),
        ("/build/tool", "external"),
        ("/build/run_id", "elsewhere"),
        ("/build/module_file", "../Example/1.lua"),
        ("/modulefile/previous_sha256", "bad"),
        ("/modulefile/sha256", "bad"),
        ("/modulefile/path", "/opt/site/modules/all/Example/2.lua"),
    ] {
        let mut wrong = rollback.clone();
        *wrong.pointer_mut(field).unwrap() = json!(replacement);
        write(&wrong);
        run(cmd(root, "receipt", true), false);
        assert!(!root.join("envelope.json").exists());
    }
    write(&rollback);
    run(cmd(root, "receipt", true), true);
    run(cmd(root, "receipt", false), true);
    let mut finish = rollback;
    finish["stage"] = json!("finished");
    finish["build"]["event_id"] = json!("12".repeat(32));
    write(&finish);
    run(cmd(root, "receipt", false), false);
    fs::rename(root.join("envelope.json"), root.join("start.json")).unwrap();
    run(cmd(root, "receipt", true), true);
    run(cmd(root, "receipt", false), true);
}

#[test]
fn receipt_accepts_a_private_pipe_and_rejects_regular_stdin() {
    use std::process::Stdio;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pair(root, "evidence", "ML-DSA-65");
    record(root, "release1");
    let pem = root.join("evidence.key");
    let prepare = || {
        let mut sign = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
        sign.current_dir(root).args([
            "ledger",
            "sign-evidence",
            "--origin",
            "test.example",
            "--tree",
            "release1",
            "--openssl",
            provider(),
            "--receipt",
            "receipt",
            "--key",
            "-",
            "--public-key",
            "evidence.pub",
            "--signature",
            "envelope.json",
        ]);
        sign
    };
    let mut redirected = prepare();
    redirected.stdin(fs::File::open(&pem).unwrap());
    run(redirected, false);
    run(prepare(), false);
    assert!(!root.join("envelope.json").exists());
    let mut child = prepare()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    std::io::copy(&mut fs::File::open(&pem).unwrap(), &mut input).unwrap();
    drop(input);
    let signed = child.wait_with_output().unwrap();
    assert!(signed.status.success());
    let binding: serde_json::Value = serde_json::from_slice(&signed.stdout).unwrap();
    assert_eq!(binding["role"], "receipt");
    assert!(signed.stderr.is_empty());
    run(cmd(root, "receipt", false), true);
}

#[test]
fn receipt_requires_the_pinned_signer_scope_and_exact_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pair(root, "evidence", "ML-DSA-65");
    record(root, "release1");
    run(cmd(root, "receipt", true), true);
    let original = fs::read(root.join("envelope.json")).unwrap();
    run(cmd(root, "receipt", false), true);
    run(cmd(root, "receipt", true), false);
    assert_eq!(fs::read(root.join("envelope.json")).unwrap(), original);
    run(
        command(root, "receipt", false, "release1", "other.example"),
        false,
    );
    run(
        command(root, "receipt", false, "release2", "test.example"),
        false,
    );
    let mut changed = receipt("release1");
    changed["module"] = json!("Other/2");
    fs::write(
        root.join("receipt"),
        ledger::canonical(&changed).unwrap() + "\n",
    )
    .unwrap();
    run(cmd(root, "receipt", false), false);
    record(root, "release1");
    let mut altered: serde_json::Value = serde_json::from_slice(&original).unwrap();
    altered["signature"] = json!("00".repeat(3309));
    fs::write(
        root.join("envelope.json"),
        serde_json::to_vec(&altered).unwrap(),
    )
    .unwrap();
    run(cmd(root, "receipt", false), false);
    fs::write(root.join("envelope.json"), original).unwrap();
    pair(root, "evidence", "ML-DSA-65");
    run(cmd(root, "receipt", false), false);
}

#[test]
fn refuses_unsealed_input_wrong_algorithm_and_broad_key_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    record(root, "release1");
    pair(root, "evidence", "ML-DSA-44");
    run(cmd(root, "receipt", true), false);
    pair(root, "evidence", "ML-DSA-65");
    pair(root, "other", "ML-DSA-65");
    fs::copy(root.join("evidence.pub"), root.join("first.pub")).unwrap();
    fs::copy(root.join("other.pub"), root.join("evidence.pub")).unwrap();
    run(cmd(root, "receipt", true), false);
    fs::copy(root.join("first.pub"), root.join("evidence.pub")).unwrap();
    fs::set_permissions(root.join("evidence.key"), fs::Permissions::from_mode(0o644)).unwrap();
    run(cmd(root, "receipt", true), false);
    fs::set_permissions(root.join("evidence.key"), fs::Permissions::from_mode(0o600)).unwrap();
    record(root, "release2");
    run(cmd(root, "receipt", true), false);
    fs::write(
        root.join("receipt"),
        b"{\"stack\":\"release1\",\"stack\":\"other\"}\n",
    )
    .unwrap();
    run(cmd(root, "receipt", true), false);
    assert!(!root.join("envelope.json").exists());
}

#[test]
fn signing_refuses_linked_credentials() {
    for symbolic in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        pair(root, "evidence", "ML-DSA-65");
        record(root, "release1");
        let path = root.join("evidence.key");
        let private = root.join("issuer.pem");
        fs::rename(&path, &private).unwrap();
        if symbolic {
            std::os::unix::fs::symlink(&private, &path).unwrap();
        } else {
            fs::hard_link(&private, &path).unwrap();
        }
        run(cmd(root, "receipt", true), false);
        assert!(!root.join("envelope.json").exists());
    }
}

#[test]
fn countersign_only_the_whole_authenticated_log() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pair(root, "evidence", "ML-DSA-65");
    pair(root, "publisher", "ED25519");
    record(root, "release1");
    let entry = ledger::seal_record(&receipt("release1"), 0, "").unwrap();
    let private = ledger::read_signing_key(&root.join("publisher.key")).unwrap();
    let head = ledger::SignedHead::sign(
        std::slice::from_ref(&entry),
        &private,
        "2026-06-01T10:01:00Z",
    );
    fs::write(root.join("history"), entry.line.clone() + "\n").unwrap();
    fs::write(root.join("head"), serde_json::to_vec(&head).unwrap()).unwrap();
    run(cmd(root, "head", true), true);
    run(cmd(root, "head", false), true);
    run(cmd(root, "receipt", false), false);
    fs::write(root.join("history"), "").unwrap();
    run(cmd(root, "head", false), false);
    fs::write(root.join("history"), entry.line + "\n").unwrap();
    pair(root, "publisher", "ED25519");
    run(cmd(root, "head", false), false);
    fs::rename(root.join("envelope.json"), root.join("valid.json")).unwrap();
    run(cmd(root, "head", true), false);
    assert!(!root.join("envelope.json").exists());
}

fn evidence_call(
    root: &Path,
    allowed: bool,
    name: &str,
    arguments: &serde_json::Value,
) -> serde_json::Value {
    use std::io::Write;
    use std::process::Stdio;

    let mut command = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
    command
        .current_dir(root)
        .env_clear()
        .args(["mcp", "--workspace"])
        .arg(root)
        .arg("--read-root")
        .arg(root.parent().unwrap().join("read"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if allowed {
        command.env("EB_STACK_MCP_ALLOW_EVIDENCE_SIGNING", "1");
    }
    let mut child = command.spawn().unwrap();
    let request = json!({
        "jsonrpc":"2.0", "id":1, "method":"tools/call",
        "params":{"name":name, "arguments":arguments}
    });
    writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    // A CLI print on the protocol stream would leave a second JSON value.
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["id"], 1, "{reply}");
    reply["result"].clone()
}

fn test_arguments() -> serde_json::Value {
    json!({
        "origin":"lab", "tree":"release1", "key":"evidence.test.key",
        "receipt":"receipt", "public_key":"evidence.test.pub",
        "signature":"envelope.json"
    })
}

#[test]
fn mcp_signs_only_with_opt_in_and_returns_the_same_binding_as_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = workspace.as_path();
    fs::create_dir(tmp.path().join("read")).unwrap();
    pair(root, "evidence.test", "ML-DSA-65");
    record(root, "release1");
    let mut args = test_arguments();
    let sign = "eb_ledger_sign_evidence";
    let verify = "eb_ledger_verify_evidence";
    let denied = evidence_call(root, false, sign, &args);
    assert_eq!(denied["isError"], true, "{denied}");
    assert!(denied
        .to_string()
        .contains("EB_STACK_MCP_ALLOW_EVIDENCE_SIGNING"));
    assert!(!root.join("envelope.json").exists());

    let ok = evidence_call(root, true, sign, &args);
    assert_eq!(ok["isError"], false, "{ok}");
    let binding = &ok["structuredContent"]["binding"];
    assert_eq!(binding["role"], "receipt");
    let line = ok["structuredContent"]["text"].as_str().unwrap();
    assert_eq!(
        &serde_json::from_str::<serde_json::Value>(line).unwrap(),
        binding
    );
    assert_eq!(evidence_call(root, true, sign, &args)["isError"], true);
    assert_eq!(evidence_call(root, false, verify, &args)["isError"], true);
    args.as_object_mut().unwrap().remove("key");
    let checked = evidence_call(root, false, verify, &args);
    assert_eq!(checked["isError"], false, "{checked}");
    assert_eq!(checked["structuredContent"], ok["structuredContent"]);
    args["origin"] = json!("other");
    assert_eq!(evidence_call(root, false, verify, &args)["isError"], true);
}

#[test]
fn mcp_keeps_test_keys_and_signature_writes_inside_the_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let root = workspace.as_path();
    fs::create_dir(tmp.path().join("read")).unwrap();
    pair(root, "evidence.test", "ML-DSA-65");
    record(root, "release1");
    let sign = "eb_ledger_sign_evidence";
    let key = root.join("evidence.test.key");
    for path in ["../read/evidence.test.key", "another.key"] {
        fs::rename(&key, root.join(path)).unwrap();
        let mut args = test_arguments();
        args["key"] = json!(path);
        let denied = evidence_call(root, true, sign, &args);
        assert_eq!(denied["isError"], true, "{denied}");
        assert!(denied.to_string().contains("argument key"));
        fs::rename(root.join(path), &key).unwrap();
    }
    std::os::unix::fs::symlink(&key, root.join("linked")).unwrap();
    for (field, value) in [
        ("key", "linked"),
        ("openssl", "/bin/false"),
        ("signature", "../read/envelope.json"),
        ("log", "history"),
    ] {
        let mut args = test_arguments();
        args[field] = json!(value);
        let denied = evidence_call(root, true, sign, &args);
        assert_eq!(denied["isError"], true, "{field}: {denied}");
    }
    assert!(!tmp.path().join("read/envelope.json").exists());
    assert!(!root.join("envelope.json").exists());
}
