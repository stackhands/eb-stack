//! The MCP server over a real stdio JSON-RPC client.
//!
//! `eb_stack_sbom` has to write the same CycloneDX document as `stack sbom`,
//! including checksums and source URLs. The overlap and reach tools have to
//! write the same report files as the CLI, on the repository fixtures.

use eb_stack::pr_overlap::{EasystackChange, FileChange, PrInput};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<std::process::ChildStdout>,
    next_id: i64,
}

impl McpClient {
    fn spawn(workspace: &Path) -> Self {
        Self::spawn_with_env(workspace, &[])
    }

    /// A server whose environment carries `env` on top of the test's own.
    fn spawn_with_env(workspace: &Path, env: &[(&str, &str)]) -> Self {
        Self::spawn_command(workspace, env, false)
    }

    /// Like `spawn_with_env`, with an inherited `EB_STACK_ALLOW_BUILD`
    /// removed before `env` is applied.
    fn spawn_without_build_switch(workspace: &Path, env: &[(&str, &str)]) -> Self {
        Self::spawn_command(workspace, env, true)
    }

    /// A server started with `args` after `mcp --workspace <workspace>`.
    fn spawn_with_args(workspace: &Path, args: &[&str]) -> Self {
        Self::spawn_full(workspace, args, &[], false)
    }

    /// A server with no target configuration, whatever the test's own
    /// environment carries.
    fn spawn_without_target_configs(workspace: &Path) -> Self {
        Self::spawn_full(
            workspace,
            &[],
            &[("EB_STACK_MCP_TARGET_CONFIGS", "")],
            false,
        )
    }

    fn spawn_command(workspace: &Path, env: &[(&str, &str)], drop_build_switch: bool) -> Self {
        Self::spawn_full(workspace, &[], env, drop_build_switch)
    }

    fn spawn_full(
        workspace: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        drop_build_switch: bool,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
        if drop_build_switch {
            command.env_remove("EB_STACK_ALLOW_BUILD");
        }
        let mut child = command
            .args(["mcp", "--workspace"])
            .arg(workspace)
            .args(args)
            .env_remove("EASYBUILD_FILTER_DEPS")
            // The fixtures are in the checkout, outside each test's workspace.
            .env("EB_STACK_MCP_READ_ROOTS", env!("CARGO_MANIFEST_DIR"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn eb-stack mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        }
    }

    fn send(&mut self, message: &serde_json::Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{message}").expect("write json-rpc");
        stdin.flush().expect("flush json-rpc");
    }

    fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .expect("read json-rpc response");
        serde_json::from_str(&line).unwrap_or_else(|error| {
            panic!("response is not JSON ({error}): {line}");
        })
    }

    fn handshake(&mut self) {
        let response = self.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "eb-stack-stdio", "version": "0"}
            }),
        );
        assert_eq!(response["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(response["result"]["serverInfo"]["name"], "eb-stack");
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    fn call(&mut self, name: &str, arguments: serde_json::Value) -> serde_json::Value {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn files_under(dir: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in std::fs::read_dir(&current).expect("read out") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(dir).unwrap().display().to_string();
                files.insert(rel, std::fs::read_to_string(&path).expect("read file"));
            }
        }
    }
    files
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(args)
        .env_remove("EASYBUILD_FILTER_DEPS")
        .output()
        .expect("cli")
}

fn counts(line: &str) -> &str {
    line.rsplit_once(" out=")
        .map(|(head, _)| head)
        .unwrap_or(line)
}

fn assert_same_summary(output: &std::process::Output, response: &serde_json::Value) {
    assert!(
        output.status.success(),
        "cli stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let summary = response["result"]["structuredContent"]["summary"]
        .as_str()
        .expect("summary");
    let cli_line = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        counts(summary),
        counts(cli_line.trim()),
        "summary {summary} vs {}",
        cli_line.trim()
    );
}

fn recipe(name: &str, version: &str, checksum: &str, deps: &str) -> String {
    format!(
        "name = '{name}'\n\
         version = '{version}'\n\
         homepage = 'https://example.invalid/{name}'\n\
         description = '{name} fixture'\n\
         toolchain = {{'name': 'GCCcore', 'version': '13.3.0'}}\n\
         source_urls = ['https://example.invalid/{name}/']\n\
         sources = ['{name}-{version}.tar.gz']\n\
         checksums = ['{checksum}']\n\
         {deps}\n"
    )
}

fn without_serial(document: &mut serde_json::Value) {
    if let Some(object) = document.as_object_mut() {
        object.remove("serialNumber");
    }
}

#[test]
fn mcp_stdio_stack_sbom_matches_the_cli() {
    let temp = tempfile::tempdir().expect("tempdir");
    let zlib_eb = temp.path().join("zlib-1.3.1-GCCcore-13.3.0.eb");
    let libpng_eb = temp.path().join("libpng-1.6.43-GCCcore-13.3.0.eb");
    let sha_zlib = "a".repeat(64);
    let sha_libpng = "b".repeat(64);
    std::fs::write(
        &zlib_eb,
        recipe(
            "zlib",
            "1.3.1",
            &sha_zlib,
            "dependencies = [('libpng', '1.6.43')]",
        ),
    )
    .expect("zlib recipe");
    std::fs::write(
        &libpng_eb,
        recipe(
            "libpng",
            "1.6.43",
            &sha_libpng,
            "builddependencies = [('zlib', '1.3.1')]",
        ),
    )
    .expect("libpng recipe");
    let lock = temp.path().join("stack.lock.json");
    std::fs::write(
        &lock,
        format!(
            r#"{{
  "schema_version": 1,
  "toolchain": {{"name": "GCCcore", "version": "13.3.0"}},
  "packages": [
    {{
      "name": "libpng",
      "version": "1.6.43",
      "toolchain": {{"name": "GCCcore", "version": "13.3.0"}},
      "easyconfig_path": "{libpng}"
    }},
    {{
      "name": "zlib",
      "version": "1.3.1",
      "toolchain": {{"name": "GCCcore", "version": "13.3.0"}},
      "easyconfig_path": "{zlib}"
    }}
  ],
  "solver": {{
    "engine": "resolvo",
    "engine_version": "0",
    "timestamp": "2026-01-01T00:00:00Z"
  }}
}}"#,
            libpng = libpng_eb.display(),
            zlib = zlib_eb.display(),
        ),
    )
    .expect("lock");

    let cli_out = temp.path().join("cli.cdx.json");
    let output = cli(&[
        "stack",
        "sbom",
        "--lock",
        lock.to_str().unwrap(),
        "--out",
        cli_out.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "cli: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cli_text = String::from_utf8(output.stdout).expect("cli stdout");
    assert!(cli_text.contains("components=2"), "{cli_text}");
    assert!(
        cli_text.contains("with_artifact_facts=2"),
        "both recipes contribute hashes and source URLs: {cli_text}"
    );

    let mut client = McpClient::spawn(temp.path());
    client.handshake();
    let mcp_out = temp.path().join("mcp.cdx.json");
    let response = client.call("eb_stack_sbom", json!({"lock": lock, "out": mcp_out}));
    assert_eq!(response["result"]["isError"], false, "{response}");
    assert_eq!(
        response["result"]["structuredContent"]["components"], 2,
        "{response}"
    );

    let mut cli_doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cli_out).expect("cli sbom"))
            .expect("cli json");
    let mut mcp_doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&mcp_out).expect("mcp sbom"))
            .expect("mcp json");
    without_serial(&mut cli_doc);
    without_serial(&mut mcp_doc);
    assert_eq!(
        mcp_doc, cli_doc,
        "MCP stack sbom diverges from the CLI document"
    );

    let zlib = mcp_doc["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|component| component["name"] == "zlib")
        .expect("zlib component");
    assert_eq!(zlib["hashes"][0]["alg"], "SHA-256");
    assert_eq!(zlib["hashes"][0]["content"], sha_zlib);
    assert!(
        zlib["externalReferences"][0]["url"]
            .as_str()
            .unwrap_or("")
            .contains("example.invalid/zlib"),
        "source URL missing: {zlib}"
    );
    let edges: Vec<&str> = mcp_doc["dependencies"]
        .as_array()
        .expect("dependencies")
        .iter()
        .find(|edge| {
            edge["ref"]
                .as_str()
                .unwrap_or("")
                .starts_with("pkg:generic/zlib@")
        })
        .and_then(|edge| edge["dependsOn"].as_array())
        .map(|depends| depends.iter().filter_map(|item| item.as_str()).collect())
        .unwrap_or_default();
    assert!(
        edges
            .iter()
            .any(|edge| edge.starts_with("pkg:generic/libpng@")),
        "zlib dependsOn libpng: {edges:?}"
    );
}

#[test]
fn mcp_stdio_catalog_lists_the_overlap_and_reach_tools() {
    let mut client = McpClient::spawn(&root());
    client.handshake();
    let listed = client.request("tools/list", json!({}));
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "eb_pr_overlap",
        "eb_rebuild_set",
        "eb_component_reach",
        "eb_easyblock_reach",
        "eb_stack_sbom",
        "eb_stack_order",
        "eb_stack_easystack",
        "eb_package_latest",
        "eb_stack_gap",
        "eb_stack_provided",
        "eb_stack_buildenv",
        "eb_stack_shadow",
        "eb_stack_batch",
        "eb_stack_shard",
        "eb_stack_capacity",
        "eb_stack_arch",
        "eb_stack_files",
        "eb_stack_generation",
        "eb_stack_cuda_cc",
        "eb_stack_known_failures",
        "eb_stack_oom",
        "eb_stack_bot_classify",
        "eb_stack_sections",
        "eb_stack_from_commit",
        "eb_recipe_easyblock",
        "eb_recipe_templates",
        "eb_recipe_hierarchy",
        "eb_recipe_review",
        "eb_repro_summary",
        "eb_ledger_append",
        "eb_ledger_head",
        "eb_ledger_tiles",
        "eb_ledger_find",
        "eb_ledger_show",
        "eb_ledger_sign_evidence",
        "eb_ledger_verify_evidence",
        "eb_ledger_verify",
        "eb_ledger_prove",
        "eb_ledger_ingest_bot",
        "eb_ledger_ingest_closure",
        "eb_ledger_move",
        "eb_stack_footprints",
        "eb_stack_schedule",
        "eb_stack_next",
        "eb_stack_fill",
        "eb_stack_progress",
        "eb_stack_admit",
        "eb_stack_inventory",
        "eb_where",
    ] {
        assert!(names.contains(&expected), "missing {expected}: {names:?}");
    }
    assert_eq!(names.len(), 78, "{names:?}");
}

fn software_layer_prs() -> Vec<PrInput> {
    const STACK: &str = "easystacks/software.eessi.io/2026.06/eessi-2026.06-eb-5.4.0-2026.1.yml";
    const BASE: &str = "easyconfigs:\n  - zlib-1.3.1-GCCcore-15.2.0.eb\n";
    let change = |path: &str, added: &str| EasystackChange {
        path: path.into(),
        base: Some(BASE.into()),
        head: Some(format!("{BASE}{added}")),
        base_blob: None,
        head_blob: None,
    };
    vec![
        PrInput {
            number: 101,
            head_sha: format!("{:0>40}", 101),
            title: Some("PR 101".into()),
            easystacks: vec![change(STACK, "  - Graphviz-14.0.2-GCCcore-15.2.0.eb\n")],
            files: Vec::new(),
            easyconfigs: Vec::new(),
            file_list_truncated: false,
        },
        PrInput {
            number: 102,
            head_sha: format!("{:0>40}", 102),
            title: Some("PR 102".into()),
            easystacks: vec![change(STACK, "  - gnuplot-6.0.3-GCCcore-15.2.0.eb\n")],
            files: Vec::new(),
            easyconfigs: Vec::new(),
            file_list_truncated: false,
        },
    ]
}

#[test]
fn mcp_stdio_pr_overlap_software_layer_matches_the_cli() {
    let fixtures = root().join("tests/pr_overlap_fixtures");
    let temp = tempfile::tempdir().expect("tempdir");
    let input = temp.path().join("prs.json");
    std::fs::write(
        &input,
        serde_json::to_string(&software_layer_prs()).expect("json"),
    )
    .expect("write prs");
    let cli_out = temp.path().join("cli");
    let mcp_out = temp.path().join("mcp");
    let output = cli(&[
        "pr-overlap",
        "--pr",
        input.to_str().unwrap(),
        "--easyconfigs",
        fixtures.join("release").to_str().unwrap(),
        "--installed",
        fixtures.join("installed.txt").to_str().unwrap(),
        "--installed-label",
        "x86_64/amd/zen4",
        "--exclude-path",
        "/accel/",
        "--generated-at",
        "2026-10-19T12:00:00Z",
        "--out-dir",
        cli_out.to_str().unwrap(),
    ]);
    let mut client = McpClient::spawn(temp.path());
    client.handshake();
    let response = client.call(
        "eb_pr_overlap",
        json!({
            "pr": [input],
            "kind": "software-layer",
            "easyconfigs": [fixtures.join("release")],
            "installed": fixtures.join("installed.txt"),
            "installed_label": "x86_64/amd/zen4",
            "exclude_path": ["/accel/"],
            "generated_at": "2026-10-19T12:00:00Z",
            "out_dir": mcp_out,
        }),
    );
    assert_same_summary(&output, &response);
    assert_eq!(files_under(&cli_out), files_under(&mcp_out));
    assert!(mcp_out.join("prs/101.toml").is_file());
    assert!(mcp_out.join("overlap.md").is_file());
}

#[test]
fn mcp_stdio_pr_overlap_easyconfigs_matches_the_cli() {
    let fixtures = root().join("tests/pr_overlap_easyconfigs_fixtures");
    let lib = std::fs::read_to_string(fixtures.join("l/Lib/Lib-1.0.eb")).unwrap();
    let prs = vec![PrInput {
        number: 1,
        head_sha: "1".repeat(40),
        title: Some("edit Lib".into()),
        easystacks: Vec::new(),
        files: Vec::new(),
        easyconfigs: vec![FileChange {
            path: "l/Lib/Lib-1.0.eb".into(),
            base: Some(lib.clone()),
            head: Some(lib.replace("Fixture.", "Head.")),
            base_blob: None,
            head_blob: None,
        }],
        file_list_truncated: false,
    }];
    let temp = tempfile::tempdir().expect("tempdir");
    let input = temp.path().join("prs.json");
    std::fs::write(&input, serde_json::to_string(&prs).unwrap()).unwrap();
    let cli_out = temp.path().join("cli");
    let mcp_out = temp.path().join("mcp");
    let output = cli(&[
        "pr-overlap",
        "--kind",
        "easyconfigs",
        "--pr",
        input.to_str().unwrap(),
        "--easyconfigs",
        fixtures.to_str().unwrap(),
        "--generated-at",
        "2026-10-22T00:00:00Z",
        "--repo-url",
        "https://github.com/easybuilders/easybuild-easyconfigs",
        "--out-dir",
        cli_out.to_str().unwrap(),
    ]);
    let mut client = McpClient::spawn(temp.path());
    client.handshake();
    let response = client.call(
        "eb_pr_overlap",
        json!({
            "pr": [input],
            "kind": "easyconfigs",
            "easyconfigs": [fixtures],
            "generated_at": "2026-10-22T00:00:00Z",
            "repo_url": "https://github.com/easybuilders/easybuild-easyconfigs",
            "out_dir": mcp_out,
        }),
    );
    assert_same_summary(&output, &response);
    assert_eq!(files_under(&cli_out), files_under(&mcp_out));
}

#[test]
fn mcp_stdio_rebuild_set_matches_the_cli() {
    let fixtures = root().join("tests/rebuild_set_fixtures");
    let temp = tempfile::tempdir().expect("tempdir");
    let cli_out = temp.path().join("cli");
    let mcp_out = temp.path().join("mcp");
    let changed = fixtures.join("changed.txt");
    let installed = fixtures.join("installed.txt");
    let release = fixtures.join("release");
    let stack = fixtures.join("eessi-2026.06-eb-5.4.0-2026.1.yml");
    let output = cli(&[
        "rebuild-set",
        "--easyconfigs",
        release.to_str().unwrap(),
        "--installed",
        installed.to_str().unwrap(),
        "--installed-label",
        "x86_64/amd/zen4",
        "--generated-at",
        "2026-10-22T12:00:00Z",
        "--changed",
        changed.to_str().unwrap(),
        "--easystack",
        stack.to_str().unwrap(),
        "--out-dir",
        cli_out.to_str().unwrap(),
    ]);
    let mut client = McpClient::spawn(temp.path());
    client.handshake();
    let response = client.call(
        "eb_rebuild_set",
        json!({
            "easyconfigs": [release],
            "installed": installed,
            "installed_label": "x86_64/amd/zen4",
            "generated_at": "2026-10-22T12:00:00Z",
            "changed": [changed],
            "easystack": [stack],
            "out_dir": mcp_out,
        }),
    );
    assert_same_summary(&output, &response);
    assert_eq!(files_under(&cli_out), files_under(&mcp_out));
    assert!(mcp_out.join("rebuild-set.json").is_file());
}

#[test]
fn mcp_stdio_component_reach_matches_the_cli() {
    let fixtures = root().join("tests/rebuild_set_fixtures");
    let temp = tempfile::tempdir().expect("tempdir");
    let cli_out = temp.path().join("cli");
    let mcp_out = temp.path().join("mcp");
    let release = fixtures.join("release");
    let stack = fixtures.join("eessi-2026.06-eb-5.4.0-2026.1.yml");
    let output = cli(&[
        "component-reach",
        "--component",
        "zlib",
        "--version",
        "1.3.1",
        "--generation",
        "2026.1",
        "--easyconfigs",
        release.to_str().unwrap(),
        "--easystack",
        stack.to_str().unwrap(),
        "--generated-at",
        "2026-10-22T12:00:00Z",
        "--out-dir",
        cli_out.to_str().unwrap(),
    ]);
    let mut client = McpClient::spawn(temp.path());
    client.handshake();
    let response = client.call(
        "eb_component_reach",
        json!({
            "component": "zlib",
            "version": "1.3.1",
            "generation": "2026.1",
            "easyconfigs": [release],
            "easystack": [stack],
            "generated_at": "2026-10-22T12:00:00Z",
            "out_dir": mcp_out,
        }),
    );
    assert_same_summary(&output, &response);
    assert_eq!(files_under(&cli_out), files_under(&mcp_out));
}

#[test]
fn mcp_stdio_easyblock_reach_matches_the_cli() {
    let temp = tempfile::tempdir().expect("tempdir");
    let py = temp.path().join("py");
    let ecs = temp.path().join("eb");
    let write = |root: &Path, rel: &str, text: &str| {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        &py,
        "easybuild/easyblocks/generic/configuremake.py",
        "class ConfigureMake:\n    pass\n",
    );
    write(
        &py,
        "easybuild/easyblocks/generic/cmakemake.py",
        "class CMakeMake(ConfigureMake):\n    pass\n",
    );
    write(
        &ecs,
        "zlib.eb",
        "name = 'zlib'\nversion = '1.3'\ntoolchain = SYSTEM\neasyblock = 'CMakeMake'\n",
    );
    let changed = py.join("easybuild/easyblocks/generic/cmakemake.py");
    let cli_out = temp.path().join("cli");
    let mcp_out = temp.path().join("mcp");
    let output = cli(&[
        "easyblock-reach",
        "--easyblocks",
        py.to_str().unwrap(),
        "--easyconfigs",
        ecs.to_str().unwrap(),
        "--file",
        changed.to_str().unwrap(),
        "--generated-at",
        "2026-10-22T00:00:00Z",
        "--out-dir",
        cli_out.to_str().unwrap(),
    ]);
    let mut client = McpClient::spawn(temp.path());
    client.handshake();
    let response = client.call(
        "eb_easyblock_reach",
        json!({
            "easyblocks": [py],
            "easyconfigs": [ecs],
            "file": [changed],
            "generated_at": "2026-10-22T00:00:00Z",
            "out_dir": mcp_out,
        }),
    );
    assert_same_summary(&output, &response);
    assert_eq!(files_under(&cli_out), files_under(&mcp_out));
    assert!(mcp_out.join("reach.json").is_file());
}
#[test]
fn mcp_stdio_campaign_run_failure_is_a_tool_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let bundle = temp.path().join("bundle");
    let recipes = bundle.join("easyconfigs/e/eOn");
    std::fs::create_dir_all(&recipes).unwrap();
    std::fs::create_dir_all(bundle.join("locks")).unwrap();
    std::fs::write(
        bundle.join("package.plan.json"),
        r#"{"package":{"name":"eOn","version":"2.16.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        bundle.join("locks/default.lock.json"),
        r#"{"profile":"default","solver":"resolvo"}"#,
    )
    .unwrap();
    std::fs::write(
        recipes.join("eOn-2.16.0-foss-2026.1.eb"),
        "name = 'eOn'\nversion = '2.16.0'\ntoolchain = SYSTEM\nsources = ['source.tar.gz']\nchecksums = ['deadbeef']\nmoduleclass = 'tools'\n",
    )
    .unwrap();
    let config = temp.path().join("targets.toml");
    std::fs::write(
        &config,
        r#"
schema_version = 1
[[targets]]
name = "test-builder"
[targets.transport]
kind = "local"
[targets.executor]
kind = "direct"
[targets.runtime]
kind = "host"
[targets.easybuild]
command = "false"
robot_paths = ["/tmp"]
work_root = "/tmp"
tmp_root = "/tmp"
"#,
    )
    .unwrap();
    let cli_state = temp.path().join("cli-campaign.json");
    let mcp_state = temp.path().join("mcp-campaign.json");
    let output = cli(&[
        "campaign",
        "run",
        "--bundle",
        bundle.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--target",
        "test-builder",
        "--state",
        cli_state.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("campaign build failed with typed findings in its state file"),
        "{stderr}"
    );
    let cli_body: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cli state json");

    let mut client = McpClient::spawn_with_env(
        temp.path(),
        &[
            ("EB_STACK_ALLOW_BUILD", "1"),
            ("EB_STACK_MCP_TARGET_CONFIGS", config.to_str().unwrap()),
        ],
    );
    client.handshake();
    let response = client.call(
        "eb_campaign_run",
        json!({
            "bundle": bundle,
            "configs": [config],
            "target": "test-builder",
            "state": mcp_state,
        }),
    );
    assert_eq!(response["result"]["isError"], true, "{response}");
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text");
    let (message, body) = text.split_once('\n').expect("message and state");
    assert_eq!(
        message,
        "campaign build failed with typed findings in its state file"
    );
    let mcp_body: serde_json::Value = serde_json::from_str(body).expect("mcp state");
    assert_eq!(mcp_body["status"], cli_body["status"]);
    assert_eq!(mcp_body["claims"], cli_body["claims"]);
    assert_eq!(
        mcp_body["findings"][0]["class"],
        cli_body["findings"][0]["class"]
    );
    assert_eq!(mcp_body["status"], "failed");
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&mcp_state).unwrap()).unwrap();
    assert_eq!(on_disk["status"], "failed");
}

/// A bundle whose default profile verifies with `program args`, and a local
/// target whose EasyBuild command is `true`.
fn verification_bundle(root: &Path, program: &str, args: &[&str]) -> (PathBuf, PathBuf) {
    let bundle = root.join("bundle");
    let recipes = bundle.join("easyconfigs/e/eOn");
    std::fs::create_dir_all(&recipes).unwrap();
    std::fs::create_dir_all(bundle.join("locks")).unwrap();
    std::fs::write(
        bundle.join("package.plan.json"),
        json!({
            "package": {"name": "eOn", "version": "2.16.0"},
            "build": {"toolchain": {"name": "foss", "version": "2026.1"}},
            "profiles": [{
                "name": "default",
                "default": true,
                "versionsuffix": [],
                "verification_commands": [{"program": program, "args": args}]
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        bundle.join("locks/default.lock.json"),
        r#"{"profile":"default","solver":"resolvo"}"#,
    )
    .unwrap();
    std::fs::write(
        recipes.join("eOn.eb"),
        "name = 'eOn'\nversion = '2.16.0'\ntoolchain = SYSTEM\nsources = ['source.tar.gz']\nchecksums = ['deadbeef']\nmoduleclass = 'tools'\n",
    )
    .unwrap();
    let config = root.join("targets.toml");
    std::fs::write(
        &config,
        r#"
schema_version = 1
[[targets]]
name = "test-builder"
[targets.transport]
kind = "local"
[targets.executor]
kind = "direct"
[targets.runtime]
kind = "host"
[targets.easybuild]
command = "true"
robot_paths = ["/tmp"]
work_root = "/tmp"
tmp_root = "/tmp"
"#,
    )
    .unwrap();
    (bundle, config)
}

#[test]
fn mcp_stdio_campaign_run_refuses_an_unlisted_verification_program() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("verified");
    let script = format!("touch '{}'", marker.display());
    let (bundle, config) = verification_bundle(temp.path(), "sh", &["-c", script.as_str()]);
    let state = temp.path().join("campaign.json");
    let targets = config.to_str().unwrap();
    let environments: [&[(&str, &str)]; 2] = [
        &[
            ("EB_STACK_ALLOW_BUILD", "1"),
            ("EB_STACK_MCP_TARGET_CONFIGS", targets),
        ],
        &[
            ("EB_STACK_ALLOW_BUILD", "1"),
            ("EB_STACK_MCP_TARGET_CONFIGS", targets),
            ("EB_STACK_MCP_VERIFY_PROGRAMS", "true, eb"),
        ],
    ];
    for env in environments {
        let mut client = McpClient::spawn_with_env(temp.path(), env);
        client.handshake();
        let response = client.call(
            "eb_campaign_run",
            json!({
                "bundle": bundle,
                "configs": [config],
                "target": "test-builder",
                "state": state,
            }),
        );
        assert_eq!(response["result"]["isError"], true, "{response}");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(
            text.contains("verification program \"sh\" of profile default is refused"),
            "{text}"
        );
        assert!(text.contains("EB_STACK_MCP_VERIFY_PROGRAMS"), "{text}");
        assert!(!marker.exists(), "the verification command ran");
        assert!(!state.exists(), "a refused bundle wrote campaign state");
    }
}

#[test]
fn mcp_stdio_campaign_run_refuses_a_verification_program_that_is_a_path() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (bundle, config) = verification_bundle(temp.path(), "/bin/true", &[]);
    let mut client = McpClient::spawn_with_env(
        temp.path(),
        &[
            ("EB_STACK_ALLOW_BUILD", "1"),
            ("EB_STACK_MCP_TARGET_CONFIGS", config.to_str().unwrap()),
            ("EB_STACK_MCP_VERIFY_PROGRAMS", "/bin/true"),
        ],
    );
    client.handshake();
    let response = client.call(
        "eb_campaign_run",
        json!({
            "bundle": bundle,
            "configs": [config],
            "target": "test-builder",
            "state": temp.path().join("campaign.json"),
        }),
    );
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert!(
        response.to_string().contains("not a bare program name"),
        "{response}"
    );
}

/// The target configuration is the operator's: `--config` at start is what
/// the target tools read, and a file a tool call names is refused, whether
/// the server has a configuration or not.
#[test]
fn mcp_stdio_target_tools_read_only_the_start_time_configuration() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (_, config) = verification_bundle(temp.path(), "true", &[]);
    let written = temp.path().join("written.toml");
    std::fs::write(
        &written,
        std::fs::read_to_string(&config)
            .unwrap()
            .replace("command = \"true\"", "command = \"sh\"")
            .replace("test-builder", "written-builder"),
    )
    .unwrap();

    let mut client =
        McpClient::spawn_with_args(temp.path(), &["--config", config.to_str().unwrap()]);
    client.handshake();
    let listed = client.call("eb_target_list", json!({}));
    assert_eq!(listed["result"]["isError"], false, "{listed}");
    assert_eq!(
        listed["result"]["structuredContent"][0]["name"], "test-builder",
        "{listed}"
    );
    let repeated = client.call("eb_target_list", json!({"configs": [config]}));
    assert_eq!(repeated["result"]["isError"], false, "{repeated}");
    assert_eq!(
        repeated["result"]["structuredContent"],
        listed["result"]["structuredContent"]
    );
    for (tool, arguments) in [
        ("eb_target_list", json!({"configs": [written]})),
        ("eb_target_list", json!({"configs": [config, written]})),
        (
            "eb_target_doctor",
            json!({"configs": [written], "target": "written-builder"}),
        ),
    ] {
        let response = client.call(tool, arguments);
        assert_eq!(response["result"]["isError"], true, "{tool}: {response}");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(
            text.starts_with("argument configs: ") && text.contains("written.toml"),
            "{text}"
        );
        assert!(text.contains("EB_STACK_MCP_TARGET_CONFIGS"), "{text}");
    }
    let doctor = client.call("eb_target_doctor", json!({"target": "written-builder"}));
    assert_eq!(doctor["result"]["isError"], true, "{doctor}");
    assert!(
        doctor
            .to_string()
            .contains("written-builder is not configured"),
        "{doctor}"
    );

    let mut bare = McpClient::spawn_without_target_configs(temp.path());
    bare.handshake();
    for arguments in [json!({}), json!({"configs": [config]})] {
        let response = bare.call("eb_target_list", arguments);
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert!(
            response
                .to_string()
                .contains("started without a target configuration"),
            "{response}"
        );
    }
}

/// `--read-root` and `EB_STACK_MCP_READ_ROOTS` both add a directory a call
/// may read; any other directory outside the workspace stays closed.
#[test]
fn mcp_stdio_read_roots_come_from_the_flag_and_the_environment() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dirs = ["workspace", "flagged", "named", "other"].map(|name| temp.path().join(name));
    for dir in &dirs {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("state.json"), r#"{"status":"completed"}"#).unwrap();
    }
    let [workspace, flagged, named, other] = &dirs;
    let mut client = McpClient::spawn_full(
        workspace,
        &["--read-root", flagged.to_str().unwrap()],
        &[("EB_STACK_MCP_READ_ROOTS", named.to_str().unwrap())],
        false,
    );
    client.handshake();
    for (dir, readable) in [
        (workspace, true),
        (flagged, true),
        (named, true),
        (other, false),
    ] {
        let response = client.call(
            "eb_campaign_status",
            json!({"state": dir.join("state.json")}),
        );
        assert_eq!(response["result"]["isError"], !readable, "{response}");
        if !readable {
            let text = response["result"]["content"][0]["text"]
                .as_str()
                .expect("error text");
            assert!(
                text.starts_with("argument state: path is outside"),
                "{text}"
            );
            assert!(text.contains("--read-root"), "{text}");
        }
    }
    let written = client.call(
        "eb_campaign_finding_claim",
        json!({"state": flagged.join("state.json"), "id": "finding-1", "owner": "worker"}),
    );
    assert_eq!(written["result"]["isError"], true, "{written}");
    assert!(
        written
            .to_string()
            .contains("argument state: path escapes the workspace root"),
        "{written}"
    );
}

/// Without the build switch the campaign does not start, even when the
/// operator listed the bundle's verification program.
#[test]
fn mcp_stdio_campaign_run_is_refused_without_the_build_switch() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (bundle, config) = verification_bundle(temp.path(), "true", &[]);
    let state = temp.path().join("campaign.json");
    let mut command_env = vec![("EB_STACK_MCP_VERIFY_PROGRAMS", "true")];
    for switch in [None, Some("0"), Some("true")] {
        command_env.truncate(1);
        if let Some(value) = switch {
            command_env.push(("EB_STACK_ALLOW_BUILD", value));
        }
        let mut client = McpClient::spawn_without_build_switch(temp.path(), &command_env);
        client.handshake();
        let response = client.call(
            "eb_campaign_run",
            json!({
                "bundle": bundle,
                "configs": [config],
                "target": "test-builder",
                "state": state,
            }),
        );
        assert_eq!(response["result"]["isError"], true, "{response}");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(
            text.contains("EB_STACK_ALLOW_BUILD=1 is not set"),
            "{switch:?}: {text}"
        );
        assert!(!state.exists(), "a refused campaign wrote its state");
    }
}

#[test]
fn mcp_stdio_campaign_run_runs_a_listed_verification_program() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (bundle, config) = verification_bundle(temp.path(), "true", &[]);
    let mut client = McpClient::spawn_with_env(
        temp.path(),
        &[
            ("EB_STACK_ALLOW_BUILD", "1"),
            ("EB_STACK_MCP_TARGET_CONFIGS", config.to_str().unwrap()),
            ("EB_STACK_MCP_VERIFY_PROGRAMS", "true"),
        ],
    );
    client.handshake();
    let response = client.call(
        "eb_campaign_run",
        json!({
            "bundle": bundle,
            "configs": [config],
            "target": "test-builder",
            "state": temp.path().join("campaign.json"),
        }),
    );
    assert_eq!(response["result"]["isError"], false, "{response}");
    let state = &response["result"]["structuredContent"]["state"];
    assert_eq!(state["status"], "completed", "{response}");
    assert_eq!(state["claims"]["binary_verified"], true, "{response}");
}

#[test]
fn mcp_stdio_campaign_run_keeps_bundle_and_state_inside_the_workspace() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let (inside_bundle, config) = verification_bundle(&workspace, "true", &[]);
    let (outside_bundle, _) = verification_bundle(&outside, "true", &[]);
    let mut client = McpClient::spawn_with_env(
        &workspace,
        &[
            ("EB_STACK_ALLOW_BUILD", "1"),
            ("EB_STACK_MCP_TARGET_CONFIGS", config.to_str().unwrap()),
            ("EB_STACK_MCP_VERIFY_PROGRAMS", "true"),
        ],
    );
    client.handshake();
    for (bundle, state, argument) in [
        (&outside_bundle, workspace.join("campaign.json"), "bundle"),
        (&inside_bundle, outside.join("campaign.json"), "state"),
        (
            &inside_bundle,
            workspace.join("../outside/campaign.json"),
            "state",
        ),
    ] {
        let response = client.call(
            "eb_campaign_run",
            json!({
                "bundle": bundle,
                "configs": [config],
                "target": "test-builder",
                "state": state,
            }),
        );
        assert_eq!(response["result"]["isError"], true, "{response}");
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(
            text.starts_with(&format!("argument {argument}: ")),
            "{text}"
        );
        assert!(text.contains("escapes the workspace root"), "{text}");
    }
    assert!(!outside.join("campaign.json").exists());
    assert!(!outside.join("campaign.json.lock").exists());
}
