use std::path::PathBuf;
use std::process::Command;

#[test]
fn recipe_templates_help_requires_export_or_name_and_version() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let help = Command::new(binary)
        .args(["recipe", "templates", "--help"])
        .output()
        .expect("templates help");
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).expect("utf8 help");
    assert!(
        stdout.contains("`--export` prints the constant table"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("Without a name and version this prints the spec"),
        "{stdout}"
    );
    let bare = Command::new(binary)
        .args(["recipe", "templates"])
        .output()
        .expect("bare templates");
    assert!(!bare.status.success());
    let err = String::from_utf8_lossy(&bare.stderr);
    assert!(err.contains("--name, or --export"), "{err}");
}

#[test]
fn recipe_lint_json_marks_escaped_percent_entries_as_info() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let temp = tempfile::tempdir().expect("tempdir");
    let recipe = temp.path().join("escaped.eb");
    std::fs::write(
        &recipe,
        "local_path = 'bin'\npostinstallcmds = ['echo %s \"%%(installdir)s\"' % local_path]\neasyblock = 'Bundle'\nname = 'escaped'\nversion = '1.0'\nhomepage = 'https://example.invalid/escaped'\ndescription = 'synthetic'\ntoolchain = SYSTEM\n",
    )
    .expect("write recipe");
    let output = Command::new(binary)
        .env("EB_STACK_EB", "none")
        .args(["recipe", "lint", recipe.to_str().expect("utf8 path")])
        .output()
        .expect("recipe lint");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let body: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    let style = body["style"].as_array().expect("style");
    let percent = style
        .iter()
        .find(|item| item["code"] == "EB_FMT_PERCENT")
        .unwrap_or_else(|| panic!("no EB_FMT_PERCENT: {stdout}"));
    assert_eq!(percent["info"], true, "{percent}");
    assert_eq!(body["clean"], true, "{body}");
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn command_surface_is_namespaced_without_flat_legacy_aliases() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let help = Command::new(binary)
        .arg("--help")
        .output()
        .expect("run help");
    assert!(help.status.success());
    let stdout = String::from_utf8_lossy(&help.stdout);
    for namespace in ["package", "recipe", "stack", "target", "campaign", "mcp"] {
        assert!(stdout.contains(namespace), "missing {namespace}: {stdout}");
    }

    let legacy = Command::new(binary)
        .args(["ingest", "--help"])
        .output()
        .expect("run legacy command");
    assert!(
        !legacy.status.success(),
        "legacy ingest alias must be removed"
    );
}

#[test]
fn package_plan_cli_writes_the_canonical_bundle() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        r#"
package:
  name: eon
  version: 2.16.0
source:
  url: https://example.invalid/eon-2.16.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
requirements:
  host:
    - zlib >=1.2
"#,
    )
    .expect("source");
    let package_config = temp.path().join("package.toml");
    std::fs::write(
        &package_config,
        r#"
schema_version = 1
[package]
name = "eOn"
[[profiles]]
name = "default"
default = true
config_options = ["-Dwith_cli=true"]
"#,
    )
    .expect("package config");
    let stack = temp.path().join("stack.toml");
    std::fs::write(
        &stack,
        r#"
schema_version = 1
name = "site"
[toolchain]
name = "foss"
version = "2026.1"
[[pins]]
name = "zlib"
version_requirement = "==1.2"
mode = "preferred"
"#,
    )
    .expect("stack");
    let robot = temp.path().join("robot");
    std::fs::create_dir(&robot).expect("robot");
    std::fs::write(
        robot.join("zlib-1.2-foss-2026.1.eb"),
        "name = 'zlib'\nversion = '1.2'\ntoolchain = {'name': 'foss', 'version': '2026.1'}\n",
    )
    .expect("candidate");
    let output = temp.path().join("output");

    let result = Command::new(binary)
        .args([
            "package",
            "plan",
            "--source",
            source.to_str().unwrap(),
            "--format",
            "conda-forge",
            "--toolchain",
            "foss/2026.1",
            "--package-config",
            package_config.to_str().unwrap(),
            "--source-checksum",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--easyconfigs",
            robot.to_str().unwrap(),
            "--stack-policy",
            stack.to_str().unwrap(),
            "--out-dir",
            output.to_str().unwrap(),
        ])
        .output()
        .expect("package plan");
    assert!(
        result.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(output.join("package.plan.json").is_file());
    assert!(output.join("package.sbom.cdx.json").is_file());
    assert!(output.join("locks/default.lock.json").is_file());
    assert!(output
        .join("easyconfigs/e/eOn/eOn-2.16.0-foss-2026.1.eb")
        .is_file());
    let recipe =
        std::fs::read_to_string(output.join("easyconfigs/e/eOn/eOn-2.16.0-foss-2026.1.eb"))
            .expect("emitted recipe");
    assert!(recipe.contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
}

#[test]
fn package_plan_reuses_robot_roots_for_cross_generation_bumps() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("alpha.yaml");
    std::fs::write(
        &source,
        r#"package:
  name: alpha
  version: "1.0"
source:
  url: https://example.invalid/alpha-1.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
requirements:
  host:
    - bravo >=1.5
"#,
    )
    .expect("source");
    let stack = temp.path().join("stack.toml");
    std::fs::write(
        &stack,
        r#"schema_version = 1
name = "site"
[toolchain]
name = "foss"
version = "2026.1"
"#,
    )
    .expect("stack");
    let robot = temp.path().join("robot");
    std::fs::create_dir(&robot).expect("robot");
    std::fs::write(
        robot.join("bravo-1.5-foss-2023b.eb"),
        "name = 'bravo'\n\
         version = '1.5'\n\
         homepage = 'https://example.invalid/bravo'\n\
         description = 'synthetic'\n\
         toolchain = {'name': 'foss', 'version': '2023b'}\n\
         sources = ['bravo-1.5.tar.gz']\n\
         checksums = ['bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb']\n\
         moduleclass = 'lib'\n",
    )
    .expect("source easyconfig");
    let output = temp.path().join("output");
    let result = Command::new(binary)
        .args([
            "package",
            "plan",
            "--source",
            source.to_str().unwrap(),
            "--format",
            "conda-forge",
            "--toolchain",
            "foss/2026.1",
            "--easyconfigs",
            robot.to_str().unwrap(),
            "--stack-policy",
            stack.to_str().unwrap(),
            "--out-dir",
            output.to_str().unwrap(),
        ])
        .output()
        .expect("package plan");
    assert!(
        result.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(output.join("closure.plan.json").is_file());
    assert!(output
        .join("easyconfigs/b/bravo/bravo-1.5-foss-2026.1.eb")
        .is_file());
}

#[test]
fn package_plan_cli_closes_catalog_backed_robot_holes() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let temp = tempfile::tempdir().expect("tempdir");
    let root_source = temp.path().join("alpha.yaml");
    std::fs::write(
        &root_source,
        r#"
package:
  name: alpha
  version: "1.0"
source:
  url: https://example.invalid/alpha-1.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
requirements:
  host:
    - bravo >=1.0
"#,
    )
    .expect("root source");
    let companion_source = temp.path().join("bravo.yaml");
    std::fs::write(
        &companion_source,
        r#"
package:
  name: bravo
  version: "1.5"
source:
  url: https://example.invalid/bravo-1.5.tar.gz
  sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
"#,
    )
    .expect("companion source");
    let catalog = temp.path().join("catalog.toml");
    std::fs::write(
        &catalog,
        r#"
schema_version = 1

[[packages]]
name = "bravo"
version = "1.5"
source = "bravo.yaml"
format = "conda-forge"
profile = "default"
toolchain = { name = "foss", version = "2026.1" }
"#,
    )
    .expect("catalog");
    let stack = temp.path().join("stack.toml");
    std::fs::write(
        &stack,
        r#"
schema_version = 1
name = "site"
[toolchain]
name = "foss"
version = "2026.1"
"#,
    )
    .expect("stack");
    let robot = temp.path().join("robot");
    std::fs::create_dir(&robot).expect("robot");
    let output = temp.path().join("output");

    let result = Command::new(binary)
        .args([
            "package",
            "plan",
            "--source",
            root_source.to_str().unwrap(),
            "--format",
            "conda-forge",
            "--toolchain",
            "foss/2026.1",
            "--easyconfigs",
            robot.to_str().unwrap(),
            "--stack-policy",
            stack.to_str().unwrap(),
            "--package-catalog",
            catalog.to_str().unwrap(),
            "--out-dir",
            output.to_str().unwrap(),
        ])
        .output()
        .expect("package closure plan");
    assert!(
        result.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );

    let root_recipe = "easyconfigs/a/alpha/alpha-1.0-foss-2026.1.eb";
    let companion_recipe = "easyconfigs/b/bravo/bravo-1.5-foss-2026.1.eb";
    assert!(output.join(root_recipe).is_file());
    assert!(output.join(companion_recipe).is_file());
    assert!(output.join("package.plan.json").is_file());
    assert!(output.join("package.sbom.cdx.json").is_file());
    assert!(output.join("locks/default.lock.json").is_file());
    assert!(output
        .join("packages/bravo-1.5-foss-2026.1/package.plan.json")
        .is_file());
    assert!(output
        .join("packages/bravo-1.5-foss-2026.1/package.sbom.cdx.json")
        .is_file());
    assert!(output
        .join("packages/bravo-1.5-foss-2026.1/locks/default.lock.json")
        .is_file());
    assert!(output.join("closure.plan.json").is_file());
    assert!(output.join("closure.sbom.cdx.json").is_file());

    let build_order: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(output.join("build-order.json")).expect("build order"),
    )
    .expect("build-order JSON");
    assert_eq!(
        build_order["recipes"],
        serde_json::json!([companion_recipe, root_recipe])
    );
    let aggregate_sbom: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(output.join("closure.sbom.cdx.json")).expect("aggregate SBOM"),
    )
    .expect("aggregate SBOM JSON");
    let component_names = aggregate_sbom["components"]
        .as_array()
        .expect("aggregate components")
        .iter()
        .filter_map(|component| component["name"].as_str())
        .collect::<Vec<_>>();
    assert!(component_names.contains(&"alpha"));
    assert!(component_names.contains(&"bravo"));
}

#[test]
fn package_bump_cli_writes_an_sbom_resolvo_bundle() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let source = root.join("tests/repro_fixtures/gromacs/GROMACS-2024.4-foss-2023b.eb");
    let robot = root.join("tests/repro_fixtures/universe_foss_2024a");
    let temp = tempfile::tempdir().expect("tempdir");
    let output = temp.path().join("bundle");

    let result = Command::new(binary)
        .args([
            "package",
            "bump",
            "--source",
            source.to_str().unwrap(),
            "--toolchain",
            "foss/2024a",
            "--easyconfigs",
            robot.to_str().unwrap(),
            "--out-dir",
            output.to_str().unwrap(),
        ])
        .output()
        .expect("package bump");
    assert!(
        result.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(output.join("package.plan.json").is_file());
    assert!(output.join("package.sbom.cdx.json").is_file());
    assert!(output.join("locks/default.lock.json").is_file());
    assert!(output
        .join("easyconfigs/g/GROMACS/GROMACS-2024.4-foss-2024a.eb")
        .is_file());
}

/// An overlay that is not a full robot has to name the missing package and
/// the flag that supplies an upstream easyconfigs tree. The eOn recipe's
/// `compiler('rust')` is a build dependency on Rust, which neither fixture
/// tree carries, so Rust is the first hole named.
#[test]
fn overlay_plan_without_build_tools_names_an_upstream_easyconfigs_tree() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = tempfile::tempdir().expect("tempdir");
    let result = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["package", "plan", "--source"])
        .arg(root.join("fixtures/foreign_ingest/conda_eon/recipe.yaml"))
        .args([
            "--format",
            "conda-forge",
            "--toolchain",
            "foss/2026.1",
            "--package-config",
        ])
        .arg(root.join("examples/packages/common.toml"))
        .arg("--package-config")
        .arg(root.join("examples/packages/eon.toml"))
        .arg("--easyconfigs")
        .arg(root.join("fixtures/eon_core_rgpot/easyconfigs"))
        .arg("--easyconfigs")
        .arg(root.join("fixtures/eon_foss_2026_1/easyconfigs"))
        .arg("--stack-policy")
        .arg(root.join("examples/stacks/eon-foss-2026.1.toml"))
        .arg("--out-dir")
        .arg(output.path())
        .output()
        .expect("package plan");
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!result.status.success(), "{err}");
    assert!(err.contains("no package source for Rust"), "{err}");
    assert!(err.contains("--easyconfigs"), "{err}");
    assert!(err.contains("scripts/fetch-upstream-trees.sh"), "{err}");
    assert!(err.contains("fixtures/eon_core_rgpot/easyconfigs"), "{err}");
}

/// A foreign plan must lock the generation's CMake, not the SYSTEM bootstrap,
/// when both are in the robot. recipe check rejects the SYSTEM module.
#[test]
fn plan_prefers_generation_cmake_over_the_system_bootstrap() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        r#"
package:
  name: widget
  version: 1.0.0
source:
  url: https://example.invalid/widget-1.0.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
requirements:
  host:
    - cmake
"#,
    )
    .expect("source");
    let robot = temp.path().join("robot");
    std::fs::create_dir(&robot).expect("robot");
    std::fs::write(
        robot.join("CMake-3.18.4.eb"),
        "name = 'CMake'\nversion = '3.18.4'\ntoolchain = SYSTEM\n",
    )
    .expect("system cmake");
    std::fs::write(
        robot.join("CMake-3.31.11-GCCcore-15.2.0.eb"),
        "name = 'CMake'\nversion = '3.31.11'\n\
         toolchain = {'name': 'GCCcore', 'version': '15.2.0'}\n",
    )
    .expect("generation cmake");
    let stack = temp.path().join("stack.toml");
    std::fs::write(
        &stack,
        "schema_version = 1\nname = \"site\"\n[toolchain]\nname = \"foss\"\nversion = \"2026.1\"\n",
    )
    .expect("stack");
    let output = temp.path().join("out");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let result = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["package", "plan", "--source"])
        .arg(&source)
        .args([
            "--format",
            "conda-forge",
            "--toolchain",
            "foss/2026.1",
            "--package-config",
        ])
        .arg(root.join("examples/packages/common.toml"))
        .arg("--easyconfigs")
        .arg(&robot)
        .arg("--stack-policy")
        .arg(&stack)
        .arg("--out-dir")
        .arg(&output)
        .output()
        .expect("package plan");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.status.success(), "{text}");
    let recipe =
        std::fs::read_to_string(output.join("easyconfigs/w/widget/widget-1.0.0-foss-2026.1.eb"))
            .expect("recipe");
    assert!(recipe.contains("('CMake', '3.31.11')"), "{recipe}");
    assert!(!recipe.contains("3.18.4"), "{recipe}");
}

#[test]
fn recipe_hierarchy_export_adds_the_synthetic_rule() {
    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let plain = Command::new(binary)
        .args(["recipe", "hierarchy"])
        .output()
        .expect("recipe hierarchy");
    assert!(
        plain.status.success(),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let plain_json: serde_json::Value =
        serde_json::from_slice(&plain.stdout).expect("plain hierarchy json");
    assert!(
        plain_json.get("synthetic").is_none(),
        "the plain command is the generation lookup:\n{plain_json}"
    );
    let generations = plain_json["generations"].as_array().expect("generations");
    let foss = generations
        .iter()
        .find(|generation| {
            generation["parent"]["name"] == "foss" && generation["parent"]["version"] == "2025a"
        })
        .expect("foss/2025a");
    let members = foss["members"].as_array().expect("members");
    assert_eq!(members.first().expect("first")["name"], "system");
    assert_eq!(members.last().expect("last")["name"], "foss");

    let exported = Command::new(binary)
        .args(["recipe", "hierarchy", "--export"])
        .output()
        .expect("recipe hierarchy --export");
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let export_json: serde_json::Value =
        serde_json::from_slice(&exported.stdout).expect("exported hierarchy json");
    assert_eq!(export_json["generations"], plain_json["generations"]);
    let synthetic = export_json["synthetic"]
        .as_array()
        .expect("synthetic rules");
    assert!(
        synthetic.iter().any(|row| row["name"] == "GCCcore"),
        "{export_json}"
    );
    assert!(
        synthetic.iter().any(|row| row["name"] == "GCC"),
        "{export_json}"
    );
}

#[test]
fn recipe_check_file_roots_match_directories_and_preserve_later_precedence() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    let body = "easyblock = 'Bundle'\nname = 'Widget'\nversion = '1'\nhomepage = 'https://example.invalid/widget'\ndescription = 'Robot root fixture'\ntoolchain = SYSTEM\nsources = ['Widget-1.tar.gz']\nchecksums = ['deadbeef']\ndependencies = [('Dep', '1')]\nmoduleclass = 'tools'\n";
    let recipe = first.join("Widget-1.eb");
    let overlay = second.join("Widget-1.eb");
    std::fs::write(&recipe, body).unwrap();
    std::fs::write(&overlay, body).unwrap();
    std::fs::write(
        first.join("Dep-1.eb"),
        "name = 'Dep'\nversion = '1'\ntoolchain = SYSTEM\n",
    )
    .unwrap();
    let run = |roots: &[&std::path::Path]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
        cmd.current_dir(&first)
            .args(["recipe", "check", "--strict", "--recipe"])
            .arg(&recipe);
        for root in roots {
            cmd.arg("--easyconfigs").arg(root);
        }
        cmd.output().unwrap()
    };
    let directory = run(&[&first]);
    assert!(
        directory.status.success(),
        "{}",
        String::from_utf8_lossy(&directory.stderr)
    );
    for root in [recipe.as_path(), std::path::Path::new("Widget-1.eb")] {
        let file = run(&[root]);
        assert!(
            file.status.success(),
            "{}",
            String::from_utf8_lossy(&file.stderr)
        );
        assert_eq!(file.stdout, directory.stdout);
        assert_eq!(file.stderr, directory.stderr);
    }
    let directories = run(&[&first, &second]);
    assert!(!directories.status.success());
    assert!(String::from_utf8_lossy(&directories.stdout).contains("EB_MAINT_DUPLICATE_UPSTREAM"));
    for roots in [
        [recipe.as_path(), overlay.as_path()],
        [recipe.as_path(), second.as_path()],
        [first.as_path(), overlay.as_path()],
    ] {
        let files = run(&roots);
        assert_eq!(files.status.code(), directories.status.code());
        assert_eq!(files.stdout, directories.stdout);
        assert_eq!(files.stderr, directories.stderr);
        let reversed = run(&[roots[1], roots[0]]);
        assert!(
            reversed.status.success(),
            "{}",
            String::from_utf8_lossy(&reversed.stderr)
        );
        assert_eq!(reversed.stdout, directory.stdout);
    }
}

#[cfg(unix)]
#[test]
fn recipe_lint_treats_an_empty_eb_stack_eb_as_unset() {
    use std::os::unix::fs::PermissionsExt;

    let binary = env!("CARGO_BIN_EXE_eb-stack");
    let temp = tempfile::tempdir().expect("tempdir");
    let bin = temp.path().join("bin");
    std::fs::create_dir(&bin).expect("bin dir");
    let fake = bin.join("eb");
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").expect("fake eb");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let recipe = temp.path().join("plain.eb");
    std::fs::write(
        &recipe,
        "easyblock = 'Bundle'\nname = 'plain'\nversion = '1.0'\nhomepage = 'https://example.invalid/plain'\ndescription = 'synthetic'\ntoolchain = SYSTEM\n",
    )
    .expect("write recipe");
    let output = Command::new(binary)
        .env("EB_STACK_EB", "")
        .env("PATH", &bin)
        .args(["recipe", "lint", recipe.to_str().expect("utf8 path")])
        .output()
        .expect("recipe lint");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let body: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
    assert_eq!(body["check_contrib"]["ran"], true, "{body}");
}
