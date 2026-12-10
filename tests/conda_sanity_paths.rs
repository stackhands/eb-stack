//! A conda-forge recipe's own install tests become EasyBuild
//! `sanity_check_paths`. Without them a header-only library such as quill
//! falls back to EasyBuild's default check for a non-empty `bin/`, and fails.

use eb_stack::package::{EasyconfigValue, PackagePlan, StackPolicy, STACK_POLICY_SCHEMA_VERSION};
use eb_stack::package_config::PackageConfigLayer;
use eb_stack::{
    inspect_new_package, parse_foreign_str, plan_new_package, ForeignFormat, NewPackageRequest,
    Toolchain,
};
use std::path::{Path, PathBuf};

fn quill() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/foreign_ingest/conda_quill/meta.yaml")
}

fn toolchain() -> Toolchain {
    Toolchain {
        name: "foss".into(),
        version: "2026.1".into(),
    }
}

fn sanity(plan: &PackagePlan) -> Option<(Vec<String>, Vec<String>)> {
    let EasyconfigValue::Table(paths) =
        plan.build.easyconfig_parameters.get("sanity_check_paths")?
    else {
        return None;
    };
    let strings = |key: &str| match paths.get(key) {
        Some(EasyconfigValue::List(items)) => items
            .iter()
            .filter_map(|item| match item {
                EasyconfigValue::String(text) => Some(text.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    Some((strings("files"), strings("dirs")))
}

fn default_sanity_residual(plan: &PackagePlan) -> bool {
    plan.residuals
        .iter()
        .any(|residual| residual.id == "sanity:default-bin-lib")
}

fn robot(root: &Path) -> PathBuf {
    let robot = root.join("robot");
    std::fs::create_dir_all(&robot).expect("robot");
    for (name, version) in [("CMake", "4.0.3"), ("make", "4.4.1")] {
        std::fs::write(
            robot.join(format!("{name}-{version}-GCCcore-15.2.0.eb")),
            format!(
                "name = '{name}'\nversion = '{version}'\n\
                 toolchain = {{'name': 'GCCcore', 'version': '15.2.0'}}\n"
            ),
        )
        .expect("robot candidate");
    }
    robot
}

#[test]
fn quill_unix_test_commands_become_sanity_check_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let bundle = plan_new_package(&NewPackageRequest {
        source: quill(),
        format: Some(ForeignFormat::CondaForge),
        toolchain: toolchain(),
        source_checksums: Vec::new(),
        package_layers: Vec::new(),
        package_index: Default::default(),
        easyconfig_roots: vec![robot(temp.path())],
        stack_policy: StackPolicy {
            schema_version: STACK_POLICY_SCHEMA_VERSION,
            name: "quill".into(),
            toolchain: toolchain(),
            pins: Vec::new(),
            exclusions: Vec::new(),
        },
    })
    .expect("plan quill");

    let (files, dirs) = sanity(&bundle.plan).expect("sanity_check_paths from the tests");
    assert_eq!(files, ["include/quill/Frontend.h"]);
    assert_eq!(dirs, ["include/quill"]);
    assert!(
        !default_sanity_residual(&bundle.plan),
        "{:?}",
        bundle.plan.residuals
    );
    let text = &bundle.easyconfigs[0].text;
    assert!(text.contains("sanity_check_paths"), "{text}");
    assert!(text.contains("'include/quill/Frontend.h'"), "{text}");
    assert!(
        !text.contains("LIBRARY_PREFIX"),
        "the [win] line is dropped:\n{text}"
    );
}

#[test]
fn a_package_config_sanity_check_paths_wins_over_the_tests() {
    let layer = PackageConfigLayer::from_toml_str(
        "schema_version = 1\n\n[build.easyconfig_parameters]\n\
         sanity_check_paths = { files = [\"include/quill/Backend.h\"], dirs = [] }\n",
    )
    .expect("layer");
    let (plan, _) = inspect_new_package(
        &quill(),
        Some(ForeignFormat::CondaForge),
        &toolchain(),
        &[layer],
    )
    .expect("inspect quill");
    let (files, dirs) = sanity(&plan).expect("sanity_check_paths");
    assert_eq!(files, ["include/quill/Backend.h"]);
    assert!(dirs.is_empty());
}

#[test]
fn a_library_without_derivable_paths_reports_the_bin_default() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("meta.yaml");
    std::fs::write(
        &source,
        std::fs::read_to_string(quill())
            .expect("read quill")
            .replace("test -d ${PREFIX}/include/quill", "echo ok")
            .replace("test -f ${PREFIX}/include/quill/Frontend.h", "echo ok"),
    )
    .expect("write recipe");
    std::fs::create_dir_all(temp.path().join("patches")).expect("patches");
    std::fs::copy(
        quill().parent().unwrap().join("patches/fix.patch"),
        temp.path().join("patches/fix.patch"),
    )
    .expect("copy patch");
    let (plan, _) =
        inspect_new_package(&source, Some(ForeignFormat::CondaForge), &toolchain(), &[])
            .expect("inspect");
    assert!(sanity(&plan).is_none());
    assert!(default_sanity_residual(&plan), "{:?}", plan.residuals);
}

#[test]
fn rattler_scripts_and_package_contents_give_paths() {
    let recipe = parse_foreign_str(
        ForeignFormat::CondaForge,
        r#"package:
  name: widget
  version: "1.0"
source:
  url: https://example.invalid/widget-1.0.tar.gz
  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
tests:
  - script:
      - test -f $PREFIX/share/widget/data.txt
      - if: unix
        then: test -d "$PREFIX/include/widget"
      - if: win
        then: if not exist %LIBRARY_PREFIX%\include\widget exit 1
  - package_contents:
      files:
        - lib/cmake/widget/widgetConfig.cmake
      include:
        - widget/widget.h
      lib:
        - widget
      bin:
        - widget-cli
"#,
    )
    .expect("parse rattler recipe");
    let paths = recipe.sanity_paths.expect("sanity paths");
    assert_eq!(
        paths.files,
        [
            "lib/cmake/widget/widgetConfig.cmake",
            "include/widget/widget.h",
            "lib/libwidget.so",
            "bin/widget-cli",
            "share/widget/data.txt",
        ]
    );
    assert_eq!(paths.dirs, ["include/widget"]);
}
