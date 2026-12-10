//! A conda-forge build script's work beyond configure, build and install is
//! named in the plan. eOn's `build.sh` runs a helper that lays wrap overlays
//! onto subprojects unpacked by `target_directory` and deletes wrap files
//! before `meson setup`; a plan that only emits MesonNinja loses both, and the
//! build fails at configure with "Subproject rginstanton is buildable: NO".

use eb_stack::package::{PackagePlan, Residual};
use eb_stack::{inspect_new_package, ForeignFormat, Toolchain};
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/foreign_ingest/conda_eon_buildsh")
}

fn toolchain() -> Toolchain {
    Toolchain {
        name: "foss".into(),
        version: "2026.1".into(),
    }
}

fn inspect(recipe: &Path) -> PackagePlan {
    inspect_new_package(recipe, Some(ForeignFormat::CondaForge), &toolchain(), &[])
        .expect("inspect")
        .0
}

fn residual<'a>(plan: &'a PackagePlan, id: &str) -> Option<&'a Residual> {
    plan.residuals.iter().find(|residual| residual.id == id)
}

fn ids(plan: &PackagePlan) -> Vec<&str> {
    plan.residuals
        .iter()
        .map(|residual| residual.id.as_str())
        .collect()
}

#[test]
fn eon_build_sh_steps_are_a_judgment_residual() {
    let plan = inspect(&fixture_dir().join("recipe.yaml"));
    assert_eq!(plan.build.easyblock.as_deref(), Some("MesonNinja"));
    let script = residual(&plan, "build-script:build.sh")
        .unwrap_or_else(|| panic!("no build-script residual in {:?}", ids(&plan)));
    assert_eq!(script.category, "build-script");
    assert!(
        script.summary.contains("prepare_expanded_sources.py"),
        "{}",
        script.summary
    );
    let evidence = script.evidence.as_deref().expect("evidence");
    let steps = evidence.lines().collect::<Vec<_>>();
    assert_eq!(steps.len(), 3, "{steps:?}");
    assert!(steps[0].starts_with("runs prepare_expanded_sources.py from the recipe directory"));
    assert_eq!(steps[1], "rm -f subprojects/xtb.wrap");
    assert_eq!(steps[2], "rm -f subprojects/rginstanton.wrap");
    for plain in [
        "meson",
        "set -o",
        "export",
        "mkdir",
        "unset",
        "cargo-bundle-licenses",
        "tee",
        "libstale.dylib",
    ] {
        assert!(
            !evidence.contains(plain),
            "{plain:?} listed as a build-script step: {evidence}"
        );
    }
}

#[test]
fn eon_rginstanton_wrap_overlay_is_a_judgment_residual() {
    let plan = inspect(&fixture_dir().join("recipe.yaml"));
    let overlay = residual(&plan, "meson-wrap-overlay:rginstanton")
        .unwrap_or_else(|| panic!("no wrap overlay residual in {:?}", ids(&plan)));
    assert_eq!(overlay.category, "meson-wrap");
    for needle in [
        "patch_directory rginstanton",
        "rginstanton-0.1.0",
        "--wrap-mode=nodownload",
        "patch",
    ] {
        assert!(overlay.summary.contains(needle), "{}", overlay.summary);
    }
    // xtb has a wrap in the tree, but no source is unpacked onto it.
    assert!(residual(&plan, "meson-wrap-overlay:xtb").is_none());
}

#[test]
fn without_a_local_source_tree_only_the_script_is_reported() {
    let temp = tempfile::tempdir().expect("tempdir");
    for file in ["recipe.yaml", "build.sh", "prepare_expanded_sources.py"] {
        std::fs::copy(fixture_dir().join(file), temp.path().join(file)).expect("copy fixture");
    }
    let plan = inspect(&temp.path().join("recipe.yaml"));
    assert!(
        residual(&plan, "build-script:build.sh").is_some(),
        "{:?}",
        ids(&plan)
    );
    assert!(
        !plan
            .residuals
            .iter()
            .any(|residual| residual.id.starts_with("meson-wrap-overlay:")),
        "{:?}",
        ids(&plan)
    );
}

const INLINE_RECIPE: &str = r#"context:
  version: "1.0.0"
package:
  name: inline
  version: ${{ version }}
source:
  url: https://example.invalid/inline-1.0.0.tar.gz
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
build:
  number: 0
  script:
    - export CFLAGS="${CFLAGS} -O2"
    - SCRIPT_EDIT
    - meson setup ${MESON_ARGS} build
    - meson compile -C build
    - meson install -C build
requirements:
  build:
    - meson
    - ninja
"#;

#[test]
fn inline_rattler_script_lists_only_unreproduced_steps() {
    let temp = tempfile::tempdir().expect("tempdir");
    let recipe = temp.path().join("recipe.yaml");
    std::fs::write(
        &recipe,
        INLINE_RECIPE.replace("SCRIPT_EDIT", "sed -i 's/-Werror//' meson.build"),
    )
    .expect("recipe");
    let plan = inspect(&recipe);
    let script = residual(&plan, "build-script:recipe.yaml")
        .unwrap_or_else(|| panic!("no build-script residual in {:?}", ids(&plan)));
    assert_eq!(
        script.evidence.as_deref(),
        Some("sed -i 's/-Werror//' meson.build")
    );

    std::fs::write(&recipe, INLINE_RECIPE.replace("SCRIPT_EDIT", "echo plain")).expect("recipe");
    let plan = inspect(&recipe);
    assert!(
        !plan
            .residuals
            .iter()
            .any(|residual| residual.category == "build-script"),
        "{:?}",
        ids(&plan)
    );
}
