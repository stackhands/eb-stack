//! `recipe review` against small fixture trees: sibling selection, the
//! classification of differing lines, `--strict`, the no-sibling case, and
//! the `--json` shape.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/recipe_review_fixtures")
}

fn repo() -> PathBuf {
    fixtures().join("easyconfigs")
}

fn recipe(name: &str) -> PathBuf {
    fixtures().join("recipes").join(name)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(args)
        .output()
        .expect("run eb-stack")
}

fn review_json(recipe: &std::path::Path) -> Value {
    let repo = repo();
    let output = run(&[
        "recipe",
        "review",
        recipe.to_str().expect("utf8 path"),
        "--easyconfigs-repo",
        repo.to_str().expect("utf8 path"),
        "--json",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json")
}

fn file_name(path: &Value) -> &str {
    path.as_str()
        .and_then(|p| p.rsplit('/').next())
        .expect("path string")
}

fn kinds(review: &Value, class: &str) -> Vec<String> {
    review["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .filter(|change| change["class"] == class)
        .map(|change| change["kind"].as_str().expect("kind").to_string())
        .collect()
}

#[test]
fn exact_version_and_toolchain_is_the_first_criterion() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = std::fs::read_to_string(
        repo().join("easybuild/easyconfigs/z/zlib/zlib-1.3.1-GCCcore-14.2.0.eb"),
    )
    .expect("sibling");
    let copy = temp.path().join("zlib-1.3.1-GCCcore-14.2.0.eb");
    std::fs::write(&copy, source.replace("'2.42'", "'2.43'")).expect("copy");
    let report = review_json(&copy);
    let sibling = &report["recipes"][0]["sibling"];
    assert_eq!(sibling["version_match"], "exact");
    assert_eq!(sibling["criterion"], "i");
    assert_eq!(file_name(&sibling["path"]), "zlib-1.3.1-GCCcore-14.2.0.eb");
    assert_eq!(sibling["considered"].as_array().expect("list").len(), 1);
}

#[test]
fn toolchain_name_criterion_keeps_every_match_in_reverse_path_order() {
    let report = review_json(&recipe("zlib-1.3.2-GCCcore-15.2.0.eb"));
    let sibling = &report["recipes"][0]["sibling"];
    // 1.3.2 has no file; 1.3.x does; no file has toolchain version 15.2.0.
    assert_eq!(sibling["version_match"], "major.minor");
    assert_eq!(sibling["criterion"], "ii");
    let considered: Vec<&str> = sibling["considered"]
        .as_array()
        .expect("list")
        .iter()
        .map(file_name)
        .collect();
    assert_eq!(
        considered,
        [
            "zlib-1.3.1-GCCcore-14.2.0.eb",
            "zlib-1.3.1-GCCcore-13.3.0.eb"
        ]
    );
    assert_eq!(file_name(&sibling["path"]), considered[0]);
}

#[test]
fn major_version_matches_when_no_exact_or_minor_version_exists() {
    let report = review_json(&recipe("mylib-1.1-GCCcore-14.2.0.eb"));
    let sibling = &report["recipes"][0]["sibling"];
    assert_eq!(sibling["version_match"], "major");
    assert_eq!(sibling["criterion"], "i");
    assert_eq!(file_name(&sibling["path"]), "mylib-1.0-GCCcore-14.2.0.eb");
}

#[test]
fn a_versionsuffix_the_tree_lacks_falls_through_to_the_toolchain() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = std::fs::read_to_string(
        repo().join("easybuild/easyconfigs/z/zlib/zlib-1.3.1-GCCcore-14.2.0.eb"),
    )
    .expect("sibling");
    let copy = temp.path().join("zlib-1.3.1-GCCcore-14.2.0-CUDA-12.eb");
    std::fs::write(
        &copy,
        source.replace(
            "version = '1.3.1'\n",
            "version = '1.3.1'\nversionsuffix = '-CUDA-12'\n",
        ),
    )
    .expect("copy");
    let report = review_json(&copy);
    let sibling = &report["recipes"][0]["sibling"];
    assert_eq!(sibling["version_match"], "exact");
    assert_eq!(sibling["criterion"], "iv");
    assert_eq!(file_name(&sibling["path"]), "zlib-1.3.1-GCCcore-14.2.0.eb");
}

#[test]
fn a_file_inside_the_tree_is_not_its_own_sibling() {
    let own = repo().join("easybuild/easyconfigs/z/zlib/zlib-1.3.1-GCCcore-14.2.0.eb");
    let report = review_json(&own);
    let sibling = &report["recipes"][0]["sibling"];
    assert_eq!(file_name(&sibling["path"]), "zlib-1.3.1-GCCcore-13.3.0.eb");
}

#[test]
fn the_checkout_and_its_robot_path_select_the_same_files() {
    let repo = repo();
    let robot = repo.join("easybuild/easyconfigs");
    let path = recipe("zlib-1.3.2-GCCcore-15.2.0.eb");
    let output = run(&[
        "recipe",
        "review",
        path.to_str().expect("utf8 path"),
        "--easyconfigs",
        robot.to_str().expect("utf8 path"),
        "--json",
    ]);
    assert!(output.status.success());
    let by_robot: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(by_robot, review_json(&path));
}

#[test]
fn a_new_version_on_a_newer_toolchain_is_all_expected() {
    let report = review_json(&recipe("zlib-1.3.2-GCCcore-15.2.0.eb"));
    let review = &report["recipes"][0];
    assert_eq!(review["counts"]["structural"], 0, "{review}");
    assert_eq!(review["counts"]["gratuitous"], 0, "{review}");
    assert_eq!(review["counts"]["expected"], 8, "{review}");
    assert_eq!(review["minimal"], true);
    let expected = kinds(review, "expected");
    for kind in [
        "version",
        "toolchain version",
        "checksum",
        "dependency version",
    ] {
        assert!(expected.iter().any(|k| k == kind), "{kind} in {expected:?}");
    }
}

#[test]
fn each_category_of_difference_is_classified() {
    let report = review_json(&recipe("mylib-1.1-GCCcore-14.2.0.eb"));
    let review = &report["recipes"][0];
    let expected = kinds(review, "expected");
    for kind in [
        "version",
        "checksum",
        "dependency version",
        "version in source or URL",
    ] {
        assert!(expected.iter().any(|k| k == kind), "{kind} in {expected:?}");
    }
    let structural = kinds(review, "structural");
    for kind in ["dependency added", "changed configopts"] {
        assert!(
            structural.iter().any(|k| k == kind),
            "{kind} in {structural:?}"
        );
    }
    let gratuitous = review["gratuitous"].as_array().expect("gratuitous");
    let found = |kind: &str| {
        gratuitous
            .iter()
            .find(|item| item["kind"] == kind)
            .unwrap_or_else(|| panic!("{kind} in {gratuitous:?}"))
    };
    let order = found("parameter order");
    assert!(
        ["buildopts", "runtest"].contains(&order["param"].as_str().expect("param")),
        "{order}"
    );
    let quoting = found("whitespace or quoting");
    assert_eq!(quoting["param"], "moduleclass");
    assert_eq!(quoting["sibling"], "moduleclass = 'lib'");
    assert_eq!(quoting["recipe"], "moduleclass = \"lib\"");
    let reworded = found("reworded description");
    assert_eq!(
        reworded["sibling"],
        "description = \"mylib reads and writes the mylib file format.\""
    );
    let comment = found("comment-only change");
    assert_eq!(comment["recipe"], "# the sources are signed upstream");
    assert_eq!(review["counts"]["expected"], 8, "{review}");
    assert_eq!(review["counts"]["structural"], 3, "{review}");
    assert_eq!(review["counts"]["gratuitous"], 7, "{review}");
    assert_eq!(review["minimal"], false);
    assert_eq!(report["gratuitous_total"], 4);
}

#[test]
fn strict_fails_only_when_a_difference_is_gratuitous() {
    let repo = repo();
    let repo = repo.to_str().expect("utf8 path");
    let noisy = recipe("mylib-1.1-GCCcore-14.2.0.eb");
    let noisy = noisy.to_str().expect("utf8 path");
    let plain = run(&["recipe", "review", noisy, "--easyconfigs-repo", repo]);
    assert!(plain.status.success());
    let strict = run(&[
        "recipe",
        "review",
        noisy,
        "--easyconfigs-repo",
        repo,
        "--strict",
    ]);
    assert_eq!(strict.status.code(), Some(1));
    let text = String::from_utf8_lossy(&strict.stdout);
    assert!(text.contains("gratuitous:"), "{text}");
    assert!(
        text.contains("sibling: moduleclass = 'lib' (line 31)"),
        "{text}"
    );

    let clean = recipe("zlib-1.3.2-GCCcore-15.2.0.eb");
    let clean = clean.to_str().expect("utf8 path");
    let passing = run(&[
        "recipe",
        "review",
        clean,
        "--easyconfigs-repo",
        repo,
        "--strict",
    ]);
    assert!(passing.status.success());
    let text = String::from_utf8_lossy(&passing.stdout);
    assert!(text.contains("no gratuitous differences"), "{text}");
    assert!(text.contains("--- "), "{text}");
}

#[test]
fn a_package_with_no_sibling_is_a_normal_outcome() {
    let repo = repo();
    let path = recipe("newpkg-1.0-GCCcore-14.2.0.eb");
    let output = run(&[
        "recipe",
        "review",
        path.to_str().expect("utf8 path"),
        "--easyconfigs-repo",
        repo.to_str().expect("utf8 path"),
        "--strict",
    ]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("no related easyconfig for newpkg"), "{text}");
    let report = review_json(&path);
    let review = &report["recipes"][0];
    assert!(review["sibling"].is_null());
    assert!(review["unified_diff"].is_null());
    assert_eq!(review["minimal"], true);
    assert_eq!(review["changes"].as_array().expect("changes").len(), 0);
}

#[test]
fn json_has_the_documented_shape() {
    let report = review_json(&recipe("mylib-1.1-GCCcore-14.2.0.eb"));
    let review = &report["recipes"][0];
    for key in [
        "recipe",
        "name",
        "version",
        "versionsuffix",
        "toolchain_name",
        "toolchain_version",
        "sibling",
        "unified_diff",
        "changes",
        "counts",
        "gratuitous",
        "minimal",
    ] {
        assert!(review.get(key).is_some(), "{key} in {review}");
    }
    for key in [
        "path",
        "version_match",
        "criterion",
        "criterion_text",
        "considered",
    ] {
        assert!(review["sibling"].get(key).is_some(), "{key}");
    }
    let change = &review["changes"][0];
    for key in ["side", "line", "text", "class", "kind", "param"] {
        assert!(change.get(key).is_some(), "{key} in {change}");
    }
    let item = &review["gratuitous"][0];
    for key in [
        "kind",
        "param",
        "line",
        "sibling_line",
        "recipe",
        "sibling",
        "advice",
    ] {
        assert!(item.get(key).is_some(), "{key} in {item}");
    }
    assert_eq!(review["name"], "mylib");
    assert_eq!(review["toolchain_name"], "GCCcore");
    let diff = review["unified_diff"].as_str().expect("diff");
    assert!(diff.starts_with("--- "), "{diff}");
    assert!(diff.contains("\n@@ -"), "{diff}");
    assert!(
        diff.contains("\n-version = '1.0'\n+version = '1.1'\n"),
        "{diff}"
    );
}

#[test]
fn a_tree_is_required() {
    let path = recipe("mylib-1.1-GCCcore-14.2.0.eb");
    let output = run(&["recipe", "review", path.to_str().expect("utf8 path")]);
    assert_eq!(output.status.code(), Some(2));
}
