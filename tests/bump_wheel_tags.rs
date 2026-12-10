//! A bump that moves Python renames the wheel a `cp%(pymajver)s%(pyminver)s`
//! source downloads. A checksum dict keyed by the old wheel's file name must
//! not survive with the old digest: it is renamed and emptied with a blocking
//! residual, and `--fetch-checksums` writes the new digest from the wheel
//! index.

use eb_stack::package::{ResidualSeverity, StackPolicy, STACK_POLICY_SCHEMA_VERSION};
use eb_stack::registry::MapClient;
use eb_stack::source_fetch::plan_package_bump_fetching;
use eb_stack::{plan_package_bump, BumpPackageRequest, PackageEmitOptions, Toolchain};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const OLD_AARCH64: &str = "3e532e553b37ee859205a9b2d1c7977fd6922f53bbb1b9bfdd5bdc00d1a60ed4";
const OLD_X86_64: &str = "39b3dff6d8fba240ae0d1bede4ca11c2531ae3b47329206512d99e17907ff74b";
const NEW_AARCH64: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const NEW_X86_64: &str = "88adf5157db5da1d54b1c9fe4a6c1d20ceef00e75d854e206a87dbf69e3037dc";

/// The shape of upstream `PyTorch-2.9.1-foss-2025a-whl.eb`, trimmed to the
/// Python dependency.
fn write_fixture(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = dir.join("PyTorch-2.9.1-foss-2025a-whl.eb");
    fs::write(
        &source,
        format!(
            "easyblock = 'PythonBundle'\n\nname = 'PyTorch'\nversion = '2.9.1'\n\
             versionsuffix = '-whl'\n\nhomepage = 'https://pytorch.org/'\n\
             description = \"\"\"PyTorch wheels\"\"\"\n\n\
             toolchain = {{'name': 'foss', 'version': '2025a'}}\n\n\
             _torch_wheel_pyver = 'cp%(pymajver)s%(pyminver)s-cp%(pymajver)s%(pyminver)s'\n\
             _torch_wheel_source = {{\n    \
             'aarch64': f'torch-{{version}}%2Bcpu-{{_torch_wheel_pyver}}-manylinux_2_28_aarch64.whl',\n    \
             'x86_64': f'torch-{{version}}%2Bcpu-{{_torch_wheel_pyver}}-manylinux_2_28_x86_64.whl'\n}}\n\n\
             dependencies = [\n    ('Python', '3.13.1'),\n]\n\n\
             exts_list = [\n    ('torch', '2.9.1+cpu', {{\n        \
             'source_urls': ['https://download.pytorch.org/whl/cpu'],\n        \
             'sources': [_torch_wheel_source[ARCH]],\n        \
             'checksums': [{{\n            \
             'torch-2.9.1%2Bcpu-cp313-cp313-manylinux_2_28_aarch64.whl':\n                \
             '{OLD_AARCH64}',\n            \
             'torch-2.9.1%2Bcpu-cp313-cp313-manylinux_2_28_x86_64.whl':\n                \
             '{OLD_X86_64}',\n        }}],\n    }}),\n]\n\n\
             moduleclass = 'ai'\n"
        ),
    )
    .expect("source recipe");
    let robot = dir.join("robot");
    fs::create_dir_all(&robot).expect("robot directory");
    fs::write(
        robot.join("Python-3.14.2-GCCcore-15.2.0.eb"),
        "easyblock = 'Python'\nname = 'Python'\nversion = '3.14.2'\n\
         homepage = 'https://example.invalid/'\ndescription = 'Python'\n\
         toolchain = {'name': 'GCCcore', 'version': '15.2.0'}\n\
         sources = []\nchecksums = []\nmoduleclass = 'lang'\n",
    )
    .expect("python candidate");
    (source, robot)
}

fn request(source: &Path, robot: &Path) -> BumpPackageRequest {
    let toolchain = Toolchain {
        name: "foss".into(),
        version: "2026.1".into(),
    };
    BumpPackageRequest {
        source: source.to_path_buf(),
        toolchain: toolchain.clone(),
        version: None,
        source_checksum: None,
        easyconfig_roots: vec![robot.to_path_buf()],
        hierarchy_fixture: None,
        overrides: HashMap::new(),
        stack_policy: StackPolicy {
            schema_version: STACK_POLICY_SCHEMA_VERSION,
            name: "default".into(),
            toolchain,
            pins: Vec::new(),
            exclusions: Vec::new(),
        },
        strict_patches: false,
        package_layers: Vec::new(),
        foreign_sources: Vec::new(),
    }
}

fn wheel_residuals(bundle: &eb_stack::PackageBundle) -> Vec<&eb_stack::package::Residual> {
    bundle
        .plan
        .residuals
        .iter()
        .filter(|residual| residual.id.starts_with("python-wheel-checksum:"))
        .collect()
}

#[test]
fn a_python_retarget_does_not_keep_the_old_wheels_digests() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (source, robot) = write_fixture(temp.path());

    let bundle = plan_package_bump(&request(&source, &robot)).expect("bump PyTorch whl");
    let text = &bundle.easyconfigs[0].text;

    assert!(text.contains("('Python', '3.14.2')"), "{text}");
    assert!(
        !text.contains("cp313-cp313"),
        "stale wheel key kept:\n{text}"
    );
    assert!(!text.contains(OLD_AARCH64), "stale digest kept:\n{text}");
    assert!(!text.contains(OLD_X86_64), "stale digest kept:\n{text}");
    assert!(
        text.contains("'torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_x86_64.whl'"),
        "{text}"
    );
    let residuals = wheel_residuals(&bundle);
    assert_eq!(residuals.len(), 2, "{:?}", bundle.plan.residuals);
    assert!(residuals
        .iter()
        .all(|residual| residual.severity == ResidualSeverity::Blocking));
}

#[test]
fn fetch_checksums_writes_the_new_wheels_digests_from_the_index() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (source, robot) = write_fixture(temp.path());
    let mut client = MapClient::default();
    client.pages.insert(
        "https://download.pytorch.org/whl/cpu/torch/".into(),
        format!(
            "<a href=\"https://download-r2.pytorch.org/whl/cpu/torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_aarch64.whl#sha256={NEW_AARCH64}\">a</a>\n\
             <a href=\"https://download-r2.pytorch.org/whl/cpu/torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_x86_64.whl#sha256={NEW_X86_64}\">b</a>\n"
        )
        .into_bytes(),
    );

    let (bundle, fetched) = plan_package_bump_fetching(
        &request(&source, &robot),
        &PackageEmitOptions::default(),
        &client,
    )
    .expect("bump PyTorch whl, fetching");
    let text = &bundle.easyconfigs[0].text;

    assert!(!text.contains("cp313-cp313"), "{text}");
    assert!(
        text.contains(&format!(
            "'torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_aarch64.whl':\n                '{NEW_AARCH64}'"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "'torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_x86_64.whl':\n                '{NEW_X86_64}'"
        )),
        "{text}"
    );
    assert!(
        wheel_residuals(&bundle).is_empty(),
        "{:?}",
        bundle.plan.residuals
    );
    assert_eq!(fetched.len(), 2, "{fetched:?}");
}
