use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

fn eb_stack_bin() -> &'static str {
    env!("CARGO_BIN_EXE_eb-stack")
}

fn setup_fake_trees(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let z2 = root.join("tree-zen2/modules/all");
    let z4 = root.join("tree-zen4/modules/all");
    let gpu = root.join("tree-gpu/modules/all");
    let noarch = root.join("tree-noarch/modules/all");
    let inv_dir = root.join("inventory");

    fs::create_dir_all(z2.join("dask")).unwrap();
    fs::create_dir_all(z2.join("Java")).unwrap();
    fs::create_dir_all(z4.join("dask")).unwrap();
    fs::create_dir_all(gpu.join("GROMACS")).unwrap();
    fs::create_dir_all(noarch.join("texlive")).unwrap();

    fs::write(
        z2.join("dask/2026.1.0-foss-2026.1.lua"),
        "help([[dask zen2]])\n",
    )
    .unwrap();
    fs::write(z2.join("Java/21.0.8.lua"), "help([[java 21]])\n").unwrap();
    fs::write(
        z2.join("Java/.modulerc.lua"),
        "module_version(\"Java/21.0.8\", \"21\")\n",
    )
    .unwrap();
    fs::write(
        z4.join("dask/2026.1.0-foss-2026.1.lua"),
        "help([[dask zen4]])\n",
    )
    .unwrap();
    fs::write(
        gpu.join("GROMACS/2026.4-foss-2026.1-CUDA-12.6.lua"),
        "help([[gromacs gpu]])\n",
    )
    .unwrap();
    fs::write(
        noarch.join("texlive/20250308.lua"),
        "help([[texlive noarch]])\n",
    )
    .unwrap();

    (z2, z4, gpu, noarch, inv_dir)
}

fn write_pem_keypair(dir: &Path, seed: [u8; 32]) -> (PathBuf, PathBuf) {
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key();
    let priv_path = dir.join("inv.pem");
    let pub_path = dir.join("inv.pub.pem");
    fs::write(
        &priv_path,
        sk.to_pkcs8_pem(LineEnding::LF).unwrap().as_str(),
    )
    .unwrap();
    fs::write(&pub_path, pk.to_public_key_pem(LineEnding::LF).unwrap()).unwrap();
    (priv_path, pub_path)
}

#[test]
fn cli_inventory_emit_verify_query_and_tamper_pure_rust() {
    let tmp = tempfile::tempdir().unwrap();
    let (z2, z4, gpu, noarch, inv_dir) = setup_fake_trees(tmp.path());
    let (priv_pem, pub_pem) = write_pem_keypair(tmp.path(), [0x42u8; 32]);

    // Write optional targets.toml mapping.
    fs::create_dir_all(&inv_dir).unwrap();
    fs::write(
        inv_dir.join("targets.toml"),
        r#"[targets."x86_64-zen2"]
label = "AMD Zen2 CPU"
partitions = ["thin", "rome"]

[targets."x86_64-zen4"]
label = "AMD Zen4 CPU"
partitions = ["genoa"]

[targets."x86_64-gpu"]
label = "NVIDIA GPU"
partitions = ["gpu_h100"]
"#,
    )
    .unwrap();

    for (target, shard, dir) in [
        ("x86_64-zen2", "shard-01", &z2),
        ("x86_64-zen4", "shard-01", &z4),
        ("x86_64-gpu", "shard-01", &gpu),
        ("noarch", "full", &noarch),
    ] {
        let out = Command::new(eb_stack_bin())
            .args([
                "stack",
                "inventory",
                "--no-zig",
                "--target",
                target,
                "--shard",
                shard,
                "--modules-dir",
                dir.to_str().unwrap(),
                "--out-dir",
                inv_dir.to_str().unwrap(),
                "--key",
                priv_pem.to_str().unwrap(),
                "--generated-at",
                "2026-12-15T10:00:00Z",
                "--json",
            ])
            .output()
            .expect("run eb-stack stack inventory");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["signed"], json!(true));
        assert_eq!(summary["target"], json!(target));
    }

    // Verify all shards with trusted key.
    let v = Command::new(eb_stack_bin())
        .args([
            "where",
            "--no-zig",
            "--verify",
            "--inventory-dir",
            inv_dir.to_str().unwrap(),
            "--public-key",
            pub_pem.to_str().unwrap(),
            "--require-signature",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        v.status.success(),
        "verify stderr: {}",
        String::from_utf8_lossy(&v.stderr)
    );
    let vdoc: Value = serde_json::from_slice(&v.stdout).unwrap();
    assert_eq!(vdoc["ok"], json!(true));
    assert_eq!(vdoc["shards"], json!(4));
    assert_eq!(vdoc["signed_shards"], json!(4));

    // Query `dask` -> present on zen2 + zen4, missing on gpu.
    let q = Command::new(eb_stack_bin())
        .args([
            "where",
            "--no-zig",
            "dask",
            "--inventory-dir",
            inv_dir.to_str().unwrap(),
            "--public-key",
            pub_pem.to_str().unwrap(),
            "--require-signature",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(q.status.success());
    let qdoc: Value = serde_json::from_slice(&q.stdout).unwrap();
    assert_eq!(qdoc["matches"].as_array().unwrap().len(), 1);
    assert_eq!(
        qdoc["matches"][0]["present"],
        json!(["x86_64-zen2", "x86_64-zen4"])
    );
    assert_eq!(qdoc["matches"][0]["missing"], json!(["x86_64-gpu"]));

    // Query via `.modulerc.lua` alias `Java/21`.
    let qa = Command::new(eb_stack_bin())
        .args([
            "where",
            "--no-zig",
            "Java/21",
            "--inventory-dir",
            inv_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(qa.status.success());
    let qadoc: Value = serde_json::from_slice(&qa.stdout).unwrap();
    assert_eq!(qadoc["matches"][0]["version"], json!("21.0.8"));
    assert_eq!(
        qadoc["matches"][0]["hits"][0]["via_alias"],
        json!("Java/21")
    );

    // Query `texlive` (noarch) -> zero missing targets.
    let qn = Command::new(eb_stack_bin())
        .args([
            "where",
            "--no-zig",
            "texlive",
            "--inventory-dir",
            inv_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(qn.status.success());
    let qndoc: Value = serde_json::from_slice(&qn.stdout).unwrap();
    assert_eq!(qndoc["matches"][0]["noarch"], json!(true));
    assert_eq!(qndoc["matches"][0]["missing"], json!([]));

    // Query nonexistent module -> exits 1 cleanly.
    let qmiss = Command::new(eb_stack_bin())
        .args([
            "where",
            "--no-zig",
            "NoSuchModuleXYZ",
            "--inventory-dir",
            inv_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(qmiss.status.code(), Some(1));

    // Refuse signing key placed inside `--out-dir`!
    let bad_key = inv_dir.join("leaked.pem");
    fs::copy(&priv_pem, &bad_key).unwrap();
    let refused = Command::new(eb_stack_bin())
        .args([
            "stack",
            "inventory",
            "--no-zig",
            "--target",
            "x86_64-zen2",
            "--shard",
            "shard-bad",
            "--modules-dir",
            z2.to_str().unwrap(),
            "--out-dir",
            inv_dir.to_str().unwrap(),
            "--key",
            bad_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
}

#[test]
fn cross_language_zig_and_rust_ed25519_byte_compatibility() {
    let Some(zig_bin) = eb_stack::where_inventory::find_eb_where_bin() else {
        // Test environment without companion binary; skip gracefully.
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let (z2, z4, _gpu, _noarch, inv_zig) = setup_fake_trees(tmp.path());
    let inv_rust = tmp.path().join("inv-rust");
    let (priv_pem, pub_pem) = write_pem_keypair(tmp.path(), [0x77u8; 32]);

    // 1. Emit & sign with Zig `eb-where` -> verify & query with pure-Rust `eb-stack --no-zig`.
    let out_zig = Command::new(&zig_bin)
        .args([
            "emit",
            "--target",
            "x86_64-zen2",
            "--shard",
            "shard-01",
            "--modules-dir",
            z2.to_str().unwrap(),
            "--out-dir",
            inv_zig.to_str().unwrap(),
            "--key",
            priv_pem.to_str().unwrap(),
            "--generated-at",
            "2026-12-15T12:00:00Z",
            "--producer",
            "interop-test/1.0",
        ])
        .output()
        .expect("run zig eb-where emit");
    assert!(
        out_zig.status.success(),
        "zig emit stderr: {}",
        String::from_utf8_lossy(&out_zig.stderr)
    );

    let rust_verify = Command::new(eb_stack_bin())
        .args([
            "where",
            "--no-zig",
            "--verify",
            "--inventory-dir",
            inv_zig.to_str().unwrap(),
            "--public-key",
            pub_pem.to_str().unwrap(),
            "--require-signature",
        ])
        .output()
        .expect("run rust verify on zig-signed shard");
    assert!(
        rust_verify.status.success(),
        "rust verify of zig-signed shard failed: {}",
        String::from_utf8_lossy(&rust_verify.stderr)
    );

    // 2. Emit & sign the EXACT same tree with pure-Rust `eb-stack --no-zig` ->
    //    verify with Zig `eb-where verify`, AND assert byte-for-byte identical JSON!
    let out_rust = Command::new(eb_stack_bin())
        .args([
            "stack",
            "inventory",
            "--no-zig",
            "--target",
            "x86_64-zen2",
            "--shard",
            "shard-01",
            "--modules-dir",
            z2.to_str().unwrap(),
            "--out-dir",
            inv_rust.to_str().unwrap(),
            "--key",
            priv_pem.to_str().unwrap(),
            "--generated-at",
            "2026-12-15T12:00:00Z",
            "--producer",
            "interop-test/1.0",
        ])
        .output()
        .expect("run rust stack inventory");
    assert!(
        out_rust.status.success(),
        "rust emit stderr: {}",
        String::from_utf8_lossy(&out_rust.stderr)
    );

    let zig_verify = Command::new(&zig_bin)
        .args([
            "verify",
            "--inventory-dir",
            inv_rust.to_str().unwrap(),
            "--public-key",
            pub_pem.to_str().unwrap(),
            "--require-signature",
        ])
        .output()
        .expect("run zig verify on rust-signed shard");
    assert!(
        zig_verify.status.success(),
        "zig verify of rust-signed shard failed: {}",
        String::from_utf8_lossy(&zig_verify.stderr)
    );

    let zig_bytes = fs::read(inv_zig.join("shards/x86_64-zen2/shard-01.json")).unwrap();
    let rust_bytes = fs::read(inv_rust.join("shards/x86_64-zen2/shard-01.json")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&zig_bytes),
        String::from_utf8_lossy(&rust_bytes),
        "Zig eb-where and Rust eb-stack must produce 100% byte-for-byte identical signed JSON!"
    );

    // 3. Mix a Zig-emitted shard (`zen2`) and a Rust-emitted shard (`zen4`) in one
    //    inventory dir and query via `eb-stack where` (default Zig-accelerated path!).
    let out_rust_z4 = Command::new(eb_stack_bin())
        .args([
            "stack",
            "inventory",
            "--no-zig",
            "--target",
            "x86_64-zen4",
            "--shard",
            "shard-01",
            "--modules-dir",
            z4.to_str().unwrap(),
            "--out-dir",
            inv_zig.to_str().unwrap(),
            "--key",
            priv_pem.to_str().unwrap(),
            "--generated-at",
            "2026-12-15T12:05:00Z",
        ])
        .output()
        .unwrap();
    assert!(out_rust_z4.status.success());

    let mixed_q = Command::new(eb_stack_bin())
        .args([
            "where",
            "dask",
            "--inventory-dir",
            inv_zig.to_str().unwrap(),
            "--public-key",
            pub_pem.to_str().unwrap(),
            "--require-signature",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mixed_q.status.success(),
        "mixed query stderr: {}",
        String::from_utf8_lossy(&mixed_q.stderr)
    );
    let doc: Value = serde_json::from_slice(&mixed_q.stdout).unwrap();
    assert_eq!(
        doc["matches"][0]["present"],
        json!(["x86_64-zen2", "x86_64-zen4"])
    );
}

/// One signed shard inventory of the zen4 tree under `inv_dir`.
fn emit_signed_shard(z4: &Path, inv_dir: &Path, priv_pem: &Path) {
    let out = Command::new(eb_stack_bin())
        .args([
            "stack",
            "inventory",
            "--no-zig",
            "--target",
            "x86_64-zen4",
            "--shard",
            "shard-01",
            "--modules-dir",
            z4.to_str().unwrap(),
            "--out-dir",
            inv_dir.to_str().unwrap(),
            "--key",
            priv_pem.to_str().unwrap(),
            "--generated-at",
            "2026-12-15T10:00:00Z",
        ])
        .output()
        .expect("run eb-stack stack inventory");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn verify_fails_when_there_is_no_shard_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let (_z2, z4, _gpu, _noarch, inv_dir) = setup_fake_trees(tmp.path());
    let (priv_pem, pub_pem) = write_pem_keypair(tmp.path(), [0x42u8; 32]);
    fs::create_dir_all(&inv_dir).unwrap();

    for json_flag in [false, true] {
        let mut command = Command::new(eb_stack_bin());
        command
            .args(["where", "--no-zig", "--verify", "--inventory-dir"])
            .arg(&inv_dir)
            .env_remove("EB_STACK_INVENTORY_PUBKEY");
        if json_flag {
            command.arg("--json");
        }
        let empty = command.output().unwrap();
        assert_eq!(
            empty.status.code(),
            Some(1),
            "stdout: {} stderr: {}",
            String::from_utf8_lossy(&empty.stdout),
            String::from_utf8_lossy(&empty.stderr)
        );
        assert!(empty.stdout.is_empty(), "nothing is reported as verified");
        assert!(
            String::from_utf8_lossy(&empty.stderr).contains("no shard inventory to verify"),
            "stderr: {}",
            String::from_utf8_lossy(&empty.stderr)
        );
    }

    emit_signed_shard(&z4, &inv_dir, &priv_pem);

    // A target filter that matches no shard verifies nothing.
    let filtered = Command::new(eb_stack_bin())
        .args(["where", "--no-zig", "--verify", "--inventory-dir"])
        .arg(&inv_dir)
        .args(["--target", "aarch64-a64fx", "--public-key"])
        .arg(&pub_pem)
        .output()
        .unwrap();
    assert_eq!(
        filtered.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&filtered.stderr)
    );

    // The same directory with its one shard verifies.
    let ok = Command::new(eb_stack_bin())
        .args(["where", "--no-zig", "--verify", "--inventory-dir"])
        .arg(&inv_dir)
        .args(["--require-signature", "--json", "--public-key"])
        .arg(&pub_pem)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let doc: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(doc["ok"], json!(true));
    assert_eq!(doc["shards"], json!(1));
}

#[test]
fn require_signature_without_a_public_key_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let (_z2, z4, _gpu, _noarch, inv_dir) = setup_fake_trees(tmp.path());
    // The shard is signed by a key nobody pinned, and carries that key.
    let (forger_pem, _forger_pub) = write_pem_keypair(tmp.path(), [0x66u8; 32]);
    emit_signed_shard(&z4, &inv_dir, &forger_pem);

    for mode in [&["--verify"][..], &["dask"][..]] {
        let out = Command::new(eb_stack_bin())
            .args(["where", "--no-zig"])
            .args(mode)
            .arg("--inventory-dir")
            .arg(&inv_dir)
            .arg("--require-signature")
            .env_remove("EB_STACK_INVENTORY_PUBKEY")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{mode:?} stdout: {} stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{mode:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--public-key"),
            "{mode:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // The key from the environment pins it, as the flag does.
    let site_dir = tmp.path().join("site");
    fs::create_dir_all(&site_dir).unwrap();
    let (_site_pem, site_pub) = write_pem_keypair(&site_dir, [0x42u8; 32]);
    let pinned = Command::new(eb_stack_bin())
        .args(["where", "--no-zig", "--verify", "--inventory-dir"])
        .arg(&inv_dir)
        .arg("--require-signature")
        .env("EB_STACK_INVENTORY_PUBKEY", &site_pub)
        .output()
        .unwrap();
    assert_eq!(
        pinned.status.code(),
        Some(1),
        "a shard signed by another key is refused; stderr: {}",
        String::from_utf8_lossy(&pinned.stderr)
    );
    assert!(
        String::from_utf8_lossy(&pinned.stderr).contains("untrusted key"),
        "stderr: {}",
        String::from_utf8_lossy(&pinned.stderr)
    );
}

#[cfg(unix)]
mod helper_trust {
    use eb_stack::where_inventory::helper_is_trusted;
    use std::os::unix::fs::PermissionsExt;

    fn helper_in(dir: &std::path::Path, dir_mode: u32, file_mode: u32) -> std::path::PathBuf {
        let path = dir.join("eb-where");
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file_mode)).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode)).unwrap();
        path
    }

    #[test]
    fn a_private_helper_in_a_private_directory_is_trusted() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(helper_is_trusted(&helper_in(tmp.path(), 0o755, 0o755)));
    }

    #[test]
    fn a_group_writable_helper_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!helper_is_trusted(&helper_in(tmp.path(), 0o755, 0o775)));
    }

    #[test]
    fn a_helper_in_a_group_writable_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!helper_is_trusted(&helper_in(tmp.path(), 0o775, 0o755)));
    }

    #[test]
    fn a_helper_in_a_world_writable_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!helper_is_trusted(&helper_in(tmp.path(), 0o1777, 0o755)));
    }

    #[test]
    fn a_link_into_a_writable_directory_is_refused() {
        let safe = tempfile::tempdir().unwrap();
        let open = tempfile::tempdir().unwrap();
        let target = helper_in(open.path(), 0o777, 0o755);
        let link = safe.path().join("eb-where");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!helper_is_trusted(&link));
    }

    #[test]
    fn a_missing_helper_and_a_directory_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!helper_is_trusted(&tmp.path().join("eb-where")));
        assert!(!helper_is_trusted(tmp.path()));
    }

    /// A helper named by `EB_WHERE_BIN` is not given the signing key and is
    /// not asked for the verification verdict: with a key, and with
    /// `--verify`, the helper does not run at all.
    #[test]
    fn signing_and_verification_do_not_run_the_helper() {
        let tmp = tempfile::tempdir().unwrap();
        let (z2, _z4, _gpu, _noarch, inv) = super::setup_fake_trees(tmp.path());
        let (priv_pem, pub_pem) = super::write_pem_keypair(tmp.path(), [0x31u8; 32]);
        let bin_dir = tmp.path().join("helper");
        std::fs::create_dir(&bin_dir).unwrap();
        let ran = tmp.path().join("helper-ran");
        let helper = bin_dir.join("eb-where");
        std::fs::write(
            &helper,
            format!("#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n", ran.display()),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(helper_is_trusted(&helper));

        let emit = std::process::Command::new(super::eb_stack_bin())
            .env("EB_WHERE_BIN", &helper)
            .args([
                "stack",
                "inventory",
                "--target",
                "x86_64-zen2",
                "--shard",
                "shard-01",
                "--modules-dir",
                z2.to_str().unwrap(),
                "--out-dir",
                inv.to_str().unwrap(),
                "--key",
                priv_pem.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            emit.status.success(),
            "emit stderr: {}",
            String::from_utf8_lossy(&emit.stderr)
        );
        let verify = std::process::Command::new(super::eb_stack_bin())
            .env("EB_WHERE_BIN", &helper)
            .args([
                "where",
                "--verify",
                "--inventory-dir",
                inv.to_str().unwrap(),
                "--public-key",
                pub_pem.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "verify stderr: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        assert!(
            !ran.exists(),
            "the helper ran: {:?}",
            std::fs::read_to_string(&ran)
        );
    }
}
