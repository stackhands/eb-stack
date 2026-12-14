//! Explicit waiting forecasts arbitrate through the same admission lock.
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::{Command, Output};

include!("support/write_executable.rs");

/// An executable shell script `name` in `dir`, run as a program.
fn stub(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    write_executable(&path, &format!("#!/bin/sh\n{body}")).unwrap();
    path
}

struct Fixture {
    _directory: tempfile::TempDir,
    quota: PathBuf,
    reservations: PathBuf,
    lock: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let quota = directory.path().join("quota.json");
        let reservations = directory.path().join("reservations");
        let lock = directory.path().join("lock");
        std::fs::create_dir(&reservations).unwrap();
        std::fs::write(&quota, r#"{"inodes_available":500}"#).unwrap();
        Self {
            _directory: directory,
            quota,
            reservations,
            lock,
        }
    }

    fn record(&self, job: &str, phase: Option<&str>) {
        let mut record =
            json!({"job":job,"footprint":300,"margin":100,"ts":"2026-11-12T00:00:00Z"});
        if let Some(phase) = phase {
            record["phase"] = json!(phase);
        }
        std::fs::write(
            self.reservations.join(format!("{job}.json")),
            record.to_string(),
        )
        .unwrap();
    }

    fn read(&self, job: &str) -> Value {
        serde_json::from_slice(
            &std::fs::read(self.reservations.join(format!("{job}.json"))).unwrap(),
        )
        .unwrap()
    }

    fn command(&self, job: &str, lock: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
        command.args(["stack", "admit", "--quota-json"]);
        command.arg(&self.quota);
        command.args(["--reservations"]).arg(&self.reservations);
        command.args([
            "--job",
            job,
            "--footprint",
            "300",
            "--margin",
            "100",
            "--unknown-reserve",
            "200",
            "--live-jobs",
            "11,12",
        ]);
        if lock {
            command
                .arg("--lock")
                .arg(&self.lock)
                .args(["--lock-kind", "posix"]);
        }
        command
    }

    fn admit(&self, job: &str, lock: bool) -> (Output, Value) {
        let output = self.command(job, lock).output().unwrap();
        let report = serde_json::from_slice(&output.stdout).unwrap();
        (output, report)
    }
}

#[test]
fn waiting_candidates_admit_one_writer_without_erasing_declared_peaks() {
    let fixture = Fixture::new();
    fixture.record("11", Some("forecast"));
    fixture.record("12", Some("forecast"));
    let (first, report) = fixture.admit("11", true);
    assert_eq!(first.status.code(), Some(78), "{report}");
    assert_eq!(report["reserved"], 300);
    assert_eq!(fixture.read("11")["phase"], "waiting");
    assert_eq!(fixture.read("11")["footprint"], 300);
    let (second, report) = fixture.admit("12", true);
    assert!(second.status.success(), "{report}");
    assert_eq!(report["reserved"], 0);
    assert_eq!(report["unknown"], json!([]));
    assert_eq!(fixture.read("12")["phase"], "admitted");
    assert_eq!(fixture.read("12")["footprint"], 300);
    let (again, report) = fixture.admit("11", true);
    assert_eq!(again.status.code(), Some(78), "{report}");
    assert_eq!(report["reserved"], 300);
}

#[test]
fn legacy_and_setup_records_keep_their_full_forecasts() {
    for phase in [None, Some("forecast"), Some("admitted")] {
        let fixture = Fixture::new();
        fixture.record("11", phase);
        fixture.record("12", Some("forecast"));
        let (output, report) = fixture.admit("12", true);
        assert_eq!(output.status.code(), Some(78), "{report}");
        assert_eq!(report["reserved"], 300);
        assert_eq!(fixture.read("11")["footprint"], 300);
        assert_eq!(
            fixture.read("11").get("phase").and_then(Value::as_str),
            phase
        );
    }
}

#[test]
fn waiting_records_are_fully_counted_without_a_shared_lock() {
    let fixture = Fixture::new();
    fixture.record("11", Some("waiting"));
    fixture.record("12", Some("forecast"));
    let (output, report) = fixture.admit("12", false);
    assert_eq!(output.status.code(), Some(78), "{report}");
    assert_eq!(report["reserved"], 300);
    assert_eq!(fixture.read("12")["phase"], "forecast");
}

#[test]
fn invalid_lifecycle_refuses_without_mutating_records() {
    let fixture = Fixture::new();
    fixture.record("11", Some("unverified"));
    fixture.record("12", Some("forecast"));
    let before = std::fs::read(fixture.reservations.join("12.json")).unwrap();
    let output = fixture.command("12", true).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("reservation phase"));
    assert_eq!(
        std::fs::read(fixture.reservations.join("12.json")).unwrap(),
        before
    );
}

#[test]
fn a_failed_quota_observation_never_admits_a_waiting_candidate() {
    let fixture = Fixture::new();
    fixture.record("11", Some("waiting"));
    fixture.record("12", Some("forecast"));
    let mmlsquota = stub(fixture._directory.path(), "mmlsquota", "exit 9\n");
    let output = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["stack", "admit", "--quota-gpfs", "scratch", "--quota-user"])
        .args(["builder", "--mmlsquota"])
        .arg(&mmlsquota)
        .arg("--reservations")
        .arg(&fixture.reservations)
        .args([
            "--job",
            "12",
            "--footprint",
            "300",
            "--margin",
            "100",
            "--lock",
        ])
        .arg(&fixture.lock)
        .args(["--lock-kind", "posix", "--live-jobs", "11,12"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(78));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["admitted"], false);
    let refusal = report["refusal"].as_str().unwrap();
    assert!(
        refusal.contains(&format!(
            "{} -u builder -Y scratch exited",
            mmlsquota.display()
        )),
        "{refusal}"
    );
    assert_eq!(fixture.read("12")["phase"], "waiting");
}

#[test]
fn independent_processes_cannot_commit_both_large_writers() {
    for _ in 0..4 {
        let fixture = Fixture::new();
        fixture.record("11", Some("forecast"));
        fixture.record("12", Some("forecast"));
        let mut left = fixture.command("11", true).spawn().unwrap();
        let mut right = fixture.command("12", true).spawn().unwrap();
        let mut codes = [
            left.wait().unwrap().code().unwrap(),
            right.wait().unwrap().code().unwrap(),
        ];
        codes.sort_unstable();
        assert_eq!(codes, [0, 78]);
        let admitted = ["11", "12"]
            .into_iter()
            .filter(|job| fixture.read(job)["phase"] == "admitted")
            .count();
        assert_eq!(admitted, 1);
        assert_eq!(fixture.read("11")["footprint"], 300);
        assert_eq!(fixture.read("12")["footprint"], 300);
    }
}

#[test]
fn stale_waiting_records_follow_the_explicit_stale_removal_policy() {
    let fixture = Fixture::new();
    fixture.record("11", Some("waiting"));
    fixture.record("12", Some("forecast"));
    let output = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["stack", "admit", "--quota-json"])
        .arg(&fixture.quota)
        .arg("--reservations")
        .arg(&fixture.reservations)
        .args([
            "--job",
            "12",
            "--footprint",
            "300",
            "--margin",
            "100",
            "--live-jobs",
            "12",
            "--drop-stale",
            "--lock",
        ])
        .arg(&fixture.lock)
        .args(["--lock-kind", "posix"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!fixture.reservations.join("11.json").exists());
}

#[test]
fn failed_scheduler_snapshot_preserves_every_reservation_even_with_drop_stale() {
    for phase in [None, Some("forecast"), Some("waiting"), Some("admitted")] {
        let fixture = Fixture::new();
        fixture.record("11", phase);
        fixture.record("12", Some("forecast"));
        let path = fixture.reservations.join("11.json");
        let mut first = fixture.read("11");
        first["footprint"] = json!(351000);
        std::fs::write(&path, first.to_string()).unwrap();
        let original = std::fs::read(&path).unwrap();
        std::fs::write(&fixture.quota, r#"{"inodes_available":1000000}"#).unwrap();
        let squeue = stub(fixture._directory.path(), "squeue", "exit 2\n");
        let output = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
            .args(["stack", "admit", "--quota-json"])
            .arg(&fixture.quota)
            .arg("--reservations")
            .arg(&fixture.reservations)
            .args([
                "--job",
                "12",
                "--footprint",
                "300",
                "--margin",
                "100",
                "--drop-stale",
                "--live-jobs-user",
                "builder",
                "--squeue",
            ])
            .arg(&squeue)
            .arg("--lock")
            .arg(&fixture.lock)
            .args(["--lock-kind", "posix"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(78));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["admitted"], false);
        assert_eq!(report["live_jobs"], Value::Null);
        assert_eq!(report["reserved"], 351000);
        assert_eq!(report["stale"], json!([]));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(fixture.read("12")["phase"], "waiting");
        let (retry, report) = fixture.admit("12", true);
        assert!(retry.status.success(), "{report}");
        assert_eq!(fixture.read("12")["phase"], "admitted");
    }
}

#[test]
fn invalid_ts_rejects_with_exit_2_before_locking_mutating_or_running_commands() {
    let fixture = Fixture::new();
    fixture.record("12", Some("forecast"));
    let before = std::fs::read(fixture.reservations.join("12.json")).unwrap();
    let quota_ran = fixture._directory.path().join("quota-ran");
    let live_ran = fixture._directory.path().join("live-ran");
    let mmlsquota = stub(
        fixture._directory.path(),
        "mmlsquota",
        &format!("touch '{}'\n", quota_ran.display()),
    );
    let squeue = stub(
        fixture._directory.path(),
        "squeue",
        &format!("touch '{}'\nprintf '11:a\\n12:b\\n'\n", live_ran.display()),
    );

    let output = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(["stack", "admit", "--quota-gpfs", "scratch"])
        .args(["--quota-user", "builder", "--mmlsquota"])
        .arg(&mmlsquota)
        .args(["--live-jobs-user", "builder", "--squeue"])
        .arg(&squeue)
        .arg("--reservations")
        .arg(&fixture.reservations)
        .args(["--job", "12", "--footprint", "300", "--margin", "100"])
        .arg("--lock")
        .arg(&fixture.lock)
        .args(["--lock-kind", "posix", "--ts", "not-a-time"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--ts not-a-time"),
        "expected --ts flag name in stderr: {stderr}"
    );
    assert!(
        !stderr.contains("--generated-at"),
        "unexpected --generated-at in stderr: {stderr}"
    );
    assert!(
        !fixture.lock.exists(),
        "lock file should not be created on rejected usage"
    );
    assert_eq!(
        std::fs::read(fixture.reservations.join("12.json")).unwrap(),
        before,
        "forecast record must stay untouched when usage is rejected"
    );
    assert!(
        !quota_ran.exists(),
        "mmlsquota must not run when usage is rejected"
    );
    assert!(
        !live_ran.exists(),
        "squeue must not run when usage is rejected"
    );
}

#[test]
fn invalid_request_sources_reject_before_locking_or_mutating_records() {
    let fixture = Fixture::new();
    fixture.record("12", Some("forecast"));
    let before = std::fs::read(fixture.reservations.join("12.json")).unwrap();
    // No program is written: a rejected request runs none.
    let gpfs = |filesystem: &str, user: &str| eb_stack::inode_budget::GpfsQuotaSource {
        filesystem: filesystem.into(),
        user: user.into(),
        mmlsquota: fixture._directory.path().join("mmlsquota"),
    };
    let squeue = |user: &str, skip: &[&str]| eb_stack::inode_budget::SqueueSource {
        user: user.into(),
        skip: skip.iter().map(|prefix| (*prefix).to_string()).collect(),
        squeue: fixture._directory.path().join("squeue"),
    };
    let base = || eb_stack::inode_budget::AdmitRequest {
        quota_json: None,
        quota_gpfs: Some(gpfs("scratch", "builder")),
        lock: Some(fixture.lock.clone()),
        lock_kind: eb_stack::inode_budget::LockKind::Posix,
        lock_timeout_s: eb_stack::inode_budget::DEFAULT_LOCK_TIMEOUT_S,
        unknown_reserve: 0,
        drop_stale: false,
        footprint: 300,
        job: "12".into(),
        reservations: fixture.reservations.clone(),
        shared_reservations: false,
        margin: 100,
        live_jobs: None,
        live_jobs_squeue: Some(squeue("builder", &["test-"])),
        ts: None,
    };

    let cases = [
        eb_stack::inode_budget::AdmitRequest {
            quota_gpfs: Some(gpfs("", "builder")),
            ..base()
        },
        eb_stack::inode_budget::AdmitRequest {
            quota_gpfs: Some(gpfs("scratch", "-x")),
            ..base()
        },
        eb_stack::inode_budget::AdmitRequest {
            live_jobs_squeue: Some(squeue("", &[])),
            ..base()
        },
        eb_stack::inode_budget::AdmitRequest {
            live_jobs_squeue: Some(squeue("builder", &["test-", ""])),
            ..base()
        },
        eb_stack::inode_budget::AdmitRequest {
            quota_json: None,
            quota_gpfs: None,
            lock: Some(fixture.lock.clone()),
            lock_kind: eb_stack::inode_budget::LockKind::Posix,
            lock_timeout_s: eb_stack::inode_budget::DEFAULT_LOCK_TIMEOUT_S,
            unknown_reserve: 0,
            drop_stale: false,
            footprint: 300,
            job: "12".into(),
            reservations: fixture.reservations.clone(),
            shared_reservations: false,
            margin: 100,
            live_jobs: Some(vec!["12".into()]),
            live_jobs_squeue: None,
            ts: None,
        },
        eb_stack::inode_budget::AdmitRequest {
            quota_json: Some(fixture.quota.clone()),
            quota_gpfs: Some(gpfs("scratch", "builder")),
            lock: Some(fixture.lock.clone()),
            lock_kind: eb_stack::inode_budget::LockKind::Posix,
            lock_timeout_s: eb_stack::inode_budget::DEFAULT_LOCK_TIMEOUT_S,
            unknown_reserve: 0,
            drop_stale: false,
            footprint: 300,
            job: "12".into(),
            reservations: fixture.reservations.clone(),
            shared_reservations: false,
            margin: 100,
            live_jobs: Some(vec!["12".into()]),
            live_jobs_squeue: None,
            ts: None,
        },
        eb_stack::inode_budget::AdmitRequest {
            quota_json: Some(fixture.quota.clone()),
            quota_gpfs: None,
            lock: Some(fixture.lock.clone()),
            lock_kind: eb_stack::inode_budget::LockKind::Posix,
            lock_timeout_s: eb_stack::inode_budget::DEFAULT_LOCK_TIMEOUT_S,
            unknown_reserve: 0,
            drop_stale: false,
            footprint: 300,
            job: "12".into(),
            reservations: fixture.reservations.clone(),
            shared_reservations: false,
            margin: 100,
            live_jobs: Some(vec!["12".into()]),
            live_jobs_squeue: Some(squeue("builder", &[])),
            ts: None,
        },
    ];

    for request in cases {
        let error = eb_stack::inode_budget::run_stack_admit(&request)
            .err()
            .expect("invalid request should fail");
        assert!(
            error
                .downcast_ref::<eb_stack::cli_parse::UsageError>()
                .is_some(),
            "expected usage error, got: {error:#}"
        );
        assert!(
            !fixture.lock.exists(),
            "lock file should not be created on rejected request"
        );
        assert_eq!(
            std::fs::read(fixture.reservations.join("12.json")).unwrap(),
            before,
            "forecast record must stay untouched on rejected request"
        );
    }

    let bad_kind = eb_stack::inode_budget::LockKind::parse("lockf")
        .expect_err("unknown lock kind should fail");
    assert!(
        bad_kind
            .downcast_ref::<eb_stack::cli_parse::UsageError>()
            .is_some(),
        "expected usage error from LockKind::parse, got: {bad_kind:#}"
    );
}
