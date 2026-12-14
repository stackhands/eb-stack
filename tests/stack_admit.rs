//! `stack admit` and `stack footprints` from the command line: the gate the
//! controller runs before one build job, and the table it reads footprints
//! from.

use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn eb_stack(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(args)
        .output()
        .expect("run eb-stack")
}

fn admit(
    quota: &Path,
    reservations: &Path,
    job: &str,
    footprint: &str,
    live: Option<&str>,
) -> Value {
    let mut args = vec![
        "stack",
        "admit",
        "--quota-json",
        quota.to_str().unwrap(),
        "--footprint",
        footprint,
        "--job",
        job,
        "--reservations",
        reservations.to_str().unwrap(),
        "--ts",
        "2026-11-07T12:00:00Z",
        "--drop-stale",
    ];
    if let Some(live) = live {
        args.push("--live-jobs");
        args.push(live);
    }
    let run = eb_stack(&args);
    let stdout = String::from_utf8(run.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(stdout.lines().count(), 1, "one JSON line: {stdout}{stderr}");
    let line: Value =
        serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    let expected = if line["admitted"] == true { 0 } else { 78 };
    assert_eq!(run.status.code(), Some(expected), "{stdout}{stderr}");
    line
}

#[test]
fn a_lane_is_admitted_then_the_next_is_refused_and_a_stale_reservation_is_dropped() {
    let tmp = tempfile::tempdir().unwrap();
    let quota = tmp.path().join("quota.json");
    // 3,000,000 soft minus 2,200,000 used: 800,000 available.
    std::fs::write(
        &quota,
        r#"{"inodes_used": 2200000, "inodes_soft": 3000000, "inodes_hard": 4000000}"#,
    )
    .unwrap();
    let reservations = tmp.path().join("reservations");
    std::fs::create_dir_all(&reservations).unwrap();
    std::fs::write(
        reservations.join("4390.json"),
        r#"{"job": "4390", "footprint": 351000, "ts": "2026-11-06T00:00:00Z"}"#,
    )
    .unwrap();

    // 800,000 - 0 - 351,000 - 100,000 = 349,000: admitted, and 4390, not
    // live any more, is dropped.
    let first = admit(&quota, &reservations, "4401", "351000", Some(""));
    assert_eq!(first["admitted"], true, "{first}");
    assert_eq!(first["reserved"], 0);
    assert_eq!(first["headroom"], 349_000);
    assert_eq!(first["stale"], serde_json::json!(["4390"]));
    assert!(!reservations.join("4390.json").exists());
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(reservations.join("4401.json")).unwrap())
            .unwrap();
    assert_eq!(written["job"], "4401");
    assert_eq!(written["footprint"], 351_000);
    assert_eq!(written["ts"], "2026-11-07T12:00:00Z");

    // 800,000 - 351,000 - 351,000 - 100,000 < 0: refused, exit 78, no file.
    let second = admit(&quota, &reservations, "4402", "351000", Some("4401"));
    assert_eq!(second["admitted"], false, "{second}");
    assert_eq!(second["reserved"], 351_000);
    assert_eq!(second["headroom"], -2_000);
    assert!(!reservations.join("4402.json").exists());

    // A small lane still fits: 800,000 - 351,000 - 61,000 - 100,000.
    let third = admit(&quota, &reservations, "4403", "61000", Some("4401"));
    assert_eq!(third["admitted"], true, "{third}");
    assert_eq!(third["headroom"], 288_000);

    // 4401 asking again is judged on the others alone.
    let again = admit(&quota, &reservations, "4401", "351000", Some("4401,4403"));
    assert_eq!(again["admitted"], true, "{again}");
    assert_eq!(again["reserved"], 61_000);
}

#[test]
fn a_job_the_inodes_cannot_hold_is_refused_with_the_shortfall() {
    let tmp = tempfile::tempdir().unwrap();
    let quota = tmp.path().join("quota.json");
    // 900,000 soft minus 899,000 used: 1,000 available.
    std::fs::write(
        &quota,
        r#"{"inodes_used": 899000, "inodes_soft": 900000, "inodes_hard": 1000000}"#,
    )
    .unwrap();
    let reservations = tmp.path().join("reservations");
    std::fs::create_dir_all(&reservations).unwrap();
    std::fs::write(
        reservations.join("4420.json"),
        r#"{"job": "4420", "footprint": 2000, "ts": "2026-11-06T00:00:00Z"}"#,
    )
    .unwrap();

    // 1,000 - 2,000 - 5,000 - 100,000 = -106,000.
    let refused = admit(&quota, &reservations, "4421", "5000", Some("4420"));
    assert_eq!(refused["admitted"], false, "{refused}");
    assert_eq!(refused["headroom"], -106_000);
    assert_eq!(
        refused["refusal"],
        "106000 inodes short: 1000 available, 2000 reserved, footprint 5000, margin 100000",
        "{refused}"
    );

    std::fs::write(&quota, r#"{"inodes_available": 500000}"#).unwrap();
    let admitted = admit(&quota, &reservations, "4421", "5000", Some("4420"));
    assert_eq!(admitted["admitted"], true, "{admitted}");
    assert_eq!(admitted["refusal"], Value::Null, "{admitted}");
}

#[test]
fn the_quota_may_come_from_stdin_and_a_bad_job_id_is_a_usage_error() {
    use std::io::Write;
    let tmp = tempfile::tempdir().unwrap();
    let reservations = tmp.path().join("reservations");
    let mut child = Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args([
            "stack",
            "admit",
            "--quota-json",
            "-",
            "--footprint",
            "61000",
            "--job",
            "4410",
            "--reservations",
            reservations.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"inodes_available": 200000}"#)
        .unwrap();
    let run = child.wait_with_output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let line: Value = serde_json::from_str(String::from_utf8_lossy(&run.stdout).trim()).unwrap();
    assert_eq!(line["available"], 200_000);
    assert_eq!(line["headroom"], 39_000);
    assert!(
        reservations.join("4410.json").exists(),
        "the directory is created"
    );

    let quota = tmp.path().join("quota.json");
    std::fs::write(&quota, r#"{"inodes_available": 200000}"#).unwrap();
    let bad = eb_stack(&[
        "stack",
        "admit",
        "--quota-json",
        quota.to_str().unwrap(),
        "--footprint",
        "1",
        "--job",
        "../escape",
        "--reservations",
        reservations.to_str().unwrap(),
    ]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--job"));
}

#[test]
fn footprints_take_the_ledger_peak_then_the_table_then_the_classes() {
    let tmp = tempfile::tempdir().unwrap();
    let ledger = tmp.path().join("2025.jsonl");
    let mut log = String::new();
    for (index, (module, peak)) in [
        ("CP2K/2025.2-foss-2025a", 412_345u64),
        ("CP2K/2025.1-foss-2025a", 380_000),
        ("zlib/1.3.1-GCCcore-14.2.0", 1_100),
    ]
    .iter()
    .enumerate()
    {
        let record = serde_json::json!({
            "ts": "2026-11-03T10:00:00Z",
            "actor": "jenkins/run/1",
            "stack": "2025",
            "target": "x86_64/amd/zen4",
            "module": module,
            "location": format!("/sw/{module}"),
            "action": "install",
            "build": {"job": format!("site/{index}"), "inodes_peak": peak},
        });
        let entry = eb_stack::ledger::seal_record(&record, index, "unused").unwrap();
        log.push_str(&entry.line);
        log.push('\n');
    }
    std::fs::write(&ledger, log).unwrap();
    let table = tmp.path().join("site.tsv");
    std::fs::write(&table, "# name\tinodes\nSeisSol\t200000\nzlib\t5000\n").unwrap();
    let out = tmp.path().join("footprints.json");
    let run = eb_stack(&[
        "stack",
        "footprints",
        "--ledger",
        ledger.to_str().unwrap(),
        "--table",
        table.to_str().unwrap(),
        "--generated-at",
        "2026-11-07T00:00:00Z",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "packages=8 ledger=2 table=1 class=5 records=3\n"
    );
    let document: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(document["generated_at"], "2026-11-07T00:00:00Z");
    assert_eq!(document["default"], 60_000);
    assert_eq!(document["footprints"]["CP2K"], 412_345);
    assert_eq!(document["sources"]["CP2K"]["from"], "ledger");
    assert_eq!(
        document["sources"]["CP2K"]["module"],
        "CP2K/2025.2-foss-2025a"
    );
    assert_eq!(document["sources"]["CP2K"]["records"], 2);
    // The table's 5000 beats the ledger's 1100 for zlib.
    assert_eq!(document["footprints"]["zlib"], 5_000);
    assert_eq!(document["sources"]["zlib"]["from"], "ledger+table");
    assert_eq!(document["footprints"]["SeisSol"], 200_000);
    assert_eq!(document["sources"]["SeisSol"]["from"], "table");
    assert_eq!(document["footprints"]["LAMMPS"], 150_000);
    assert_eq!(document["sources"]["LAMMPS"]["from"], "class");
    assert!(document["footprints"].get("HDF5").is_none());
}

include!("support/write_executable.rs");

const MMLSQUOTA_HEADER: &str = "mmlsquota:user:HEADER:version:reserved:reserved:filesystemName:quotaType:id:name:blockUsage:blockQuota:blockLimit:blockInDoubt:blockGrace:filesUsage:filesQuota:filesLimit:filesInDoubt:filesGrace:remarks:quota:defQuota:fid:filesetname:";

/// A stand-in program `name` in `dir` that records its arguments, one per
/// line, in `<name>.args` and then runs `body`.
fn stub(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    let args = dir.join(format!("{name}.args"));
    write_executable(
        &path,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{body}",
            args.display()
        ),
    )
    .unwrap();
    path
}

/// `stack admit` reading the quota with `mmlsquota` and the running jobs
/// with `squeue`, both stand-ins in `dir`.
fn admit_observed(dir: &Path, reservations: &Path, extra: &[&str]) -> std::process::Output {
    let mut args = vec![
        "stack".to_string(),
        "admit".into(),
        "--quota-gpfs".into(),
        "scratch".into(),
        "--quota-user".into(),
        "builder".into(),
        "--mmlsquota".into(),
        dir.join("mmlsquota").display().to_string(),
        "--live-jobs-user".into(),
        "builder".into(),
        "--squeue".into(),
        dir.join("squeue").display().to_string(),
        "--footprint".into(),
        "200000".into(),
        "--job".into(),
        "4403".into(),
        "--reservations".into(),
        reservations.display().to_string(),
        "--lock".into(),
        dir.join("admission.lock").display().to_string(),
        "--ts".into(),
        "2026-11-07T12:00:00Z".into(),
    ];
    args.extend(extra.iter().map(|arg| (*arg).to_string()));
    Command::new(env!("CARGO_BIN_EXE_eb-stack"))
        .args(&args)
        .output()
        .expect("run eb-stack")
}

fn report(run: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&run.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{error}: {stdout}{}", String::from_utf8_lossy(&run.stderr)))
}

#[test]
fn the_quota_and_the_running_jobs_are_read_from_mmlsquota_and_squeue_without_a_shell() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let reservations = dir.join("reservations");
    std::fs::create_dir(&reservations).unwrap();
    for (job, footprint) in [("4401", 300_000), ("4399", 300_000), ("4410", 300_000)] {
        std::fs::write(
            reservations.join(format!("{job}.json")),
            format!(r#"{{"job":"{job}","footprint":{footprint},"ts":"2026-11-07T00:00:00Z"}}"#),
        )
        .unwrap();
    }
    // A group record and another file system come first; the user record
    // on scratch has 1,800,000 used plus 100,000 in doubt under a soft
    // limit of 3,000,000: 1,100,000 available.
    let rows = [
        MMLSQUOTA_HEADER,
        "mmlsquota:user:0:1:::home:USR:1001:builder:0:0:0:0:none:5:10:20:0:none:e:on:off:::",
        "mmlsquota:user:0:1:::scratch:FILESET:1001:builder:0:0:0:0:none:5:10:20:0:none:e:on:off:::",
        "mmlsquota:user:0:1:::scratch:USR:1001:builder:0:0:0:0:none:1800000:3000000:3500000:100000:none:e:on:off:::",
    ];
    stub(
        dir,
        "mmlsquota",
        &format!("printf '%s\\n' '{}'\n", rows.join("' '")),
    );
    // 4401 runs; 4402 runs as two array tasks; 4410 and 4411 are probe jobs
    // the skip prefixes leave out, so 4410's reservation is stale.
    stub(
        dir,
        "squeue",
        "printf '4401:build-zen4\\n4402+0:build-zen2\\n4402+1:build-zen2\\n4410:probe_a\\n4411:check-x\\n'\n",
    );
    let run = admit_observed(
        dir,
        &reservations,
        &[
            "--live-jobs-skip",
            "probe_",
            "--live-jobs-skip",
            "check-",
            "--unknown-reserve",
            "100000",
        ],
    );
    let line = report(&run);
    assert_eq!(run.status.code(), Some(0), "{line}");
    assert_eq!(line["admitted"], true);
    assert_eq!(line["used"], 1_900_000);
    assert_eq!(line["soft"], 3_000_000);
    assert_eq!(line["hard"], 3_500_000);
    assert_eq!(line["grace"], "none");
    assert_eq!(line["available"], 1_100_000);
    assert_eq!(line["live_jobs"], serde_json::json!(["4401", "4402"]));
    assert_eq!(line["unknown"], serde_json::json!(["4402"]));
    // 300,000 for 4401 and 100,000 for the unknown writer 4402.
    assert_eq!(line["reserved"], 400_000);
    let mut stale: Vec<String> = serde_json::from_value(line["stale"].clone()).unwrap();
    stale.sort();
    assert_eq!(stale, ["4399", "4410"]);
    assert_eq!(line["quota_gpfs"], "scratch");
    assert_eq!(line["quota_user"], "builder");
    assert_eq!(line["live_jobs_user"], "builder");
    assert_eq!(
        line["live_jobs_skip"],
        serde_json::json!(["probe_", "check-"])
    );
    assert!(line.get("live_jobs_cmd").is_none(), "{line}");
    assert_eq!(
        std::fs::read_to_string(dir.join("mmlsquota.args")).unwrap(),
        "-u\nbuilder\n-Y\nscratch\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("squeue.args")).unwrap(),
        "--all\n-h\n-t\nRUNNING\n-u\nbuilder\n-o\n%i:%j\n"
    );
    assert!(reservations.join("4403.json").is_file());
}

#[test]
fn a_failed_mmlsquota_or_squeue_refuses_the_job_and_names_the_program() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let reservations = dir.join("reservations");
    std::fs::create_dir(&reservations).unwrap();
    let record = "mmlsquota:user:0:1:::scratch:USR:1001:builder:0:0:0:0:none:0:3000000:3500000:0:none:e:on:off:::";
    stub(dir, "squeue", "printf '4401:build\\n'\n");

    for (body, reason) in [
        (
            "echo quota server down >&2\nexit 3\n".to_string(),
            format!(
                "{} -u builder -Y scratch exited",
                dir.join("mmlsquota").display()
            ),
        ),
        (
            format!("printf '%s\\n' '{MMLSQUOTA_HEADER}'\n"),
            "no user quota record for scratch".to_string(),
        ),
        (
            format!(
                "printf '%s\\n' '{MMLSQUOTA_HEADER}' '{}'\n",
                record.replace(":0:3000000:", ":12K:3000000:")
            ),
            "non-numeric inode fields in the quota record".to_string(),
        ),
    ] {
        stub(dir, "mmlsquota", &body);
        let run = admit_observed(dir, &reservations, &[]);
        let line = report(&run);
        assert_eq!(run.status.code(), Some(78), "{line}");
        assert_eq!(line["admitted"], false);
        let refusal = line["refusal"].as_str().unwrap();
        assert!(refusal.starts_with("quota observation failed"), "{refusal}");
        assert!(refusal.contains(&reason), "{refusal}");
        assert!(!reservations.join("4403.json").exists());
    }

    stub(
        dir,
        "mmlsquota",
        &format!("printf '%s\\n' '{MMLSQUOTA_HEADER}' '{record}'\n"),
    );
    stub(dir, "squeue", "echo slurm down >&2\nexit 1\n");
    let run = admit_observed(dir, &reservations, &[]);
    let line = report(&run);
    assert_eq!(run.status.code(), Some(78), "{line}");
    let refusal = line["refusal"].as_str().unwrap();
    assert!(
        refusal.starts_with("scheduler observation failed"),
        "{refusal}"
    );
    assert!(
        refusal.contains(&format!(
            "{} --all -h -t RUNNING -u builder -o %i:%j exited",
            dir.join("squeue").display()
        )),
        "{refusal}"
    );
    assert!(refusal.contains("slurm down"), "{refusal}");
    assert!(!reservations.join("4403.json").exists());

    // A program that is not there refuses as well.
    std::fs::remove_file(dir.join("squeue")).unwrap();
    let run = admit_observed(dir, &reservations, &[]);
    assert_eq!(run.status.code(), Some(78));
    let line = report(&run);
    assert!(
        line["refusal"]
            .as_str()
            .unwrap()
            .contains(&format!("run {} --all", dir.join("squeue").display())),
        "{line}"
    );
}

#[test]
fn the_removed_command_flags_are_usage_errors_that_name_the_replacement() {
    for (flag, value, replacement) in [
        (
            "--quota-cmd",
            "mmlsquota-json",
            "pass --quota-gpfs FS --quota-user USER, or --quota-json",
        ),
        (
            "--quota-cmd",
            "-x",
            "pass --quota-gpfs FS --quota-user USER, or --quota-json",
        ),
        (
            "--live-jobs-cmd",
            "squeue --all -h -o %i",
            "pass --live-jobs-user USER --live-jobs-skip PREFIX, or --live-jobs",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let reservations = tmp.path().join("reservations");
        // With every other flag, and with none: the removal is the error.
        let full = [
            "stack",
            "admit",
            "--quota-json",
            "quota.json",
            "--footprint",
            "1",
            "--job",
            "j1",
            "--reservations",
            reservations.to_str().unwrap(),
            flag,
            value,
        ];
        let bare = ["stack", "admit", flag, value];
        for args in [&full[..], &bare[..]] {
            let run = eb_stack(args);
            let stderr = String::from_utf8_lossy(&run.stderr);
            assert_eq!(run.status.code(), Some(2), "{args:?}: {stderr}");
            assert!(
                stderr.contains(&format!(
                    "{flag} was removed because eb-stack runs no shell"
                )),
                "{args:?}: {stderr}"
            );
            assert!(stderr.contains(replacement), "{args:?}: {stderr}");
            assert!(run.stdout.is_empty());
            assert!(!reservations.exists());
        }
    }
}

#[test]
fn the_observed_sources_are_checked_before_anything_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let reservations = dir.join("reservations");
    std::fs::create_dir(&reservations).unwrap();
    let quota = dir.join("quota.json");
    std::fs::write(&quota, r#"{"inodes_available": 1000000}"#).unwrap();
    let quota = quota.display().to_string();
    let common = [
        "stack",
        "admit",
        "--footprint",
        "1",
        "--job",
        "j1",
        "--reservations",
        reservations.to_str().unwrap(),
    ];
    for extra in [
        // --quota-gpfs needs --quota-user and --mmlsquota, and the reverse.
        vec!["--quota-gpfs", "scratch"],
        vec!["--quota-gpfs", "scratch", "--quota-user", "builder"],
        vec!["--quota-gpfs", "scratch", "--mmlsquota", "mmlsquota-stub"],
        vec!["--quota-json", &quota, "--quota-user", "builder"],
        // One quota source.
        vec![
            "--quota-json",
            &quota,
            "--quota-gpfs",
            "scratch",
            "--quota-user",
            "builder",
            "--mmlsquota",
            "mmlsquota-stub",
        ],
        // --mmlsquota only with --quota-gpfs.
        vec!["--quota-json", &quota, "--mmlsquota", "mmlsquota-stub"],
        // One live-jobs source; the skip prefix and squeue need the user.
        vec![
            "--quota-json",
            &quota,
            "--live-jobs",
            "1",
            "--live-jobs-user",
            "builder",
            "--squeue",
            "squeue-stub",
        ],
        // --live-jobs-user needs --squeue: no PATH lookup.
        vec!["--quota-json", &quota, "--live-jobs-user", "builder"],
        vec!["--quota-json", &quota, "--live-jobs-skip", "probe_"],
        vec!["--quota-json", &quota, "--squeue", "squeue-stub"],
        // An empty skip prefix would leave out every job; a user that reads
        // as an option is refused.
        vec![
            "--quota-json",
            &quota,
            "--live-jobs-user",
            "builder",
            "--live-jobs-skip",
            "",
            "--squeue",
            "squeue-stub",
        ],
        vec![
            "--quota-json",
            &quota,
            "--live-jobs-user=-x",
            "--squeue",
            "squeue-stub",
        ],
    ] {
        let args: Vec<&str> = common.iter().copied().chain(extra).collect();
        let run = eb_stack(&args);
        assert_eq!(
            run.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(run.stdout.is_empty(), "{args:?}");
        assert!(!reservations.join("j1.json").exists());
    }
}
