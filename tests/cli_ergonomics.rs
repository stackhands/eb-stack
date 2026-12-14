//! What a person sees when a command fails, and what `--help` promises.

use std::path::Path;
use std::process::Command;

#[test]
fn toolchain_and_stack_policy_use_one_name_across_commands() {
    let help = help_text(&["stack".into(), "solve".into()]);
    assert!(
        help.contains("--stack-policy"),
        "stack solve help should show the shared policy flag:\n{help}"
    );
    assert!(
        !help.contains("--policy "),
        "the old spelling stays an alias and is not a second flag:\n{help}"
    );

    let temp = tempfile::tempdir().expect("tempdir");
    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let missing = temp.path().join("no-policy.toml");
    assert_status(
        &[
            "stack",
            "solve",
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--stack-policy",
            missing.to_str().unwrap(),
        ],
        1,
        missing.to_str().unwrap(),
    );

    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        "package:\n  name: eon\n  version: 1.0.0\nsource:\n  url: https://example.invalid/eon.tar.gz\n  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .expect("recipe");
    let out_dir = temp.path().join("bundle");
    let ok = output(&[
        "package",
        "inspect",
        "--source",
        source.to_str().unwrap(),
        "--format",
        "conda-forge",
        "--toolchain",
        "foss/2026.1",
        "--out-dir",
        out_dir.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8(ok.stderr).expect("utf8");
    assert!(ok.status.success(), "{stderr}");
    let plan = std::fs::read_to_string(out_dir.join("package.plan.json")).expect("plan");
    assert!(plan.contains("2026.1"), "{plan}");
    assert!(plan.contains("foss"), "{plan}");

    assert_status(
        &[
            "package",
            "inspect",
            "--source",
            source.to_str().unwrap(),
            "--format",
            "conda-forge",
            "--toolchain",
            "foss",
            "--out-dir",
            temp.path().join("bad").to_str().unwrap(),
        ],
        2,
        "--toolchain foss:",
    );
}

#[test]
fn toolchain_system_is_a_name_with_an_empty_version() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        "package:\n  name: eon\n  version: 1.0.0\nsource:\n  url: https://example.invalid/eon.tar.gz\n  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .expect("recipe");
    for spec in ["system", "SYSTEM", "system/"] {
        let out_dir = temp.path().join(spec.replace('/', "slash"));
        let result = output(&[
            "package",
            "inspect",
            "--source",
            source.to_str().unwrap(),
            "--format",
            "conda-forge",
            "--toolchain",
            spec,
            "--out-dir",
            out_dir.to_str().unwrap(),
        ]);
        let stderr = String::from_utf8(result.stderr).expect("utf8");
        assert!(
            result.status.success(),
            "--toolchain {spec} should be accepted:\n{stderr}"
        );
        let plan = std::fs::read_to_string(out_dir.join("package.plan.json")).expect("plan");
        assert!(
            plan.contains("\"name\": \"system\"") && plan.contains("\"version\": \"\""),
            "--toolchain {spec} should record the SYSTEM toolchain:\n{plan}"
        );
    }

    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let solved = output(&[
        "stack",
        "solve",
        "--easyconfigs",
        tree.to_str().unwrap(),
        "--toolchain",
        "SYSTEM",
        "--root",
        "zlib",
    ]);
    let stderr = String::from_utf8(solved.stderr).expect("utf8");
    assert_ne!(
        solved.status.code(),
        Some(2),
        "--toolchain SYSTEM is not a usage error:\n{stderr}"
    );
    assert!(!stderr.contains("expected name/version"), "{stderr}");
}

fn bin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_eb-stack"));
    command.env("RUST_BACKTRACE", "1");
    command
}

fn output(args: &[&str]) -> std::process::Output {
    bin().args(args).output().expect("run eb-stack")
}

fn help_text(args: &[String]) -> String {
    let mut full: Vec<&str> = args.iter().map(String::as_str).collect();
    full.push("--help");
    let result = output(&full);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).expect("utf8")
}

/// Subcommands a person runs. `help` is not one of them.
fn leaves() -> Vec<Vec<String>> {
    let mut found = Vec::new();
    let mut queue = vec![Vec::new()];
    while let Some(prefix) = queue.pop() {
        let text = help_text(&prefix);
        let mut commands = Vec::new();
        let mut in_commands = false;
        for line in text.lines() {
            if line.trim() == "Commands:" {
                in_commands = true;
                continue;
            }
            if !in_commands {
                continue;
            }
            if line.trim().is_empty() {
                if !commands.is_empty() {
                    break;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("  ") {
                if rest.starts_with(' ') || rest.starts_with('-') {
                    continue;
                }
                if let Some(name) = rest.split_whitespace().next() {
                    if name != "help" {
                        commands.push(name.to_string());
                    }
                }
            } else if !commands.is_empty() {
                break;
            }
        }
        if commands.is_empty() {
            found.push(prefix);
        } else {
            for name in commands {
                let mut next = prefix.clone();
                next.push(name);
                queue.push(next);
            }
        }
    }
    found
}

fn flag_is_described(lines: &[&str], index: usize) -> bool {
    let line = lines[index];
    let trimmed = line.trim();
    if trimmed.starts_with("-h,") || trimmed == "--help" {
        return true;
    }
    // A one-line form puts the description after the flag and its value.
    let after_flag = trimmed
        .split_once(' ')
        .map(|(_, rest)| rest.trim())
        .unwrap_or("");
    let after_value = after_flag
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>').map(|(_, tail)| tail.trim()))
        .or_else(|| {
            after_flag
                .strip_prefix('[')
                .and_then(|rest| rest.split_once(']').map(|(_, tail)| tail.trim()))
        })
        .unwrap_or(after_flag);
    if !after_value.is_empty() && !after_value.starts_with('[') && !after_value.starts_with('<') {
        return true;
    }
    let mut next = index + 1;
    while next < lines.len() && lines[next].trim().is_empty() {
        next += 1;
    }
    let Some(following) = lines.get(next) else {
        return false;
    };
    let following_trim = following.trim();
    if following_trim.starts_with("[default:") && following_trim.ends_with(']') {
        return false;
    }
    following.starts_with("          ")
        && !following_trim.is_empty()
        && !following_trim.starts_with("--")
        && !following_trim.starts_with("-h,")
}

/// A help-example token that names a stand-in rather than a file in this tree.
fn example_placeholder(token: &str) -> bool {
    if token.starts_with('<') && token.ends_with('>') && token.len() > 2 {
        return true;
    }
    let bare = token.trim_end_matches('/');
    !bare.is_empty()
        && bare
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

/// `foss/2026.1` and `GCCcore/15.2.0` are toolchain specs. `x86_64/amd/zen4`
/// and `aarch64/a64fx` are architecture ids.
fn example_spec(token: &str) -> bool {
    let Some((head, tail)) = token.split_once('/') else {
        return false;
    };
    if head.chars().any(|c| c.is_ascii_lowercase())
        && tail.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return !tail.contains('.');
    }
    matches!(head, "x86_64" | "aarch64" | "riscv64" | "amd" | "generic")
}

fn example_path_token(token: &str) -> bool {
    const EXTS: &[&str] = &[
        ".txt", ".tsv", ".yml", ".yaml", ".eb", ".json", ".toml", ".md", ".py", ".list", ".org",
    ];
    if token.starts_with('-') || token.starts_with('$') || token.starts_with('~') {
        return false;
    }
    if example_placeholder(token) || example_spec(token) {
        return false;
    }
    token.contains('/') || EXTS.iter().any(|ext| token.ends_with(ext))
}

#[test]
fn package_plan_index_help_names_a_requirements_list() {
    let help = help_text(&["package".into(), "plan".into()]);
    assert!(
        help.contains("Package:"),
        "package plan --help should name the CRAN field:\n{help}"
    );
    assert!(
        help.contains("name==version"),
        "package plan --help should name the requirements-list form:\n{help}"
    );
    assert!(
        help.contains("no `Package:` field"),
        "package plan --help should say when the file is a name==version list:\n{help}"
    );
}

#[test]
fn stack_gap_help_example_paths_exist() {
    let text = help_text(&["stack".into(), "gap".into()]);
    let examples = text
        .split_once("Examples:")
        .expect("stack gap help has an example")
        .1;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut checked = 0;
    for raw in examples.split_whitespace() {
        let token = raw.trim_matches(|c| matches!(c, '\'' | '"' | ','));
        if !example_path_token(token) {
            continue;
        }
        // `COMMIT=DIR` names the directory after `=`.
        let path = token.split_once('=').map(|(_, dir)| dir).unwrap_or(token);
        if example_placeholder(path) || !example_path_token(path) {
            continue;
        }
        assert!(
            root.join(path).exists(),
            "stack gap --help names {path}, which is not in the tree"
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "stack gap --help example should name a path that exists"
    );
}

#[test]
fn top_level_help_names_every_exit_status_the_reference_lists() {
    let help = help_text(&[]);
    let paragraph = help
        .split("\n\n")
        .find(|block| block.starts_with("Exit status"))
        .expect("eb-stack --help states the exit status");
    let named: Vec<&str> = paragraph.split(|c: char| !c.is_ascii_digit()).collect();
    let reference = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/orgmode/reference/cli.org"),
    )
    .expect("read cli.org");
    let codes: Vec<&str> = reference
        .split_once("* Exit status")
        .expect("cli.org has an exit status section")
        .1
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .filter_map(|line| line.split('|').nth(1).map(str::trim))
        .filter(|cell| !cell.is_empty() && cell.chars().all(|c| c.is_ascii_digit()))
        .collect();
    assert!(
        codes.contains(&"78"),
        "cli.org exit status table: {codes:?}"
    );
    for code in codes {
        assert!(
            named.contains(&code),
            "eb-stack --help does not name exit status {code}:\n{paragraph}"
        );
    }
}

#[test]
fn stack_admit_help_examples_read_the_scheduler_inside_the_lock() {
    let text = help_text(&["stack".into(), "admit".into()]);
    let examples = text
        .split_once("Examples:")
        .expect("stack admit help has an example")
        .1;
    assert!(
        !examples.contains("$("),
        "a stack admit --help example expands a command before the lock:\n{examples}"
    );
    assert!(
        examples.contains("--lock ")
            && examples.contains("--quota-gpfs ")
            && examples.contains("--live-jobs-user "),
        "stack admit --help should show the scheduler read inside --lock:\n{examples}"
    );
}

#[test]
fn campaign_help_shows_how_to_start_a_campaign() {
    let text = help_text(&["campaign".into()]);
    let examples = text
        .split_once("Examples:")
        .expect("campaign help has an example")
        .1;
    assert!(
        examples.contains("eb-stack campaign run "),
        "campaign --help should show campaign run:\n{examples}"
    );
}

#[test]
fn stack_generation_help_maps_every_bundled_eessi_version() {
    let help = help_text(&["stack".into(), "generation".into()]);
    let mapping = help
        .split("\n\n")
        .find(|block| block.contains("data/eessi-generations.toml"))
        .expect("stack generation --help names the table");
    let table = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("data/eessi-generations.toml"),
    )
    .expect("read the bundled table");
    let mut versions = 0;
    let mut lines = table.lines();
    while let Some(line) = lines.next() {
        let Some(version) = line
            .strip_prefix("eessi = \"")
            .and_then(|rest| rest.strip_suffix('"'))
        else {
            continue;
        };
        let generations = lines
            .next()
            .and_then(|next| next.strip_prefix("generations = ["))
            .expect("generations follow eessi");
        assert!(
            mapping.contains(&format!("{version} to ")),
            "stack generation --help does not map EESSI {version}:\n{mapping}"
        );
        for generation in generations
            .trim_end_matches(']')
            .split(',')
            .map(|generation| generation.trim().trim_matches('"'))
        {
            assert!(
                mapping.contains(generation),
                "stack generation --help does not name {generation} for {version}:\n{mapping}"
            );
        }
        versions += 1;
    }
    assert!(versions >= 3, "read {versions} EESSI versions");
}

/// The lines clap prints under one long flag, joined.
fn flag_description(help: &str, flag: &str) -> Option<String> {
    let mut lines = help
        .lines()
        .skip_while(|line| line.trim_start().split(' ').next() != Some(flag));
    lines.next()?;
    Some(
        lines
            .take_while(|line| !line.trim_start().starts_with('-'))
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[test]
fn every_installed_modulerc_help_says_a_module_tree_is_read() {
    let mut checked = Vec::new();
    for command in leaves() {
        let help = help_text(&command);
        let Some(description) = flag_description(&help, "--installed-modulerc") else {
            continue;
        };
        assert!(
            description.contains("module tree"),
            "{} --installed-modulerc also reads a module tree:\n{description}",
            command.join(" ")
        );
        checked.push(command.join(" "));
    }
    assert!(
        checked.len() >= 3,
        "commands with --installed-modulerc: {checked:?}"
    );
}

#[test]
fn every_command_help_has_an_example_and_describes_every_flag() {
    let commands = leaves();
    assert!(
        commands.len() >= 20,
        "walked too few commands: {commands:?}"
    );
    for command in commands {
        let text = help_text(&command);
        assert!(
            text.contains("Examples:"),
            "{} --help has no example:\n{text}",
            command.join(" ")
        );
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let is_flag = trimmed.starts_with("--") || trimmed.starts_with("-h,");
            if !is_flag {
                continue;
            }
            assert!(
                flag_is_described(&lines, index),
                "{} flag has no description:\n{line}\n{text}",
                command.join(" ")
            );
        }
    }
}

#[test]
fn a_failure_names_the_problem_and_prints_no_backtrace() {
    let missing = output(&[
        "package",
        "inspect",
        "--source",
        "/no/such/recipe.yaml",
        "--toolchain",
        "foss/2026.1",
        "--out-dir",
        "/tmp/eb-stack-cli-ergonomics-out",
    ]);
    assert_eq!(missing.status.code(), Some(1));
    let stderr = String::from_utf8(missing.stderr).expect("utf8");
    assert!(
        stderr.starts_with("error: "),
        "failures use the same prefix as clap: {stderr}"
    );
    assert!(
        stderr.contains("--source") && stderr.contains("/no/such/recipe.yaml"),
        "a missing file names the flag and the path: {stderr}"
    );
    assert!(
        !stderr.contains("Stack backtrace") && !stderr.contains("panicked at"),
        "a missing file is not a crash: {stderr}"
    );
    assert!(missing.stdout.is_empty(), "failures stay on stderr");

    let temp = tempfile::tempdir().expect("tempdir");
    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let tree = tree.to_str().unwrap();
    let policy = temp.path().join("nope.json");
    let policy = policy.to_str().unwrap();
    assert_names_flag(
        &[
            "stack",
            "solve",
            "--easyconfigs",
            tree,
            "--stack-policy",
            policy,
        ],
        "--stack-policy",
        policy,
    );
    let lock = temp.path().join("nope.lock.json");
    let lock = lock.to_str().unwrap();
    assert_names_flag(&["stack", "sbom", "--lock", lock], "--lock", lock);
    assert_names_flag(&["stack", "easystack", "--lock", lock], "--lock", lock);
    let source = temp.path().join("nope.eb");
    let source = source.to_str().unwrap();
    let out = temp.path().join("out");
    let out = out.to_str().unwrap();
    assert_names_flag(
        &[
            "package",
            "bump",
            "--source",
            source,
            "--toolchain",
            "foss/2026.1",
            "--easyconfigs",
            tree,
            "--out-dir",
            out,
        ],
        "--source",
        source,
    );
    let recipe = temp.path().join("missing.eb");
    let recipe = recipe.to_str().unwrap();
    assert_names_flag(&["recipe", "lint", recipe], "recipe", recipe);
}

#[test]
fn an_empty_toolchain_name_is_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        "package:\n  name: eon\n  version: 1.0.0\nsource:\n  url: https://example.invalid/eon.tar.gz\n  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .expect("recipe");
    let out = temp.path().join("out");
    let result = output(&[
        "package",
        "inspect",
        "--source",
        source.to_str().unwrap(),
        "--format",
        "conda-forge",
        "--toolchain-name",
        "",
        "--toolchain-version",
        "2026.1",
        "--out-dir",
        out.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--toolchain-name must not be empty"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("accepted for compatibility"),
        "an empty name is rejected, so it is not accepted:\n{stderr}"
    );
    assert!(result.stdout.is_empty(), "{stderr}");
    assert!(!out.exists(), "left {}", out.display());
}

#[test]
fn inspect_with_a_lone_toolchain_version_uses_foss() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        "package:\n  name: eon\n  version: 1.0.0\nsource:\n  url: https://example.invalid/eon.tar.gz\n  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .expect("recipe");
    let out = temp.path().join("out");
    let result = output(&[
        "package",
        "inspect",
        "--source",
        source.to_str().unwrap(),
        "--format",
        "conda-forge",
        "--toolchain-version",
        "2026.1",
        "--out-dir",
        out.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("--toolchain-version is accepted for compatibility"),
        "{stderr}"
    );
    let plan: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(out.join("package.plan.json")).expect("plan"),
    )
    .expect("plan json");
    assert_eq!(
        plan["build"]["toolchain"],
        serde_json::json!({"name": "foss", "version": "2026.1"}),
        "0.3.0 filled a missing --toolchain-name with foss"
    );
}

#[test]
fn stack_solve_accepts_the_hidden_policy_alias() {
    let temp = tempfile::tempdir().expect("tempdir");
    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let missing = temp.path().join("no-policy.toml");
    let result = output(&[
        "stack",
        "solve",
        "--easyconfigs",
        tree.to_str().unwrap(),
        "--policy",
        missing.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(
        result.status.code(),
        Some(1),
        "--policy is the hidden alias, so a missing file is status 1:\n{stderr}"
    );
    assert!(stderr.contains(missing.to_str().unwrap()), "{stderr}");
    assert!(
        stderr.contains("accepted for compatibility"),
        "the retired spelling should warn:\n{stderr}"
    );
    assert!(result.stdout.is_empty(), "{stderr}");
}

#[test]
fn toolchain_spec_rejects_a_split_version() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(
        &source,
        "package:\n  name: eon\n  version: 1.0.0\nsource:\n  url: https://example.invalid/eon.tar.gz\n  sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .expect("recipe");
    let out = temp.path().join("out");
    let result = output(&[
        "package",
        "inspect",
        "--source",
        source.to_str().unwrap(),
        "--format",
        "conda-forge",
        "--toolchain",
        "foss/2026.1",
        "--toolchain-version",
        "2025a",
        "--out-dir",
        out.to_str().unwrap(),
    ]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    assert!(result.stdout.is_empty(), "{stderr}");
    assert!(!out.exists(), "left {}", out.display());
}

#[test]
fn an_io_error_is_printed_once() {
    let result = output(&[
        "stack",
        "solve",
        "--easyconfigs",
        "/nope-tree",
        "--toolchain",
        "foss/2026.1",
        "--root",
        "zlib",
    ]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr.matches("(os error 2)").count(),
        1,
        "the operating-system error is printed once: {stderr}"
    );
    assert!(stderr.contains("--easyconfigs /nope-tree"), "{stderr}");
    assert!(stderr.contains("IO /nope-tree:"), "{stderr}");
}

#[test]
fn a_missing_recipe_names_the_argument_once() {
    let missing = "/nope.eb";
    let check = output(&[
        "recipe",
        "check",
        "--recipe",
        missing,
        "--easyconfigs",
        "/nope-tree",
    ]);
    let stderr = String::from_utf8(check.stderr).expect("utf8");
    assert_eq!(check.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("--recipe"), "{stderr}");
    assert_eq!(stderr.matches(missing).count(), 1, "{stderr}");

    for extra in [Vec::<&str>::new(), vec!["--dry-run"]] {
        let mut args = vec!["recipe", "format", missing];
        args.extend(extra);
        let formatted = output(&args);
        let stderr = String::from_utf8(formatted.stderr).expect("utf8");
        assert_eq!(formatted.status.code(), Some(1), "{args:?}\n{stderr}");
        assert!(stderr.contains("recipe"), "{stderr}");
        assert_eq!(stderr.matches(missing).count(), 1, "{stderr}");
        assert!(!stderr.contains("io: read"), "{stderr}");
    }
}

#[test]
fn a_missing_lock_names_the_path_once() {
    let temp = tempfile::tempdir().expect("tempdir");
    let lock = temp.path().join("nope.lock.json");
    let lock = lock.to_str().unwrap();
    let sbom_out = temp.path().join("out.cdx.json");
    let easy_out = temp.path().join("out.yml");
    for args in [
        vec![
            "stack",
            "sbom",
            "--lock",
            lock,
            "--out",
            sbom_out.to_str().unwrap(),
        ],
        vec![
            "stack",
            "easystack",
            "--lock",
            lock,
            "--out",
            easy_out.to_str().unwrap(),
        ],
    ] {
        let result = output(&args);
        let stderr = String::from_utf8(result.stderr).expect("utf8");
        assert_eq!(result.status.code(), Some(1), "{args:?}\n{stderr}");
        assert!(stderr.contains("--lock"), "{stderr}");
        assert_eq!(
            stderr.matches(lock).count(),
            1,
            "the lock path is named once: {stderr}"
        );
        assert!(!stderr.contains("read "), "{stderr}");
    }
    assert!(!sbom_out.exists());
    assert!(!easy_out.exists());
}

fn assert_names_flag(args: &[&str], flag: &str, path: &str) {
    let result = output(args);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(1), "args {args:?}\n{stderr}");
    assert!(
        stderr.contains(flag) && stderr.contains(path),
        "a missing file names {flag} and {path}: {stderr}"
    );
    assert!(
        !stderr.contains("Stack backtrace") && !stderr.contains("panicked at"),
        "{stderr}"
    );
    assert!(
        result.stdout.is_empty(),
        "failures stay on stderr: {stderr}"
    );
}

fn assert_status(args: &[&str], code: i32, needle: &str) {
    let result = output(args);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(code), "args {args:?}\n{stderr}");
    assert!(
        stderr.contains(needle),
        "args {args:?} missing {needle:?}\n{stderr}"
    );
    assert!(
        !stderr.contains("Stack backtrace") && !stderr.contains("panicked at"),
        "{stderr}"
    );
}

#[test]
fn a_rejected_command_line_exits_2_and_a_failed_check_exits_1() {
    assert_status(&["easyblock-reach"], 2, "pass --file, --range, or --pr");
    assert_status(
        &[
            "package",
            "inspect",
            "--source",
            "recipe.yaml",
            "--format",
            "nope",
            "--toolchain",
            "foss/2026.1",
            "--out-dir",
            "out",
        ],
        2,
        "--format nope:",
    );
    assert_status(
        &[
            "stack",
            "solve",
            "--easyconfigs",
            "tree",
            "--toolchain",
            "foss",
            "--root",
            "zlib",
        ],
        2,
        "--toolchain foss: expected name/version",
    );
    assert_status(
        &["recipe", "templates", "--name", "Foo"],
        2,
        "--version, or --export",
    );
    assert_status(
        &["recipe", "format", "--out", "one.eb", "a.eb", "b.eb"],
        2,
        "--out requires exactly one recipe path",
    );
    assert_status(
        &[
            "package",
            "bump",
            "--source",
            "recipe.eb",
            "--toolchain",
            "foss/2026.1",
            "--easyconfigs",
            "tree",
            "--dep",
            "notaversion",
            "--out-dir",
            "out",
        ],
        2,
        "--dep expects NAME=VERSION, got \"notaversion\"",
    );

    let temp = tempfile::tempdir().expect("tempdir");
    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let installed = temp.path().join("installed.txt");
    std::fs::write(&installed, "zlib/1.2\n").expect("installed");
    let pr = temp.path().join("pr.json");
    std::fs::write(
        &pr,
        r#"{"number":1,"head_sha":"abc","title":"t","easystacks":[]}"#,
    )
    .expect("pr");
    let stack = temp.path().join("stack.yml");
    std::fs::write(&stack, "easyconfigs: []\n").expect("stack");
    assert_status(
        &[
            "pr-overlap",
            "--pr",
            pr.to_str().unwrap(),
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--installed",
            installed.to_str().unwrap(),
            "--filter-deps",
            "zlib=1=2",
            "--out-dir",
            temp.path().join("overlap").to_str().unwrap(),
        ],
        2,
        "--filter-deps:",
    );
    assert_status(
        &[
            "pr-overlap",
            "--pr",
            pr.to_str().unwrap(),
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--installed",
            installed.to_str().unwrap(),
            "--commit-tree",
            "nocolon",
            "--out-dir",
            temp.path().join("overlap2").to_str().unwrap(),
        ],
        2,
        "--commit-tree wants <commit>=<dir>, got nocolon",
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rebuild_set_fixtures");
    assert_status(
        &[
            "rebuild-set",
            "--changed",
            "zlib-1.3.1-GCCcore-15.2.0.eb",
            "--easystack",
            root.join("eessi-2026.06-eb-5.4.0-2026.1.yml")
                .to_str()
                .unwrap(),
            "--easyconfigs",
            root.join("release").to_str().unwrap(),
            "--installed",
            root.join("installed.txt").to_str().unwrap(),
            "--check-static",
            "--out-dir",
            temp.path().join("rebuild").to_str().unwrap(),
        ],
        2,
        "--check-static needs --prefix",
    );

    let bad_lock = temp.path().join("bad.lock.json");
    std::fs::write(&bad_lock, "{not json").expect("lock");
    assert_status(
        &[
            "stack",
            "sbom",
            "--lock",
            bad_lock.to_str().unwrap(),
            "--out",
            temp.path().join("sbom.json").to_str().unwrap(),
        ],
        1,
        bad_lock.to_str().unwrap(),
    );
    let bad_eb = temp.path().join("bad.eb");
    std::fs::write(&bad_eb, "name = 'Z'\nversion = \n").expect("eb");
    assert_status(
        &["recipe", "lint", bad_eb.to_str().unwrap()],
        1,
        "style errors",
    );
}

#[test]
fn a_bad_input_names_the_flag_the_path_and_the_value() {
    let temp = tempfile::tempdir().expect("tempdir");
    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let installed = temp.path().join("installed.txt");
    std::fs::write(&installed, "zlib/1.2\n").expect("installed");
    let pr = temp.path().join("shape.json");
    std::fs::write(&pr, r#"{"number":"x"}"#).expect("pr");
    assert_status(
        &[
            "pr-overlap",
            "--pr",
            pr.to_str().unwrap(),
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--installed",
            installed.to_str().unwrap(),
            "--out-dir",
            temp.path().join("out").to_str().unwrap(),
        ],
        1,
        pr.to_str().unwrap(),
    );
    let stderr = String::from_utf8(
        output(&[
            "pr-overlap",
            "--pr",
            pr.to_str().unwrap(),
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--installed",
            installed.to_str().unwrap(),
        ])
        .stderr,
    )
    .expect("utf8");
    assert!(
        stderr.contains("--pr") && stderr.contains('x'),
        "the flag and the bad value are both named: {stderr}"
    );

    assert_status(
        &[
            "component-reach",
            "--component",
            "curl",
            "--version",
            "not a req",
            "--generation",
            "2026.1",
            "--easyconfigs",
            tree.to_str().unwrap(),
        ],
        2,
        "--version not a req:",
    );
    assert_status(
        &[
            "component-reach",
            "--component",
            "curl",
            "--version",
            "*",
            "--generation",
            "2026.1",
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--generated-at",
            "yesterday",
        ],
        2,
        "--generated-at yesterday:",
    );
    assert_status(
        &[
            "rebuild-set",
            "--changed",
            "/no/such/changed-list.txt",
            "--easystack",
            temp.path().join("missing.yml").to_str().unwrap(),
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--installed",
            installed.to_str().unwrap(),
        ],
        1,
        "--changed /no/such/changed-list.txt:",
    );

    let config = temp.path().join("target.toml");
    std::fs::write(
        &config,
        "schema_version = 1\n[[targets]]\nname = \"local\"\n",
    )
    .expect("config");
    assert_status(
        &[
            "target",
            "doctor",
            "--config",
            config.to_str().unwrap(),
            "--target",
            "local",
        ],
        1,
        config.to_str().unwrap(),
    );

    let out_dir = temp.path().join("is-a-directory");
    std::fs::create_dir(&out_dir).expect("dir");
    let lock = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/gromacs_2025_to_next/baseline.lock.json");
    assert_status(
        &[
            "stack",
            "sbom",
            "--lock",
            lock.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
        ],
        1,
        out_dir.to_str().unwrap(),
    );
}

#[test]
fn a_command_that_rejects_a_retired_spelling_does_not_call_it_accepted() {
    for args in [
        &["stack", "order", "--toolchain-version", "2025b"][..],
        &["package", "plan", "--policy", "p.toml"],
        &["recipe", "check", "--policy", "p.toml"],
        &["component-reach", "--toolchain-name", "foss"],
    ] {
        let result = output(args);
        let stderr = String::from_utf8(result.stderr).expect("utf8");
        assert_eq!(result.status.code(), Some(2), "{args:?}:\n{stderr}");
        assert!(
            !stderr.contains("accepted for compatibility"),
            "{args:?} rejects the flag, so it is not accepted:\n{stderr}"
        );
    }
}

#[test]
fn a_value_spelled_like_a_retired_flag_does_not_warn() {
    let result = output(&["recipe", "easyblock", "--policy"]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert!(result.status.success(), "{stderr}");
    assert!(
        !stderr.contains("accepted for compatibility"),
        "--policy is the software name here, not a flag:\n{stderr}"
    );
}

#[test]
fn a_missing_toolchain_names_the_toolchain_flag() {
    let temp = tempfile::tempdir().expect("tempdir");
    let source = temp.path().join("recipe.yaml");
    std::fs::write(&source, "package:\n  name: eon\n").expect("recipe");
    let out = temp.path().join("out");
    let tree = temp.path().join("tree");
    std::fs::create_dir(&tree).expect("tree");
    let recipe = temp.path().join("zlib.eb");
    std::fs::write(&recipe, "name = 'zlib'\n").expect("recipe");

    let source = source.to_str().unwrap();
    let out = out.to_str().unwrap();
    let tree = tree.to_str().unwrap();
    let recipe = recipe.to_str().unwrap();
    let cases: [&[&str]; 2] = [
        &["package", "inspect", "--source", source, "--out-dir", out],
        &[
            "package",
            "bump",
            "--source",
            recipe,
            "--easyconfigs",
            tree,
            "--out-dir",
            out,
        ],
    ];
    for args in cases {
        let result = output(args);
        let stderr = String::from_utf8(result.stderr).expect("utf8");
        assert_eq!(result.status.code(), Some(2), "{args:?}:\n{stderr}");
        assert!(
            stderr.contains("--toolchain"),
            "the required flag is --toolchain:\n{stderr}"
        );
        assert!(
            !stderr.contains("--toolchain-name") && !stderr.contains("--toolchain-version"),
            "a missing toolchain must not name the hidden flags:\n{stderr}"
        );
        assert!(
            !stderr.contains("accepted for compatibility"),
            "clap rejects the command before any warning:\n{stderr}"
        );
    }
}

#[test]
fn bump_needs_a_toolchain_name_and_warns_only_on_an_accepted_pair() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = root.join("tests/repro_fixtures/gromacs/GROMACS-2024.4-foss-2023b.eb");
    let tree = root.join("tests/repro_fixtures/universe_foss_2024a");
    let temp = tempfile::tempdir().expect("tempdir");
    let bump = |out: &Path, split: &[&str]| {
        let mut args = vec![
            "package",
            "bump",
            "--source",
            source.to_str().unwrap(),
            "--easyconfigs",
            tree.to_str().unwrap(),
            "--out-dir",
            out.to_str().unwrap(),
        ];
        args.extend_from_slice(split);
        let result = output(&args);
        let stderr = String::from_utf8(result.stderr).expect("utf8");
        (result.status.code(), stderr)
    };

    let out = temp.path().join("version-only");
    let (code, stderr) = bump(&out, &["--toolchain-version", "2024a"]);
    assert_eq!(code, Some(2), "bump has no foss default:\n{stderr}");
    assert!(
        stderr.contains("--toolchain-name and --toolchain-version are required"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("accepted for compatibility"),
        "a rejected pair is not accepted:\n{stderr}"
    );
    assert!(!out.exists(), "left {}", out.display());

    let out = temp.path().join("pair");
    let (code, stderr) = bump(
        &out,
        &["--toolchain-name", "foss", "--toolchain-version", "2024a"],
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains("warning: --toolchain-name is accepted for compatibility")
            && stderr.contains("warning: --toolchain-version is accepted for compatibility"),
        "an accepted pair is warned:\n{stderr}"
    );

    let result = output(&[
        "package",
        "inspect",
        "--source",
        source.to_str().unwrap(),
        "--toolchain-name",
        "foss",
        "--out-dir",
        temp.path().join("name-only").to_str().unwrap(),
    ]);
    let stderr = String::from_utf8(result.stderr).expect("utf8");
    assert_eq!(result.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--toolchain-version is required"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("accepted for compatibility"),
        "a rejected name is not accepted:\n{stderr}"
    );
}

#[test]
fn stack_gap_help_names_files_that_are_in_the_tree() {
    let help = help_text(&["stack".into(), "gap".into()]);
    assert!(
        !help.contains("snellius"),
        "stack gap help must not name a site file that is not in the tree:\n{help}"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "tests/rebuild_set_fixtures/installed.txt",
        "tests/pr_overlap_layer/installed.txt",
        "tests/rebuild_set_fixtures/release",
    ] {
        assert!(root.join(path).exists(), "example path {path} is missing");
        assert!(
            help.contains(path),
            "stack gap help should name {path}:\n{help}"
        );
    }
}

#[test]
fn mcp_skill_does_not_hardcode_a_tool_count() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills/mcp/SKILL.md");
    let text = std::fs::read_to_string(&path).expect("read skill");
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let Some(index) = lower.find("returns ") else {
            continue;
        };
        let after = lower[index + "returns ".len()..].trim_start();
        let Some(token) = after.split_whitespace().next() else {
            continue;
        };
        let digits: String = token.chars().take_while(|c| c.is_ascii_digit()).collect();
        assert!(
            digits.is_empty() || !after.contains("tool"),
            "do not hard-code the MCP tool count:\n{line}"
        );
    }
}
