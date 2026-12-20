//! Run EasyBuild with easyblocks from the workspace, and read what it wrote.
//!
//! An easyblock change is only proven by EasyBuild running it: the commands
//! the easyblock generates (`eb -x`, which compiles nothing) and the build
//! and test steps of a real build. These helpers start `eb` with
//! `--include-easyblocks` on workspace files and turn its output into the
//! parts an agent needs: the commands per step, the test step's output, and
//! the error lines. The dry run and real builds are refused unless `EB_STACK_ALLOW_BUILD=1`,
//! so a server on a machine that must not build never starts one.

use crate::workspace_fs::resolve_inside;
use regex::Regex;
use serde::Serialize;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// Environment variable that must be `1` before [`run_eb`] starts a build.
pub const ALLOW_BUILD_ENV: &str = "EB_STACK_ALLOW_BUILD";

/// EasyBuild's step announcements (`== configuring...`) and the step names
/// its log uses (`Starting configure step`).
const STEP_MARKERS: &[(&str, &str)] = &[
    ("fetching files", "fetch"),
    ("creating build dir, resetting environment", "ready"),
    ("unpacking", "extract"),
    ("patching", "patch"),
    ("preparing", "prepare"),
    ("configuring", "configure"),
    ("building", "build"),
    ("testing", "test"),
    ("installing", "install"),
    ("taking care of extensions", "extensions"),
    ("restore after iterating", "restore"),
    ("postprocessing", "postproc"),
    ("sanity checking", "sanitycheck"),
    ("cleaning up", "cleanup"),
    ("creating module", "module"),
    ("permissions", "permissions"),
    ("packaging", "package"),
    ("testing installation", "testcases"),
];

static ANNOUNCE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^== ([a-z][a-z ,]*?)\.\.\.").ok());
static LOG_STEP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bStarting (\w+) step\b").ok());
static METHOD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*\[(\w+?)_step method\]").ok());
static COMMAND: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)running (?:shell )?command:?\s*["'](.+)["']"#).ok());
/// `eb -x` wraps a long command after the opening quote (`running shell command "./configure`).
static COMMAND_OPEN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)running (?:shell )?command:?\s*"(.*)$"#).ok());
/// EasyBuild 5.4 `--trace` puts the command on the next line:
/// `Running shell command in <dir>:` / `>> running shell command:`.
static COMMAND_ANNOUNCE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)running (?:shell )?command\b[^"']*:\s*$"#).ok());
static ANSI: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*[A-Za-z]").ok());
static ERROR_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(^ERROR:|EasyBuildError|\berror:|undefined reference|cannot find -l|\bFAILED\b|Traceback \(most recent call last\)|ModuleNotFoundError|ImportError:)")
        .ok()
});
/// Lmod's error banner. A module that fails to load (EESSI-extend with a
/// missing install prefix, for one) prints it before EasyBuild starts, and
/// wraps the message over the next lines.
static LMOD_ERROR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"Lmod has detected the following error:?\s*(.*)$").ok());
/// EasyBuild 5.4.1 `create_lock` lines.
///
/// The path must end at `.lock`: a longer token such as `Foo.lock.extra`
/// is not a lock directory. The `...` EasyBuild prints after the path is
/// allowed, as is whitespace.
static CREATED_LOCK: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:Creating lock at |Lock created: )(\S+?\.lock)(?:\.\.\.|\s|$)").ok()
});

/// Drop ANSI color so step markers match when EasyBuild's rich console is on.
fn visible(line: &str) -> String {
    match ANSI.as_ref() {
        Some(re) => re.replace_all(line, "").into_owned(),
        None => line.to_string(),
    }
}

/// The step a line starts, when it starts one.
pub fn step_started(line: &str) -> Option<String> {
    let line = visible(line);
    let line = line.as_str();
    if let Some(found) = METHOD.as_ref().and_then(|re| re.captures(line)) {
        return Some(found[1].to_string());
    }
    if let Some(found) = ANNOUNCE.as_ref().and_then(|re| re.captures(line)) {
        let said = found[1].trim();
        return Some(
            STEP_MARKERS
                .iter()
                .find(|(announce, _)| *announce == said)
                .map_or_else(|| said.replace(' ', "_"), |(_, step)| (*step).to_string()),
        );
    }
    LOG_STEP
        .as_ref()
        .and_then(|re| re.captures(line))
        .map(|found| found[1].to_string())
}

/// One step's span in a log: `first` and `end` are 0-based line indexes,
/// `end` exclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogStep {
    /// Step name (`configure`, `test`, ...).
    pub step: String,
    /// First line of the step, 1-based.
    pub first_line: usize,
    /// Number of lines in the step.
    pub lines: usize,
}

/// Split a log into steps. A step runs until the next step starts; lines
/// before the first step belong to `start`. A step that starts twice (the
/// announcement and the log line) is one span.
pub fn split_steps(text: &str) -> Vec<LogStep> {
    let mut steps: Vec<LogStep> = Vec::new();
    let total = text.lines().count();
    for (index, line) in text.lines().enumerate() {
        let Some(step) = step_started(line) else {
            continue;
        };
        if steps.last().is_some_and(|last| last.step == step) {
            continue;
        }
        if let Some(last) = steps.last_mut() {
            last.lines = index + 1 - last.first_line;
        } else if index > 0 {
            steps.push(LogStep {
                step: "start".into(),
                first_line: 1,
                lines: index,
            });
        }
        steps.push(LogStep {
            step,
            first_line: index + 1,
            lines: 0,
        });
    }
    if let Some(last) = steps.last_mut() {
        last.lines = total + 1 - last.first_line;
    }
    steps
}

/// The first Lmod error in `text` as one line, its wrapped message joined:
/// Lmod ends the message at `While processing the following module(s):` or
/// a blank line.
pub fn lmod_error(text: &str) -> Option<String> {
    let lines = text.lines().map(visible).collect::<Vec<_>>();
    let index = lines
        .iter()
        .position(|line| LMOD_ERROR.as_ref().is_some_and(|re| re.is_match(line)))?;
    let mut parts = vec![LMOD_ERROR
        .as_ref()
        .and_then(|re| re.captures(&lines[index]))?[1]
        .trim()
        .to_string()];
    for line in lines.iter().skip(index + 1).take(8) {
        let line = line.trim();
        if line.is_empty() || line.starts_with("While processing") {
            break;
        }
        parts.push(line.to_string());
    }
    let message = parts
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (!message.is_empty()).then(|| {
        format!("Lmod has detected the following error: {message}")
            .chars()
            .take(400)
            .collect()
    })
}

/// Lines of `text` that look like errors, deduplicated, at most `limit`.
/// An Lmod error comes first, as one line with its wrapped message joined.
pub fn error_lines(text: &str, limit: usize) -> Vec<String> {
    let lmod = lmod_error(text);
    let mut out: Vec<String> = lmod.iter().cloned().collect();
    for line in text.lines() {
        if out.len() >= limit {
            break;
        }
        // The banner line is already in `out` with its whole message.
        if lmod.is_some()
            && LMOD_ERROR
                .as_ref()
                .is_some_and(|re| re.is_match(&visible(line)))
        {
            continue;
        }
        if ERROR_LINE.as_ref().is_some_and(|re| re.is_match(line)) {
            let line = line.trim().chars().take(400).collect::<String>();
            if !out.contains(&line) {
                out.push(line);
            }
        }
    }
    out.truncate(limit);
    out
}

/// Split error lines into real errors and the warnings EasyBuild printed
/// about errors it ignored (`!!! WARNING: ignoring error ...`), which do not
/// stop a run.
pub fn split_warnings(lines: Vec<String>) -> (Vec<String>, Vec<String>) {
    lines.into_iter().partition(|line| {
        !visible(line)
            .trim_start_matches(['!', ' '])
            .starts_with("WARNING")
    })
}

/// Where a failed `eb` run went wrong, from its error lines: `setup` when
/// EasyBuild itself never started because a module failed to load (Lmod
/// printed an error); `environment` when EasyBuild could not set up the
/// recipe's toolchain or dependencies here, so no easyblock code ran;
/// `easyblock` when Python failed in a module. `None` when the lines say
/// none of these.
pub fn failure_kind(errors: &[String]) -> Option<&'static str> {
    static ENVIRONMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(toolchain\b.*\bnot supported|missing (modules for )?dependencies|irresolvable dependencies|no easyconfig files? found|unknown toolchain|can't find module|module command '.*' failed|no module named easybuild\.toolchains|eb is not on path|eb_stack_eb=|no module named 'easybuild'|no module named "easybuild")"#
        )
        .ok()
    });
    static EASYBLOCK: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r"(Traceback \(most recent call last\)|SyntaxError|IndentationError|invalid syntax|is not defined|has no attribute|unexpected keyword argument|positional argument|import easyblock|easyblocks?/\S+\.py)",
        )
        .ok()
    });
    let text = errors
        .iter()
        .map(|line| visible(line))
        .collect::<Vec<_>>()
        .join("\n");
    if LMOD_ERROR.as_ref().is_some_and(|re| re.is_match(&text)) {
        Some("setup")
    } else if ENVIRONMENT.as_ref().is_some_and(|re| re.is_match(&text)) {
        Some("environment")
    } else if EASYBLOCK.as_ref().is_some_and(|re| re.is_match(&text)) {
        Some("easyblock")
    } else {
        None
    }
}

/// The summary and `next` of a failed dry run of the given `kind`, quoting
/// the first error line when there is one.
pub fn failed_dry_run_text(kind: Option<&str>, errors: &[String]) -> (String, &'static str) {
    let first = errors.first().map(String::as_str);
    match kind {
        Some("setup") => (
            format!(
                "dry run failed before EasyBuild started: {}. No easyblock code ran, so this is not a fault in your easyblock.",
                first.unwrap_or("a module the server loads failed")
            ),
            "do not change the easyblock for this; say that EasyBuild could not start on this server, quote the error, and which checks are still owed",
        ),
        Some("environment") => (
            "dry run failed before any easyblock code ran: this recipe's toolchain or dependencies cannot be set up in this environment (see errors). This is not a fault in your easyblock.".to_string(),
            "do not change the easyblock for this; say which recipe could not be checked here and why, and check the other recipes",
        ),
        Some("easyblock") => (
            "dry run failed in Python code: the error lines name the module and the problem".to_string(),
            "fix the easyblock, lint it, then dry-run again",
        ),
        _ => (
            match first {
                Some(line) => format!("dry run failed; the first error line: {line}"),
                None => "dry run failed and printed no error line: read the output with eb_build_log".to_string(),
            },
            "fix what the error lines say, then dry-run again",
        ),
    }
}

/// A shell command starting at `lines[index]`, and the index of its last line.
///
/// EasyBuild 5.4 prints either a quoted command (`running shell command "make check"`,
/// sometimes wrapped before the closing quote) or a trace announcement whose next
/// line is the command (`Running shell command in <dir>:` then `make check`).
fn command_from(lines: &[String], index: usize) -> Option<(usize, String)> {
    let line = &lines[index];
    if let Some(found) = COMMAND.as_ref().and_then(|re| re.captures(line)) {
        return Some((index, found[1].to_string()));
    }
    if let Some(found) = COMMAND_OPEN.as_ref().and_then(|re| re.captures(line)) {
        let mut parts = vec![found[1].trim().to_string()];
        let mut end = index;
        while end + 1 < lines.len() && end - index < 40 {
            end += 1;
            let trimmed = lines[end].trim();
            if command_closed(lines, end) {
                let body = trimmed.trim_end_matches('"').trim();
                if !body.is_empty() {
                    parts.push(body.to_string());
                }
                return Some((end, parts.join(" ")));
            }
            parts.push(trimmed.to_string());
        }
        return None;
    }
    if COMMAND_ANNOUNCE
        .as_ref()
        .is_some_and(|re| re.is_match(line))
    {
        let cmd = lines.get(index + 1)?.trim();
        if !cmd.is_empty() && !cmd.starts_with("==") && !cmd.starts_with('[') {
            return Some((index + 1, cmd.to_string()));
        }
    }
    None
}

/// The closing quote of a wrapped `eb -x` command: the line ends with `"` and
/// the next line is the `(in <dir>)` note, a step marker, or a blank line.
/// A configure flag such as `--with-blas-libs="a b"` also ends in `"` but is
/// followed by another flag, so it stays inside the command.
fn command_closed(lines: &[String], index: usize) -> bool {
    let trimmed = lines[index].trim();
    if !trimmed.ends_with('"') {
        return false;
    }
    let next = lines
        .get(index + 1)
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    next.is_empty() || next.starts_with("(in ") || next.starts_with('[') || next.starts_with("==")
}

/// Commands EasyBuild reports running, in order.
pub fn commands_in(text: &str) -> Vec<String> {
    let lines: Vec<String> = text.lines().map(visible).collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        if let Some((end, command)) = command_from(&lines, index) {
            out.push(command);
            index = end + 1;
        } else {
            index += 1;
        }
    }
    out
}

/// The text of one step (the last span with that name), or `None`.
pub fn step_text<'a>(text: &'a str, steps: &[LogStep], step: &str) -> Option<Vec<&'a str>> {
    let span = steps.iter().rev().find(|span| span.step == step)?;
    Some(
        text.lines()
            .skip(span.first_line - 1)
            .take(span.lines)
            .collect(),
    )
}

/// The last `n` of `lines`, joined.
pub fn tail(lines: &[&str], n: usize) -> String {
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// Commands per step from `eb -x` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DryRunStep {
    /// Step name.
    pub step: String,
    /// Commands the easyblock would run in it.
    pub commands: Vec<String>,
}

/// Group the commands of an `eb -x` run by step.
pub fn parse_dry_run(text: &str) -> Vec<DryRunStep> {
    let lines: Vec<String> = text.lines().map(visible).collect();
    let mut out: Vec<DryRunStep> = Vec::new();
    let mut current = "start".to_string();
    let mut index = 0;
    while index < lines.len() {
        if let Some(step) = step_started(&lines[index]) {
            current = step;
            index += 1;
            continue;
        }
        if let Some((end, command)) = command_from(&lines, index) {
            match out.last_mut() {
                Some(last) if last.step == current => last.commands.push(command),
                _ => out.push(DryRunStep {
                    step: current.clone(),
                    commands: vec![command],
                }),
            }
            index = end + 1;
            continue;
        }
        index += 1;
    }
    out
}

/// The build environment an `eb -x` run reports (`export NAME="value"` and
/// `setting environment variable NAME to "value"` lines): what the toolchain
/// and the loaded dependencies define, in the form the easyblock reads it.
/// With `filter`, only names containing it (case-insensitive).
pub fn dry_run_environment(
    text: &str,
    filter: Option<&str>,
) -> std::collections::BTreeMap<String, String> {
    static EXPORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:export\s+([A-Za-z_]\w*)=["']?(.*?)["']?\s*$|.*setting environment variable ([A-Za-z_]\w*) to ["'](.*)["'])"#)
            .ok()
    });
    let wanted = filter.map(str::to_ascii_uppercase);
    let mut out = std::collections::BTreeMap::new();
    for line in text.lines() {
        let Some(found) = EXPORT.as_ref().and_then(|re| re.captures(line)) else {
            continue;
        };
        let (name, value) = match (found.get(1), found.get(2), found.get(3), found.get(4)) {
            (Some(name), Some(value), _, _) | (_, _, Some(name), Some(value)) => {
                (name.as_str(), value.as_str())
            }
            _ => continue,
        };
        if wanted
            .as_deref()
            .is_some_and(|wanted| !name.to_ascii_uppercase().contains(wanted))
        {
            continue;
        }
        out.insert(name.to_string(), value.to_string());
    }
    out
}

/// The `toolchainopts` of an easyconfig as written
/// (`toolchainopts = {'pic': True, 'openmp': True}`): option name to the text
/// of its value. Empty when the recipe sets none. Commented entries are skipped.
pub fn recipe_toolchain_options(text: &str) -> std::collections::BTreeMap<String, String> {
    static START: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?m)^toolchainopts\s*=\s*\{").ok());
    static ENTRY: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"['"]([A-Za-z_]\w*)['"]\s*:\s*([^,}\n]+)"#).ok());
    let mut out = std::collections::BTreeMap::new();
    let Some(found) = START.as_ref().and_then(|re| re.find(text)) else {
        return out;
    };
    let rest = &text[found.end()..];
    let body = &rest[..rest.find('}').unwrap_or(rest.len())];
    for line in body.lines() {
        let code = line.split('#').next().unwrap_or("");
        for entry in ENTRY
            .as_ref()
            .into_iter()
            .flat_map(|re| re.captures_iter(code))
        {
            out.insert(entry[1].to_string(), entry[2].trim().to_string());
        }
    }
    out
}

/// A build-environment variable and its threaded variant, when their values
/// differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreadedPair {
    /// The plain name (`LIBX`, `X_STATIC_LIBS`).
    pub plain: String,
    /// The threaded name (`LIBX_MT`, `X_MT_STATIC_LIBS`, `X_STATIC_LIBS_MT`).
    pub threaded: String,
    /// Value of the plain name.
    pub plain_value: String,
    /// Value of the threaded name.
    pub threaded_value: String,
}

/// The plain/threaded pairs of a build environment. EasyBuild's toolchains
/// define a threaded variant next to several library variables, with an `MT`
/// part in the name; which one applies is up to the easyblock, so a dry run
/// of a recipe with a threaded toolchain option reports both the same way.
pub fn threaded_pairs(env: &std::collections::BTreeMap<String, String>) -> Vec<ThreadedPair> {
    let mut out = Vec::new();
    for (name, value) in env {
        let parts: Vec<&str> = name.split('_').collect();
        if parts.len() < 2 || !parts.contains(&"MT") {
            continue;
        }
        let plain = parts
            .iter()
            .copied()
            .filter(|part| *part != "MT")
            .collect::<Vec<_>>()
            .join("_");
        if let Some(plain_value) = env.get(&plain) {
            if plain_value != value {
                out.push(ThreadedPair {
                    plain,
                    threaded: name.clone(),
                    plain_value: plain_value.clone(),
                    threaded_value: value.clone(),
                });
            }
        }
    }
    out
}

/// Toolchain options that ask for a threaded build.
const THREADED_OPTIONS: &[&str] = &["openmp"];

/// The threaded toolchain options a recipe turns on.
pub fn threaded_options_on(
    options: &std::collections::BTreeMap<String, String>,
) -> Vec<&'static str> {
    THREADED_OPTIONS
        .iter()
        .filter(|option| {
            options
                .get(**option)
                .is_some_and(|value| matches!(value.as_str(), "True" | "1"))
        })
        .copied()
        .collect()
}

/// What a dry run should tell the agent about threaded variants: `Some` when
/// the recipe turns a threaded toolchain option on and the environment has
/// plain/threaded pairs, since the commands then look the same as without the
/// option unless the easyblock picks the variant itself.
pub fn threaded_note(
    options: &std::collections::BTreeMap<String, String>,
    pairs: &[ThreadedPair],
) -> Option<String> {
    let on = threaded_options_on(options);
    if on.is_empty() || pairs.is_empty() {
        return None;
    }
    let names = pairs
        .iter()
        .take(6)
        .map(|pair| format!("{} / {}", pair.plain, pair.threaded))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "this recipe sets toolchainopts {}: True. The build environment defines a threaded variant next to plain variables ({names}, ...; see threaded_pairs) whatever the option says, so the option alone does not change what an easyblock reads. If your easyblock takes a value from one of these variables, check that it uses the threaded one when this option is on, the way merged easyblocks decide it from the toolchain options, and compare this dry run with one of the recipe without the option.",
        on.join(", ")
    ))
}

/// A generated command that carries the value of a plain library variable
/// while the recipe turns a threaded toolchain option on, and lacks what the
/// threaded variant of that variable adds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreadedFinding {
    /// The step the command runs in.
    pub step: String,
    /// The command, at most 300 characters.
    pub command: String,
    /// Plain variables whose value the command carries.
    pub plain: Vec<String>,
    /// The threaded variable of each entry of `plain`, in the same order.
    pub threaded: Vec<String>,
    /// Libraries the threaded variants add that the command does not have.
    pub missing: Vec<String>,
}

/// A library as a bare name: `-lfoo`, `libfoo.a`, `libfoo.so.1` and
/// `/path/libfoo.so` are all `foo`. `None` for anything shorter than two
/// characters or with characters a library name does not have.
fn library_token(raw: &str) -> Option<String> {
    let token =
        raw.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | '(' | ')') || c.is_whitespace());
    let token = token.rsplit('/').next().unwrap_or(token);
    let token = token.strip_prefix("-l").unwrap_or(token);
    let token = token.strip_prefix("lib").unwrap_or(token);
    let token = token.split(".so").next().unwrap_or(token);
    let token = token.strip_suffix(".a").unwrap_or(token);
    let named = token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '.'));
    (token.len() >= 2 && named && !token.starts_with('-')).then(|| token.to_string())
}

/// The libraries of a toolchain variable value (`-la -lb`, `liba.a,libb.a`),
/// in order, each once.
fn value_libraries(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(library_token)
    {
        if !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

/// Generated commands that use a plain library value where the recipe's
/// threaded toolchain option asks for the threaded one. A command matches a
/// pair when it has every library of the plain value and none of the
/// libraries the threaded value adds. Pairs with the same missing libraries
/// on the same command make one finding. Empty when no threaded option is on.
pub fn threaded_findings(
    options: &std::collections::BTreeMap<String, String>,
    pairs: &[ThreadedPair],
    steps: &[DryRunStep],
) -> Vec<ThreadedFinding> {
    let mut out: Vec<ThreadedFinding> = Vec::new();
    if threaded_options_on(options).is_empty() {
        return out;
    }
    for step in steps {
        for command in &step.commands {
            let tokens: std::collections::HashSet<String> = command
                .split(|c: char| {
                    c.is_whitespace() || matches!(c, '=' | ',' | '"' | '\'' | ':' | ';')
                })
                .filter_map(library_token)
                .collect();
            let shown: String = command.chars().take(300).collect();
            for pair in pairs {
                let plain = value_libraries(&pair.plain_value);
                let missing: Vec<String> = value_libraries(&pair.threaded_value)
                    .into_iter()
                    .filter(|library| !plain.contains(library))
                    .collect();
                if plain.is_empty()
                    || missing.is_empty()
                    || !plain.iter().all(|library| tokens.contains(library))
                    || missing.iter().any(|library| tokens.contains(library))
                {
                    continue;
                }
                match out.iter_mut().find(|found| {
                    found.step == step.step && found.command == shown && found.missing == missing
                }) {
                    Some(found) => {
                        found.plain.push(pair.plain.clone());
                        found.threaded.push(pair.threaded.clone());
                    }
                    None => out.push(ThreadedFinding {
                        step: step.step.clone(),
                        command: shown.clone(),
                        plain: vec![pair.plain.clone()],
                        threaded: vec![pair.threaded.clone()],
                        missing,
                    }),
                }
            }
        }
    }
    out
}

/// The `summary` and `next` of a finished dry run with threaded findings:
/// what is wrong in which command, and the edit that fixes it.
pub fn threaded_findings_text(
    options: &std::collections::BTreeMap<String, String>,
    findings: &[ThreadedFinding],
) -> Option<(String, String)> {
    let first = findings.first()?;
    let mut names: Vec<(&String, &String)> = first.plain.iter().zip(&first.threaded).collect();
    names.sort_by_key(|(plain, _)| (!plain.starts_with("LIB"), plain.len(), plain.to_string()));
    let shown = names
        .iter()
        .take(4)
        .map(|(plain, threaded)| format!("${plain} -> ${threaded}"))
        .collect::<Vec<_>>()
        .join(", ");
    let option = threaded_options_on(options).join(", ");
    let summary = format!(
        "dry run finished, but the recipe sets toolchainopts {option}: True and {} generated command(s) use a plain library value without the threaded variant's {}. First, in the {} step: {}. Variables with that plain value and their threaded variant: {shown}. See threaded_findings.",
        findings.len(),
        first.missing.join(" "),
        first.step,
        first.command,
    );
    let threaded = names
        .first()
        .map_or("the threaded variable", |(_, t)| t.as_str());
    let next = format!(
        "edit the easyblock so that it reads the threaded variable (such as {threaded}) when the recipe's {option} toolchain option is on and the plain one when it is off, deciding it from the toolchain options the way merged easyblocks do (grep the easyblocks for _MT); then eb_module_lint, and dry-run this recipe and the recipe without the option again"
    );
    Some((summary, next))
}

/// What to build: a recipe, the easyblock modules to include, extra robot
/// paths and `--try-amend` values.
#[derive(Debug, Clone, Default)]
pub struct EbInvocation {
    /// The easyconfig.
    pub recipe: PathBuf,
    /// Easyblock modules for `--include-easyblocks`.
    pub easyblocks: Vec<PathBuf>,
    /// Robot paths searched before the ones EasyBuild is configured with.
    pub robot: Vec<PathBuf>,
    /// `key=value` pairs for `--try-amend`.
    pub try_amend: Vec<String>,
}

impl EbInvocation {
    /// Check the invocation against the workspace: the recipe and every
    /// easyblock resolve inside `root`, easyblocks are `.py` files, and each
    /// `--try-amend` value is `name=value` with a lowercase parameter name.
    pub fn resolved(&self, root: &Path) -> Result<EbInvocation, String> {
        let inside = |path: &Path| resolve_inside(root, path).map(|(_, found)| found);
        let recipe = inside(&self.recipe)?;
        if !recipe.is_file() {
            return Err(format!("recipe {} is not a file", self.recipe.display()));
        }
        let mut easyblocks = Vec::new();
        for path in &self.easyblocks {
            let found = inside(path)?;
            if found.extension().and_then(|value| value.to_str()) != Some("py") || !found.is_file()
            {
                return Err(format!(
                    "easyblock {} is not a .py file in the workspace",
                    path.display()
                ));
            }
            if path_delimiter_forbidden(&found, b',') {
                return Err(format!(
                    "easyblock path {} cannot be passed to --include-easyblocks, which separates paths with ','",
                    found.display()
                ));
            }
            easyblocks.push(found);
        }
        let mut robot = Vec::new();
        for path in &self.robot {
            let found = inside(path)?;
            if path_delimiter_forbidden(&found, b':') {
                return Err(format!(
                    "robot path {} cannot be passed to --robot-paths, which separates paths with ':'",
                    found.display()
                ));
            }
            robot.push(found);
        }
        static AMEND: LazyLock<Option<Regex>> =
            LazyLock::new(|| Regex::new(r"^[a-z_][a-z0-9_]*=").ok());
        if let Some(bad) = self
            .try_amend
            .iter()
            .find(|value| !AMEND.as_ref().is_some_and(|re| re.is_match(value)))
        {
            return Err(format!(
                "try_amend value {bad:?} is not name=value with an easyconfig parameter name"
            ));
        }
        Ok(EbInvocation {
            recipe,
            easyblocks,
            robot,
            try_amend: self.try_amend.clone(),
        })
    }

    /// `eb -x` arguments for this invocation, with the temporary files kept
    /// in `<dir>/tmp`, as [`EbInvocation::args`] gives a real build.
    /// EasyBuild 5.4.1 can exit 1 after a dry run that succeeded, while it
    /// removes a temporary log that is already gone (`ERROR: Failed to remove
    /// log file(s) ... [Errno 2]` after `Build succeeded for 1 out of 1`), and
    /// a dry run that exits 1 has its findings dropped. Builds already pass
    /// `--disable-cleanup-tmpdir`; dry runs pass it too. OpenMPI's own
    /// removal of `$TMPDIR` is refused by [`dry_run_guard`], not by this flag.
    pub fn dry_run_args(&self, dir: &Path) -> Result<Vec<String>, String> {
        self.args(&[
            "-x".to_string(),
            "--disable-cleanup-tmpdir".to_string(),
            format!("--tmpdir={}", dir.join("tmp").display()),
        ])
    }

    /// [`EbInvocation::dry_run_args`], with `robot` searched before
    /// `configured`, the robot paths EasyBuild is configured with
    /// ([`configured_robot_paths`]).
    pub fn dry_run_args_with_configured(
        &self,
        dir: &Path,
        configured: &[String],
    ) -> Result<Vec<String>, String> {
        self.args_with_configured(
            configured,
            &[
                "-x".to_string(),
                "--disable-cleanup-tmpdir".to_string(),
                format!("--tmpdir={}", dir.join("tmp").display()),
            ],
        )
    }

    /// [`EbInvocation::args`], with `robot` searched before `configured`,
    /// the robot paths EasyBuild is configured with
    /// ([`configured_robot_paths`]).
    ///
    /// `--robot-paths` replaces the configured value, and an empty element
    /// in it stands for EasyBuild's built-in default only, not for a value
    /// set in `EASYBUILD_ROBOT_PATHS` or a configuration file. So the
    /// configured paths are spelled out after `robot`. Without `robot` the
    /// arguments carry no `--robot-paths` and EasyBuild keeps its own.
    pub fn args_with_configured(
        &self,
        configured: &[String],
        extra: &[String],
    ) -> Result<Vec<String>, String> {
        let mut args = self.args(extra)?;
        if self.robot.is_empty() {
            return Ok(args);
        }
        let mut paths: Vec<String> = self
            .robot
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        paths.extend(configured.iter().cloned());
        if let Some(bad) = paths
            .iter()
            .find(|path| path.is_empty() || path.contains(':'))
        {
            return Err(format!(
                "robot path {bad:?} cannot be passed to --robot-paths, which separates paths with ':'"
            ));
        }
        let robot_paths = format!("--robot-paths={}", paths.join(":"));
        if let Some(slot) = args
            .iter_mut()
            .find(|arg| arg.starts_with("--robot-paths="))
        {
            *slot = robot_paths;
        }
        Ok(args)
    }

    /// `eb` arguments for this invocation followed by `extra`, for an
    /// EasyBuild with no robot paths configured: the trailing `:` in
    /// `--robot-paths` stands for EasyBuild's built-in default. Use
    /// [`EbInvocation::args_with_configured`] where `EASYBUILD_ROBOT_PATHS` or
    /// a configuration file may set them.
    pub fn args(&self, extra: &[String]) -> Result<Vec<String>, String> {
        let mut args = vec![self.recipe.display().to_string()];
        if !self.easyblocks.is_empty() {
            let mut paths = Vec::with_capacity(self.easyblocks.len());
            for path in &self.easyblocks {
                if path_delimiter_forbidden(path, b',') {
                    return Err(format!(
                        "easyblock path {} cannot be passed to --include-easyblocks, which separates paths with ','",
                        path.display()
                    ));
                }
                paths.push(path.display().to_string());
            }
            let joined = paths.join(",");
            args.push(format!("--include-easyblocks={joined}"));
        }
        args.push("--robot".into());
        if !self.robot.is_empty() {
            let mut paths = Vec::with_capacity(self.robot.len());
            for path in &self.robot {
                if path_delimiter_forbidden(path, b':') {
                    return Err(format!(
                        "robot path {} cannot be passed to --robot-paths, which separates paths with ':'",
                        path.display()
                    ));
                }
                paths.push(path.display().to_string());
            }
            let joined = paths.join(":");
            // A trailing ':' keeps EasyBuild's default robot paths after these.
            args.push(format!("--robot-paths={joined}:"));
        }
        for value in &self.try_amend {
            args.push(format!("--try-amend={value}"));
        }
        args.extend(extra.iter().cloned());
        Ok(args)
    }
}

/// `,` splits `--include-easyblocks` and `:` splits `--robot-paths`.
/// A newline in either value would split the argument the same way a shell does not,
/// but EasyBuild still receives it as one argv element that its own splitter cuts.
fn path_delimiter_forbidden(path: &Path, separator: u8) -> bool {
    let bytes = path_bytes(path);
    bytes.is_empty()
        || bytes.contains(&separator)
        || bytes.contains(&b'\n')
        || bytes.contains(&b'\r')
}

fn path_bytes(path: &Path) -> std::borrow::Cow<'_, [u8]> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::borrow::Cow::Borrowed(path.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::borrow::Cow::Owned(path.to_string_lossy().into_owned().into_bytes())
    }
}

const DRY_RUN_GUARD_PY: &str = include_str!("dry_run_guard.py");

/// `sitecustomize` so OpenMPI.cleanup does not remove the `eb -x` session directory.
pub fn dry_run_guard(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let guard_dir = dir.join("dry-run-guard");
    std::fs::create_dir_all(&guard_dir)
        .map_err(|error| format!("create {}: {error}", guard_dir.display()))?;
    let script = guard_dir.join("sitecustomize.py");
    std::fs::write(&script, DRY_RUN_GUARD_PY)
        .map_err(|error| format!("write {}: {error}", script.display()))?;
    let mut pythonpath = guard_dir.display().to_string();
    if let Some(existing) = std::env::var_os("PYTHONPATH").filter(|value| !value.is_empty()) {
        let existing = existing.to_string_lossy();
        pythonpath = format!("{pythonpath}:{existing}");
    }
    Ok(vec![
        ("PYTHONPATH".to_string(), pythonpath),
        ("EB_STACK_KEEP_SESSION_TMP".to_string(), "1".to_string()),
    ])
}

/// How one `eb` run ended.
#[derive(Debug, Clone, Serialize)]
pub struct EbRun {
    /// The command line, program first.
    pub argv: Vec<String>,
    /// Exit code; `None` when killed.
    pub exit_code: Option<i32>,
    /// True when the run was killed at its time limit.
    pub timed_out: bool,
    /// Wall time in seconds.
    pub seconds: u64,
    /// Where stdout and stderr went.
    pub output_file: PathBuf,
}

/// The `eb` program: `EB_STACK_EB` when set, else `eb` on `PATH`.
pub fn resolve_eb() -> Result<PathBuf, String> {
    if let Some(value) = std::env::var_os("EB_STACK_EB").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        return if path.is_file() {
            Ok(path)
        } else {
            Err(format!("EB_STACK_EB={} is not a file", path.display()))
        };
    }
    let path = std::env::var_os("PATH").ok_or("PATH is not set")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join("eb"))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| "eb is not on PATH; load an EasyBuild module where eb-stack runs".into())
}

/// Most output an `eb --show-config` probe may write to one file. The report
/// is a few kilobytes; output near this size is not that report.
pub const SHOW_CONFIG_OUTPUT_LIMIT: u64 = 1 << 20;

/// One time limit shared by the steps of an operation, such as the
/// `eb --show-config` probe and the run that follows it.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    end: Instant,
    limit: Duration,
}

impl Deadline {
    /// A deadline `limit` from now.
    pub fn after(limit: Duration) -> Self {
        Self {
            end: Instant::now() + limit,
            limit,
        }
    }

    /// Time left before the deadline; zero once it has passed.
    pub fn remaining(&self) -> Duration {
        self.end.saturating_duration_since(Instant::now())
    }

    /// The whole limit the deadline was set with.
    pub fn limit(&self) -> Duration {
        self.limit
    }
}

/// The robot paths `program` is configured with, in EasyBuild's order, as
/// `eb --show-config` reports `robot-paths`: from `EASYBUILD_ROBOT_PATHS`, a
/// configuration file, or the built-in default, with `EASYBUILD_ROBOT` paths
/// first. EasyBuild reads its own configuration, so every source and template
/// it supports is honoured.
///
/// The probe runs as [`run_eb_with`] runs a dry run, in the directory of
/// `output_file` with `extra_env`, so it sees the run's configuration. It
/// stops at `deadline`, and when a file it writes reaches
/// [`SHOW_CONFIG_OUTPUT_LIMIT`]; then it is stopped with every process it
/// started. Its output goes to `output_file`, read back at most that size.
pub fn configured_robot_paths(
    program: &Path,
    output_file: &Path,
    deadline: Deadline,
    extra_env: &[(String, String)],
) -> Result<Vec<String>, String> {
    let (run, over_limit) = run_program_bounded(
        program,
        &["--show-config".to_string()],
        deadline.remaining(),
        output_file,
        extra_env,
        Some(SHOW_CONFIG_OUTPUT_LIMIT),
    )?;
    let stopped = "it was stopped with every process it started";
    if over_limit {
        return Err(format!(
            "{} --show-config wrote more than {SHOW_CONFIG_OUTPUT_LIMIT} bytes; {stopped}",
            program.display()
        ));
    }
    if run.timed_out {
        return Err(format!(
            "{} --show-config did not finish within the {} s timeout; {stopped}",
            program.display(),
            deadline.limit().as_secs()
        ));
    }
    let (text, _) = read_tail(output_file, SHOW_CONFIG_OUTPUT_LIMIT)?;
    if run.exit_code != Some(0) {
        return Err(format!(
            "{} --show-config exited {}: {}",
            program.display(),
            run.exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "on a signal".into()),
            tail(&text.lines().collect::<Vec<_>>(), 5)
        ));
    }
    parse_show_config_robot_paths(&text)
}

/// The `robot-paths` value of `eb --show-config` output:
/// `robot-paths (E) = /a, /b`, with paths separated by a comma and a space.
pub fn parse_show_config_robot_paths(text: &str) -> Result<Vec<String>, String> {
    static LINE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^robot-paths\s+\([A-Z]\)\s+=(.*)$").ok());
    let value = text
        .lines()
        .find_map(|line| {
            LINE.as_ref()
                .and_then(|re| re.captures(line.trim_end()))
                .map(|c| c[1].trim().to_string())
        })
        .ok_or("eb --show-config printed no robot-paths line")?;
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let paths: Vec<String> = value.split(", ").map(str::to_string).collect();
    if let Some(bad) = paths
        .iter()
        .find(|path| path.is_empty() || path.contains(':'))
    {
        return Err(format!(
            "eb --show-config reports robot path {bad:?}, which --robot-paths cannot carry"
        ));
    }
    Ok(paths)
}

/// Run `eb args...`, stdout and stderr both to `output_file`, killed after
/// `limit`. The caller decides whether the run may build.
///
/// `eb` starts in the directory of `output_file`: `python -m easybuild.main`
/// puts the current directory first on `sys.path`, so starting it at the
/// root of an easyblocks checkout would import that checkout's `easybuild`
/// package instead of the installed framework.
pub fn run_eb(args: &[String], limit: Duration, output_file: &Path) -> Result<EbRun, String> {
    run_eb_with(args, limit, output_file, &[])
}

fn is_dry_run_guard_dir(entry: &str) -> bool {
    Path::new(entry.trim_end_matches('/'))
        .file_name()
        .and_then(|name| name.to_str())
        == Some("dry-run-guard")
}

/// [`run_eb`], with extra environment for the child process.
pub fn run_eb_with(
    args: &[String],
    limit: Duration,
    output_file: &Path,
    extra_env: &[(String, String)],
) -> Result<EbRun, String> {
    run_program_with(&resolve_eb()?, args, limit, output_file, extra_env)
}

/// [`run_eb`] with the program given. At the limit, every process the
/// program started goes with it (`stop_tree`).
pub fn run_program(
    program: &Path,
    args: &[String],
    limit: Duration,
    output_file: &Path,
) -> Result<EbRun, String> {
    run_program_with(program, args, limit, output_file, &[])
}

fn run_program_with(
    program: &Path,
    args: &[String],
    limit: Duration,
    output_file: &Path,
    extra_env: &[(String, String)],
) -> Result<EbRun, String> {
    run_program_bounded(program, args, limit, output_file, extra_env, None).map(|(run, _)| run)
}

/// [`run_program_with`], and with `max_output` no file the program or a
/// process it starts writes may grow past that many bytes (`RLIMIT_FSIZE`),
/// and the run is stopped once `output_file` reaches it. Returns the run and
/// whether it was stopped for its output.
fn run_program_bounded(
    program: &Path,
    args: &[String],
    limit: Duration,
    output_file: &Path,
    extra_env: &[(String, String)],
    max_output: Option<u64>,
) -> Result<(EbRun, bool), String> {
    let file = File::create(output_file)
        .map_err(|error| format!("create {}: {error}", output_file.display()))?;
    let err = file
        .try_clone()
        .map_err(|error| format!("clone {}: {error}", output_file.display()))?;
    let started = Instant::now();
    let cwd = output_file
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        // Unbuffered so a lock line is on disk before SIGKILL.
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(err));
    // A real build passes no extra_env, so a leaked guard never reaches it.
    command.env_remove("EB_STACK_KEEP_SESSION_TMP");
    if let Ok(pythonpath) = std::env::var("PYTHONPATH") {
        let kept = pythonpath
            .split(':')
            .filter(|entry| !entry.is_empty() && !is_dry_run_guard_dir(entry))
            .collect::<Vec<_>>()
            .join(":");
        if kept.is_empty() {
            command.env_remove("PYTHONPATH");
        } else {
            command.env("PYTHONPATH", kept);
        }
    }
    for (key, value) in extra_env {
        command.env(key, value);
    }
    #[cfg(unix)]
    if let Some(bytes) = max_output {
        use std::os::unix::process::CommandExt;
        let cap = libc::rlim_t::try_from(bytes).unwrap_or(libc::RLIM_INFINITY);
        // SAFETY: setrlimit is async-signal-safe and touches only the child.
        unsafe {
            command.pre_exec(move || {
                let limit = libc::rlimit {
                    rlim_cur: cap,
                    rlim_max: cap,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("start {}: {error}", program.display()))?;
    let mut timed_out = false;
    let mut over_limit = false;
    let poll = if max_output.is_some() {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(200)
    };
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("wait for eb: {error}"))?
        {
            break Some(status);
        }
        if let Some(bytes) = max_output {
            let written = std::fs::metadata(output_file)
                .map(|meta| meta.len())
                .unwrap_or(0);
            if written >= bytes {
                over_limit = true;
                stop_tree(&mut child);
                break None;
            }
        }
        if started.elapsed() >= limit {
            timed_out = true;
            stop_tree(&mut child);
            break None;
        }
        std::thread::sleep(poll.min(limit.saturating_sub(started.elapsed())));
    };
    if let (Some(bytes), Some(_)) = (max_output, status) {
        let written = std::fs::metadata(output_file)
            .map(|meta| meta.len())
            .unwrap_or(0);
        if written >= bytes {
            over_limit = true;
            // A process the program started may still hold the file.
            signal_all("KILL", &descendants(child.id()));
        }
    }
    let mut argv = vec![program.display().to_string()];
    argv.extend(args.iter().cloned());
    Ok((
        EbRun {
            argv,
            exit_code: status.and_then(|status| status.code()),
            timed_out,
            seconds: started.elapsed().as_secs(),
            output_file: output_file.to_path_buf(),
        },
        over_limit,
    ))
}

/// The parent process id in a `/proc/<pid>/stat` line. The command name
/// before it is in parentheses and may itself hold spaces or `)`, so the
/// fields are counted from the last `)`: state, then the parent id.
fn stat_parent(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Every process below `root`, by parent id, from `/proc` (Linux; empty
/// elsewhere). A wrapper can move its children out of the process group
/// eb-stack started (GNU `timeout` calls `setpgid`), so the tree is followed
/// by parent id, not by group.
fn descendants(root: u32) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let parents: Vec<(u32, u32)> = entries
        .flatten()
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            Some((pid, stat_parent(&stat)?))
        })
        .collect();
    let mut found = vec![root];
    let mut index = 0;
    while index < found.len() {
        let parent = found[index];
        for (pid, ppid) in &parents {
            if *ppid == parent && !found.contains(pid) {
                found.push(*pid);
            }
        }
        index += 1;
    }
    found.remove(0);
    found
}

/// Send a supported stop-tree signal to every process id.
#[cfg(unix)]
fn signal_all(signal: &str, pids: &[u32]) {
    let number = match signal {
        "STOP" => libc::SIGSTOP,
        "KILL" => libc::SIGKILL,
        _ => return,
    };
    for pid in pids {
        // SAFETY: kill only receives a signal constant and a process id
        // collected from /proc or returned by Child.
        unsafe {
            libc::kill(*pid as libc::pid_t, number);
        }
    }
}

#[cfg(not(unix))]
fn signal_all(signal: &str, pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    let _ = Command::new("kill")
        .arg("-s")
        .arg(signal)
        .args(pids.iter().map(u32::to_string))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Stop `child` and every process below it. Killing only the child leaves
/// its children running: in proof-easyblock r4 a model build stopped at its
/// 600 s limit left the harness wrapper's `timeout --kill-after=60 2700` with
/// parent 1, still compiling. The tree is stopped first (SIGSTOP), so nothing
/// in it can start another process while it is collected again, then every
/// process in it and the child get SIGKILL.
fn stop_tree(child: &mut std::process::Child) {
    let mut tree: Vec<u32> = Vec::new();
    // Freeze the root before the termination snapshots so it cannot fork a
    // child that is reparented after the snapshot and before the root dies.
    signal_all("STOP", &[child.id()]);
    for _ in 0..5 {
        let found: Vec<u32> = descendants(child.id())
            .into_iter()
            .filter(|pid| !tree.contains(pid))
            .collect();
        if found.is_empty() {
            break;
        }
        signal_all("STOP", &found);
        tree.extend(found);
    }
    let _ = child.kill();
    signal_all("KILL", &tree);
    let _ = child.wait();
}

/// Run one build. After a kill, remove empty locks this run created.
/// `check_lock` (EasyBuild 5.4.1 filetools.py:2159) aborts if a lock was left.
pub(crate) fn run_eb_build(
    program: &Path,
    args: &[String],
    limit: Duration,
    output_file: &Path,
) -> Result<EbRun, String> {
    let locks = install_locks_dir(args);
    let before: Vec<std::ffi::OsString> = locks
        .as_ref()
        .and_then(|dir| std::fs::read_dir(dir).ok())
        .map(|read| read.flatten().map(|entry| entry.file_name()).collect())
        .unwrap_or_default();
    let run = run_program(program, args, limit, output_file)?;
    if !run.timed_out {
        return Ok(run);
    }
    // Only the locks directory this job was given (`--installpath`), or, when
    // it named none, a `.locks` directory under the output file's own parent.
    // A path taken from the log is removed only when it is a direct child of
    // that directory. Anything else the log names stays.
    let job_dir = job_output_dir(output_file);
    let mut paths = Vec::new();
    if let Some(dir) = &locks {
        if let Ok(read) = std::fs::read_dir(dir) {
            paths.extend(read.flatten().map(|entry| entry.path()));
        }
    }
    let mut buf = vec![0_u8; 1024 * 1024];
    if let Ok(mut file) = File::open(output_file) {
        if let Ok(n) = std::io::Read::read(&mut file, &mut buf) {
            let text = String::from_utf8_lossy(&buf[..n]);
            for cap in CREATED_LOCK
                .as_ref()
                .into_iter()
                .flat_map(|re| re.captures_iter(&text))
            {
                let path = PathBuf::from(&cap[1]);
                if lock_owned_by_job(&path, locks.as_deref(), job_dir.as_deref()) {
                    paths.push(path);
                }
            }
        }
    }
    for path in paths {
        if !lock_owned_by_job(&path, locks.as_deref(), job_dir.as_deref()) {
            continue;
        }
        let in_install_locks = locks
            .as_ref()
            .is_some_and(|dir| same_directory(path.parent(), Some(dir.as_path())));
        let seen = path
            .file_name()
            .is_some_and(|name| before.iter().any(|had| had == name));
        if in_install_locks && seen {
            continue;
        }
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
            let _ = std::fs::remove_dir(&path);
        }
    }
    Ok(run)
}

/// `<installpath>/software/.locks` when the command line names an install path.
fn install_locks_dir(args: &[String]) -> Option<PathBuf> {
    args.iter().rev().find_map(|arg| {
        let dir = arg.strip_prefix("--installpath=")?;
        (!dir.is_empty()).then(|| PathBuf::from(dir).join("software").join(".locks"))
    })
}

/// The directory that holds this run's output, when it is not the filesystem root.
fn job_output_dir(output_file: &Path) -> Option<PathBuf> {
    let parent = output_file
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())?;
    let canon = std::fs::canonicalize(parent).ok()?;
    canon.parent()?;
    Some(canon)
}

fn same_directory(left: Option<&Path>, right: Option<&Path>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            let left = std::fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
            let right = std::fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
            left == right
        }
        _ => false,
    }
}

/// A direct `*.lock` child of this job's locks directory.
///
/// With `--installpath`, that directory is the only one. Without it, a
/// `.locks` directory under the output file's parent is this job's (the
/// harness writes the log beside the lock it created). A log line that names
/// any other `.locks` directory is ignored.
fn lock_owned_by_job(path: &Path, install_locks: Option<&Path>, job_dir: Option<&Path>) -> bool {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if !name.ends_with(".lock") {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if parent.file_name() != Some(std::ffi::OsStr::new(".locks")) {
        return false;
    }
    let Some(parent_canon) = std::fs::canonicalize(parent).ok() else {
        return false;
    };
    if let Some(locks) = install_locks {
        return std::fs::canonicalize(locks)
            .ok()
            .is_some_and(|locks| parent_canon == locks);
    }
    job_dir.is_some_and(|dir| parent_canon.starts_with(dir))
}

/// True when this process may start a real build.
pub fn builds_allowed() -> bool {
    std::env::var(ALLOW_BUILD_ENV).as_deref() == Ok("1")
}

/// The `eb_build_test` description on a server where builds are `allowed`
/// or not, so the tool list itself says whether a build can run here.
pub fn build_test_description(allowed: bool) -> String {
    let common = "Build one recipe for real with your easyblock modules (--include-easyblocks), --rebuild, and return how it ended: exit code, the last step reached, whether the installation completed, the test step's commands and the tail of its output, the error lines, and the log path for eb_build_log. The build directory is kept under .eb-stack/builds/<n>/build, so config.log and test logs can be read with eb_recipe_read; when configure fails, config_log in the result has the last failed check from config.log with its compiler or linker output. A build runs the whole recipe, so get the commands right with eb_easyblock_dry_run first.";
    if allowed {
        format!("{common} Builds are on for this server: once the dry run shows the commands you intended, build each recipe you were asked about with this tool before calling the change done. Only a build shows link errors and test failures; a dry run never does.")
    } else {
        format!("{common} Builds are off on this server ({ALLOW_BUILD_ENV}=1 is not set), so this tool returns an error; say which builds are still owed.")
    }
}

/// The `next` field of a dry run: what to do after it, given whether builds
/// are `allowed` and whether the dry run `finished`.
pub fn dry_run_next(allowed: bool, finished: bool) -> &'static str {
    match (finished, allowed) {
        (false, _) => "fix what the error lines say, then dry-run again",
        (true, true) => "builds are on: once these commands match the task, run eb_build_test on each recipe you were asked about; a dry run does not link anything or run the tests",
        (true, false) => "builds are off on this server: once these commands match the task, say which builds are still owed",
    }
}

/// The last step a log starts and its 1-based line, read line by line over
/// the whole file. For a log whose tail holds no step marker because one
/// step's output alone is longer than the tail.
pub fn last_step_in_file(path: &Path) -> Option<(String, usize)> {
    use std::io::{BufRead, BufReader};
    let mut reader = BufReader::new(File::open(path).ok()?);
    let mut buffer = Vec::new();
    let mut number = 0;
    let mut last = None;
    loop {
        buffer.clear();
        match reader.read_until(b'\n', &mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                number += 1;
                let line = String::from_utf8_lossy(&buffer);
                if let Some(step) = step_started(line.trim_end_matches(['\n', '\r'])) {
                    last = Some((step, number));
                }
            }
        }
    }
    last
}

/// The check an autoconf `configure` failed on, from its `config.log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigLogFailure {
    /// The `checking ...` text of the check.
    pub check: String,
    /// 1-based line of the check in config.log.
    pub line: usize,
    /// The check's commands and compiler or linker output, at most 40 lines
    /// (the test program's source is left out), and the `error:` line.
    pub excerpt: String,
}

/// The last check in an autoconf `config.log` whose test command failed
/// (`$? = <non-zero>` or `failed program was:`), before the cache
/// variables. `None` when no check failed.
pub fn config_log_failure(text: &str) -> Option<ConfigLogFailure> {
    static CHECK: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^configure:\d+: checking (.+)$").ok());
    static FAILED: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(r"^(configure:\d+: \$\? = [1-9]\d*\s*$|configure: failed program was:)").ok()
    });
    static ERROR: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^configure:\d+: error: ").ok());
    let lines: Vec<&str> = text.lines().collect();
    let end = lines
        .iter()
        .position(|line| line.starts_with("## ") && line.contains("Cache variables"))
        .unwrap_or(lines.len());
    let body = &lines[..end];
    let starts: Vec<usize> = (0..body.len())
        .filter(|index| CHECK.as_ref().is_some_and(|re| re.is_match(body[*index])))
        .collect();
    let mut chosen = None;
    for (position, start) in starts.iter().enumerate() {
        let stop = starts.get(position + 1).copied().unwrap_or(body.len());
        if body[*start..stop]
            .iter()
            .any(|line| FAILED.as_ref().is_some_and(|re| re.is_match(line)))
        {
            chosen = Some((*start, stop));
        }
    }
    let (start, stop) = chosen?;
    let mut excerpt = Vec::new();
    let mut in_source = false;
    for line in &body[start..stop] {
        if line.starts_with("configure: failed program was:") {
            in_source = true;
            continue;
        }
        if in_source && line.starts_with("configure:") {
            in_source = false;
        }
        if in_source {
            continue;
        }
        if line.starts_with("## ") {
            break;
        }
        excerpt.push(line.chars().take(300).collect::<String>());
        if excerpt.len() == 40 || ERROR.as_ref().is_some_and(|re| re.is_match(line)) {
            break;
        }
    }
    if let Some(error) = body[start..]
        .iter()
        .find(|line| ERROR.as_ref().is_some_and(|re| re.is_match(line)))
    {
        let error = error.chars().take(300).collect::<String>();
        if !excerpt.contains(&error) {
            excerpt.push(error);
        }
    }
    Some(ConfigLogFailure {
        check: CHECK.as_ref().and_then(|re| re.captures(body[start]))?[1].to_string(),
        line: start + 1,
        excerpt: excerpt.join("\n"),
    })
}

/// The most recently written `config.log` under `dir`, at most six levels
/// down, without following symlinks.
pub fn find_config_log(dir: &Path) -> Option<PathBuf> {
    fn walk(dir: &Path, depth: usize, best: &mut Option<(std::time::SystemTime, PathBuf)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() && depth < 6 {
                walk(&path, depth + 1, best);
            } else if kind.is_file() && entry.file_name() == "config.log" {
                let modified = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                if best.as_ref().is_none_or(|(seen, _)| modified >= *seen) {
                    *best = Some((modified, path));
                }
            }
        }
    }
    let mut best = None;
    walk(dir, 0, &mut best);
    best.map(|(_, path)| path)
}

/// Read the end of a file as text, at most `max_bytes` from its end, so a
/// large build log stays bounded.
pub fn read_tail(path: &Path, max_bytes: u64) -> Result<(String, bool), String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = File::open(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    let length = file
        .metadata()
        .map_err(|error| format!("read {}: {error}", path.display()))?
        .len();
    let skipped = length > max_bytes;
    if skipped {
        file.seek(SeekFrom::Start(length - max_bytes))
            .map_err(|error| format!("read {}: {error}", path.display()))?;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| format!("read {}: {error}", path.display()))?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::test_support::write_executable;
    use std::sync::Mutex;

    static EB_BIN: Mutex<()> = Mutex::new(());

    const LOG: &str = "== temporary log file in case of crash /tmp/eb-1/easybuild.log\n\
== configuring...\n\
  running shell command \"./configure --prefix=/sw --with-x-libs=\\\"a b\\\"\"\n\
  (in /tmp/build/src)\n\
== building...\n\
== testing...\n\
  running shell command \"make check\"\n\
  (in /tmp/build/src)\n\
/usr/bin/ld: cannot find -llibfoo.a\n\
ERROR: Shell command failed!\n\
== FAILED: Installation ended unsuccessfully\n";

    #[test]
    fn steps_split_on_announcements_and_log_lines() {
        let steps = split_steps(LOG);
        let names: Vec<&str> = steps.iter().map(|span| span.step.as_str()).collect();
        assert_eq!(names, vec!["start", "configure", "build", "test"]);
        let test = step_text(LOG, &steps, "test").expect("test step");
        assert_eq!(test.len(), 6);
        assert!(test[1].contains("make check"));
        let log = "2026 INFO Starting configure step\nx\n2026 INFO Starting test step\ny\nz\n";
        let steps = split_steps(log);
        assert_eq!(
            steps.iter().map(|s| s.lines).collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    #[test]
    fn errors_and_commands_are_found() {
        let errors = error_lines(LOG, 10);
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[0].contains("cannot find -llibfoo.a"));
        let commands = commands_in(LOG);
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[1], "make check");
    }

    #[test]
    fn dry_run_commands_group_by_step() {
        let text = "== configuring... [DRY RUN]\n\n[configure_step method]\n  running command \"./configure --with-a=\\\"x y\\\"\"\n  (in /tmp/a)\n\n[test_step method]\n  running command \"make check\"\n";
        let steps = parse_dry_run(text);
        assert_eq!(steps.len(), 2, "{steps:?}");
        assert_eq!(steps[0].step, "configure");
        assert!(steps[0].commands[0].starts_with("./configure"));
        assert_eq!(steps[1].step, "test");
        assert_eq!(steps[1].commands, vec!["make check".to_string()]);
    }

    #[test]
    fn easybuild_5_trace_and_wrapped_dry_run_commands() {
        // Real EasyBuild 5.4.0 `--logtostdout --trace` lines (foss/2026.1 Hypre):
        // `Running shell command in <dir>:` then a tab and `make check`.
        let trace = "== testing...\n\
== 2026-10-18 02:00:25,304 run.py:532 INFO Running shell command in /tmp/src:\n\
\tmake check\n\
\u{1b}[2K  >> running shell command:\n\
        make check\n";
        let commands = commands_in(trace);
        assert_eq!(
            commands,
            vec!["make check".to_string(), "make check".to_string()]
        );
        // `eb -x` wraps the configure command before its closing quote.
        let dry = "\
[configure_step method]\n\
  running shell command \"./configure \n\
--with-blas-libs=\"flexiblas gfortran\" \n\
--with-MPI-include=/usr/include\"\n\
  (in /tmp/src)\n\
[test_step method]\n\
  running shell command \"make check\"\n";
        let steps = parse_dry_run(dry);
        assert_eq!(steps.len(), 2, "{steps:?}");
        assert!(
            steps[0].commands[0].contains("--with-blas-libs=\"flexiblas gfortran\""),
            "{steps:?}"
        );
        assert_eq!(steps[1].commands, vec!["make check".to_string()]);
        let marked = "\u{1b}[1m[\u{1b}[0mconfigure_step method\u{1b}[1m]\u{1b}[0m";
        assert_eq!(step_started(marked).as_deref(), Some("configure"));
    }

    #[test]
    fn failed_runs_tell_the_environment_from_the_easyblock() {
        let lines = vec![
            "!!! WARNING: ignoring error Failed to chmod/chown several paths: ['/tmp/x']".to_string(),
            "\u{1b}[1m!!! WARNING\u{1b}[0m: ignoring error x".to_string(),
            "ERROR: Toolchain {'name': 'GCCcore', 'version': '1.0'} (required by dep/1-GCCcore-1.0) is not supported in STACK/1".to_string(),
        ];
        let (errors, warnings) = split_warnings(lines);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(failure_kind(&errors), Some("environment"));
        assert_eq!(
            failure_kind(&["ERROR: Missing modules for dependencies: dep/1".to_string()]),
            Some("environment")
        );
        assert_eq!(
            failure_kind(&[
                "ERROR: Failed to process easyconfig x.eb: name 'foo' is not defined".to_string()
            ]),
            Some("easyblock")
        );
        assert_eq!(
            failure_kind(&["Traceback (most recent call last):".to_string()]),
            Some("easyblock")
        );
        assert_eq!(
            failure_kind(&error_lines(
                "Traceback (most recent call last):\nModuleNotFoundError: No module named 'easybuild'\n",
                20,
            )),
            Some("environment")
        );
        assert_eq!(
            failure_kind(&error_lines(
                "Traceback (most recent call last):\nModuleNotFoundError: No module named 'easybuild.easyblocks.hypre'\n",
                20,
            )),
            Some("easyblock")
        );
        assert_eq!(
            failure_kind(&[
                "ERROR: eb is not on PATH; load an EasyBuild module where eb-stack runs"
                    .to_string()
            ]),
            Some("environment")
        );
        assert_eq!(
            failure_kind(&["ERROR: EB_STACK_EB=/tmp/missing-eb is not a file".to_string()]),
            Some("environment")
        );
        assert_eq!(failure_kind(&["ERROR: something else".to_string()]), None);
        assert!(failed_dry_run_text(Some("environment"), &[])
            .0
            .contains("not a fault in your easyblock"));
        assert!(failed_dry_run_text(None, &[]).1.contains("dry-run again"));
        let other = failed_dry_run_text(None, &["ERROR: something else".to_string()]).0;
        assert!(other.contains("ERROR: something else"), "{other}");
        assert!(!other.contains("Python"), "{other}");
    }

    /// proof-easyblock r3: EESSI-extend refused to load because the
    /// EESSI_USER_INSTALL directory did not exist, and every dry run said "a
    /// Python error in the easyblock shows up here". The output below is
    /// Lmod's, as captured (it wraps the message).
    #[test]
    fn a_module_load_error_is_reported_as_setup_with_lmods_message() {
        let output =
            "-- Using /tmp/$USER as a temporary working directory for installations, you can\n\
override this by setting the environment variable WORKING_DIR and reloading the\n\
module (e.g., /dev/shm is a common option) \n\
Lmod has detected the following error: The location of EESSI_USER_INSTALL\n\
(/tmp/cal-logs/missing-parent/nope) does not exist or is not a folder \n\
While processing the following module(s):\n\
    Module fullname                 Module Filename\n\
    ---------------                 ---------------\n\
    EESSI-extend/2026.06-easybuild  /cvmfs/x/modules/all/EESSI-extend/2026.06-easybuild.lua\n\
\n\
eb-wrapper: no EESSI-extend 2026.06\n";
        let message = "Lmod has detected the following error: The location of EESSI_USER_INSTALL (/tmp/cal-logs/missing-parent/nope) does not exist or is not a folder";
        assert_eq!(lmod_error(output).as_deref(), Some(message));
        let (errors, warnings) = split_warnings(error_lines(output, 20));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(errors, vec![message.to_string()]);
        assert_eq!(failure_kind(&errors), Some("setup"));
        let (summary, next) = failed_dry_run_text(failure_kind(&errors), &errors);
        assert!(summary.contains("before EasyBuild started"), "{summary}");
        assert!(
            summary
                .contains("EESSI_USER_INSTALL (/tmp/cal-logs/missing-parent/nope) does not exist"),
            "{summary}"
        );
        assert!(!summary.contains("Python error"), "{summary}");
        assert!(next.contains("do not change the easyblock"), "{next}");
        assert_eq!(
            lmod_error("ERROR: Missing modules for dependencies: dep/1"),
            None
        );
        assert_eq!(error_lines(output, 1), vec![message.to_string()]);
    }

    #[test]
    fn build_tool_text_says_whether_builds_run_here() {
        let on = build_test_description(true);
        let off = build_test_description(false);
        assert!(
            on.contains("Builds are on") && !on.contains("is not set"),
            "{on}"
        );
        assert!(off.contains("EB_STACK_ALLOW_BUILD=1 is not set"), "{off}");
        assert!(dry_run_next(true, true).contains("eb_build_test"));
        assert!(dry_run_next(false, true).contains("still owed"));
        assert!(!dry_run_next(true, false).contains("eb_build_test"));
    }

    #[test]
    fn toolchain_options_and_threaded_pairs_are_reported() {
        let recipe = "name = 'x'\ntoolchain = {'name': 'foss', 'version': '1'}\ntoolchainopts = {\n    'pic': True,\n    # 'usempi': True,\n    \"openmp\": True,\n}\nsources = []\n";
        let options = recipe_toolchain_options(recipe);
        assert_eq!(options.get("pic").map(String::as_str), Some("True"));
        assert_eq!(options.get("openmp").map(String::as_str), Some("True"));
        assert!(!options.contains_key("usempi"), "{options:?}");
        assert!(recipe_toolchain_options("name = 'x'\n").is_empty());
        let one_line = recipe_toolchain_options("toolchainopts = {'pic': True, 'openmp': False}\n");
        assert_eq!(one_line.get("openmp").map(String::as_str), Some("False"));

        let env: std::collections::BTreeMap<String, String> = [
            ("LIBX", "-lx"),
            ("LIBX_MT", "-lx -lthr"),
            ("X_STATIC_LIBS", "libx.a"),
            ("X_MT_STATIC_LIBS", "libx.a,libthr.a"),
            ("Y_STATIC_LIBS", "liby.a"),
            ("Y_STATIC_LIBS_MT", "liby.a"),
            ("MT", "1"),
            ("CFLAGS", "-O2"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
        let pairs = threaded_pairs(&env);
        let names: Vec<_> = pairs
            .iter()
            .map(|pair| (pair.plain.as_str(), pair.threaded.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![("LIBX", "LIBX_MT"), ("X_STATIC_LIBS", "X_MT_STATIC_LIBS")],
            "equal values and a bare MT are not pairs"
        );
        let note = threaded_note(&options, &pairs).expect("openmp is on");
        assert!(
            note.contains("openmp") && note.contains("LIBX / LIBX_MT"),
            "{note}"
        );
        assert!(threaded_note(&one_line, &pairs).is_none(), "openmp is off");
        assert!(threaded_note(&options, &[]).is_none(), "no pairs");
    }

    #[test]
    fn plain_values_under_a_threaded_option_are_findings() {
        let env: std::collections::BTreeMap<String, String> = [
            ("LIBX", "-lfoo -lbar"),
            ("LIBX_MT", "-lfoo -lbar -lthr"),
            ("X_STATIC_LIBS", "libfoo.a,libbar.a"),
            ("X_MT_STATIC_LIBS", "libfoo.a,libbar.a,libthr.a"),
            ("LIBZ", "-lzz"),
            ("LIBZ_MT", "-lzz_omp -lzz"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
        let pairs = threaded_pairs(&env);
        let on = recipe_toolchain_options("toolchainopts = {'openmp': True}\n");
        let off = recipe_toolchain_options("toolchainopts = {'openmp': False}\n");
        let plain = vec![
            DryRunStep {
                step: "configure".into(),
                commands: vec![
                    "./configure --prefix=/sw --with-x-libs=\"foo bar\" --with-x-dirs=/sw/lib"
                        .into(),
                ],
            },
            DryRunStep {
                step: "test".into(),
                commands: vec!["make check".into()],
            },
        ];
        let found = threaded_findings(&on, &pairs, &plain);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].step, "configure");
        assert_eq!(found[0].plain, vec!["LIBX", "X_STATIC_LIBS"]);
        assert_eq!(found[0].threaded, vec!["LIBX_MT", "X_MT_STATIC_LIBS"]);
        assert_eq!(found[0].missing, vec!["thr"]);
        assert!(
            threaded_findings(&off, &pairs, &plain).is_empty(),
            "option off"
        );
        let threaded = vec![DryRunStep {
            step: "configure".into(),
            commands: vec!["./configure LIBS='-lfoo -lbar -lthr'".into()],
        }];
        assert!(
            threaded_findings(&on, &pairs, &threaded).is_empty(),
            "the threaded value is used"
        );
        let (summary, next) = threaded_findings_text(&on, &found).expect("text");
        assert!(
            summary.contains("openmp: True") && summary.contains("$LIBX -> $LIBX_MT"),
            "{summary}"
        );
        assert!(summary.contains("--with-x-libs"), "{summary}");
        assert!(
            next.starts_with("edit the easyblock") && next.contains("LIBX_MT"),
            "{next}"
        );
        assert!(threaded_findings_text(&on, &[]).is_none());
    }

    #[test]
    fn library_tokens_normalise_link_forms() {
        for raw in [
            "-lfoo",
            "libfoo.a",
            "libfoo.so",
            "/sw/lib/libfoo.so.2",
            "\"foo\",",
        ] {
            assert_eq!(library_token(raw).as_deref(), Some("foo"), "{raw}");
        }
        assert_eq!(library_token("-O2"), None);
        assert_eq!(library_token("x"), None);
        assert_eq!(
            value_libraries("libfoo.a,libfoo.a,libbar.a"),
            vec!["foo", "bar"]
        );
    }

    #[test]
    fn config_log_names_the_last_failed_check() {
        let log = "## Platform. ##\n\
configure:2001: checking for gcc\n\
configure:2010: result: gcc\n\
configure:2100: checking whether we are cross compiling\n\
configure:2110: ./conftest\n\
configure:2113: $? = 0\n\
configure:2300: checking for library containing deflate\n\
configure:2310: gcc -o conftest -O2 conftest.c -lz  >&5\n\
/usr/bin/ld: cannot find -lz: No such file or directory\n\
collect2: error: ld returned 1 exit status\n\
configure:2310: $? = 1\n\
configure: failed program was:\n\
| /* confdefs.h */\n\
| int main (void) { return deflate (); }\n\
configure:2320: result: no\n\
configure:2400: error: zlib development files not found\n\
## ---------------- ##\n\
## Cache variables. ##\n\
configure:9999: checking never\n\
configure:9999: $? = 1\n";
        let found = config_log_failure(log).expect("failed check");
        assert_eq!(found.check, "for library containing deflate");
        assert_eq!(found.line, 7);
        assert!(
            found.excerpt.contains("cannot find -lz"),
            "{}",
            found.excerpt
        );
        assert!(!found.excerpt.contains("confdefs.h"), "{}", found.excerpt);
        assert!(
            found
                .excerpt
                .ends_with("error: zlib development files not found"),
            "{}",
            found.excerpt
        );
        let passing = "configure:1: checking for gcc\nconfigure:2: $? = 0\n";
        assert!(config_log_failure(passing).is_none());
    }

    #[test]
    fn newest_config_log_and_last_step_of_a_long_log() {
        let dir = tempfile::tempdir().expect("tempdir");
        let deep = dir.path().join("X/1.0/GCC-1/x-1.0");
        std::fs::create_dir_all(&deep).expect("dirs");
        std::fs::write(deep.join("config.log"), "configure:1: checking x\n").expect("log");
        assert_eq!(
            find_config_log(dir.path()).as_deref(),
            Some(deep.join("config.log").as_path())
        );
        assert!(find_config_log(&dir.path().join("missing")).is_none());
        let log = dir.path().join("eb.out");
        let mut text = String::from("== configuring...\n== building...\n");
        for index in 0..2000 {
            text.push_str(&format!("compiling unit {index}\n"));
        }
        std::fs::write(&log, &text).expect("eb.out");
        assert_eq!(last_step_in_file(&log), Some(("build".to_string(), 2)));
        let (tail_text, cut) = read_tail(&log, 1024).expect("tail");
        assert!(cut && split_steps(&tail_text).is_empty());
    }

    #[test]
    fn dry_run_environment_reads_exports_and_settings() {
        let text = "  export CC=\"gcc\"\n  export LIBX=\"-lx -ly\"\n  >> setting environment variable X_DIR to '/sw/x/lib'\nnoise\n";
        let all = dry_run_environment(text, None);
        assert_eq!(all.len(), 3, "{all:?}");
        assert_eq!(all["LIBX"], "-lx -ly");
        assert_eq!(all["X_DIR"], "/sw/x/lib");
        let some = dry_run_environment(text, Some("libx"));
        assert_eq!(some.keys().collect::<Vec<_>>(), vec!["LIBX"]);
    }

    #[test]
    fn invocation_stays_in_the_workspace_and_builds_arguments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("easyblocks/x")).expect("dirs");
        std::fs::write(root.join("x.eb"), "name = 'x'\n").expect("recipe");
        std::fs::write(root.join("easyblocks/x/x.py"), "pass\n").expect("block");
        std::fs::write(root.join("notes.txt"), "x\n").expect("notes");
        let good = EbInvocation {
            recipe: "x.eb".into(),
            easyblocks: vec!["easyblocks/x/x.py".into()],
            robot: vec![".".into()],
            try_amend: vec!["runtest=check".into()],
        }
        .resolved(root)
        .expect("resolved");
        let args = good.args(&["-x".to_string()]).expect("args");
        assert!(args[0].ends_with("x.eb"));
        assert!(
            args[1].starts_with("--include-easyblocks=") && args[1].ends_with("easyblocks/x/x.py")
        );
        assert_eq!(args[2], "--robot");
        assert!(args[3].starts_with("--robot-paths=") && args[3].ends_with(':'));
        assert_eq!(args[4], "--try-amend=runtest=check");
        assert_eq!(args[5], "-x");
        let escape = EbInvocation {
            recipe: "../x.eb".into(),
            ..Default::default()
        };
        assert!(escape.resolved(root).is_err());
        let not_py = EbInvocation {
            recipe: "x.eb".into(),
            easyblocks: vec!["notes.txt".into()],
            ..Default::default()
        };
        assert!(not_py.resolved(root).is_err());
        let option = EbInvocation {
            recipe: "x.eb".into(),
            try_amend: vec!["--installpath=/".into()],
            ..Default::default()
        };
        assert!(option.resolved(root).is_err());
    }

    #[test]
    fn a_dry_run_keeps_its_temporary_files_like_a_build() {
        let invocation = EbInvocation {
            recipe: "x.eb".into(),
            ..Default::default()
        };
        let args = invocation
            .dry_run_args(Path::new("/w/.eb-stack/dry-run/001"))
            .expect("args");
        assert_eq!(args[0], "x.eb");
        assert!(args.contains(&"-x".to_string()), "{args:?}");
        assert!(
            args.contains(&"--disable-cleanup-tmpdir".to_string()),
            "{args:?}"
        );
        assert!(
            args.contains(&"--tmpdir=/w/.eb-stack/dry-run/001/tmp".to_string()),
            "{args:?}"
        );
    }

    #[test]
    fn the_parent_id_is_read_after_the_command_name() {
        assert_eq!(stat_parent("4242 (python3) S 17 4242 4242 0 -1"), Some(17));
        assert_eq!(stat_parent("7 (a) b (c)) R 3 7 7 0 -1"), Some(3));
        assert_eq!(stat_parent("garbage"), None);
    }

    /// proof-easyblock r4: a build stopped at the model's limit left the
    /// wrapper's `timeout` (which moves itself to its own process group)
    /// running with parent 1. The stop must reach below such a wrapper.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_run_stopped_at_its_limit_takes_the_processes_it_started_with_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            "#!/bin/sh\ntimeout 120 sh -c 'echo $$ > \"$0\"; exec sleep 120' \"$1\"\n",
        )
        .expect("fake eb");
        let pidfile = dir.path().join("grandchild.pid");
        let out = dir.path().join("out.txt");
        let run = run_program(
            &fake,
            &[pidfile.display().to_string()],
            Duration::from_millis(1500),
            &out,
        )
        .expect("run");
        assert!(run.timed_out && run.exit_code.is_none());
        let pid = std::fs::read_to_string(&pidfile).expect("the grandchild wrote its pid");
        let stat = Path::new("/proc").join(pid.trim()).join("stat");
        let gone = (0..50).any(|_| {
            let alive = std::fs::read_to_string(&stat).is_ok_and(|text| {
                text.rfind(')')
                    .and_then(|end| text[end + 1..].split_whitespace().next())
                    .is_some_and(|state| state != "Z" && state != "X")
            });
            if alive {
                std::thread::sleep(Duration::from_millis(100));
            }
            !alive
        });
        assert!(gone, "process {} still runs after the limit", pid.trim());
    }

    #[cfg(unix)]
    #[test]
    fn run_eb_captures_output_and_stops_at_the_limit() {
        let _lock = EB_BIN.lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            "#!/bin/sh\necho \"args: $*\"\necho \"cwd: $(pwd -P)\"\necho oops >&2\n[ \"$1\" = slow ] && sleep 5\nexit 3\n",
        )
        .expect("fake eb");
        std::env::set_var("EB_STACK_EB", &fake);
        let out = dir.path().join("out.txt");
        let run = run_eb(&["a".into(), "b".into()], Duration::from_secs(5), &out).expect("run");
        assert_eq!(run.exit_code, Some(3));
        assert!(!run.timed_out);
        let (text, skipped) = read_tail(&out, 1024).expect("tail");
        assert!(!skipped && text.contains("args: a b") && text.contains("oops"));
        let cwd = dir.path().canonicalize().expect("canonical");
        assert!(text.contains(&format!("cwd: {}", cwd.display())), "{text}");
        // The script writes its lines and then sleeps 5s. A short limit
        // expired before those writes when the rest of the suite was
        // running, so the file was still empty. Three seconds still ends
        // the sleep and leaves the written lines to tail.
        let slow = run_eb(&["slow".into()], Duration::from_secs(3), &out).expect("slow");
        assert!(slow.timed_out && slow.exit_code.is_none());
        std::env::remove_var("EB_STACK_EB");
        let (end, skipped) = read_tail(&out, 4).expect("short tail");
        assert!(skipped && end.len() <= 4);
    }

    #[test]
    fn dry_run_guard_keeps_the_session_directory() {
        let _lock = EB_BIN.lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let env = dry_run_guard(dir.path()).expect("guard");
        assert!(env
            .iter()
            .any(|(key, value)| key == "EB_STACK_KEEP_SESSION_TMP" && value == "1"));
        let session = dir.path().join("eb-session");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&session).expect("session");
        std::fs::write(session.join("keep"), "x").expect("marker");
        std::fs::create_dir_all(&other).expect("other");
        let script = "import os,shutil,sys\nsession,other=sys.argv[1],sys.argv[2]\nos.environ['TMPDIR']=session\nshutil.rmtree(session)\nshutil.rmtree(other)\nassert os.path.isfile(os.path.join(session,'keep'))\nassert not os.path.isdir(other)\nos.environ['TMPDIR']=None\nassert os.environ['TMPDIR']==session\nos.environ.pop('EB_STACK_KEEP_SESSION_TMP')\nshutil.rmtree(session)\nassert not os.path.isdir(session)\n";
        let status = Command::new("python3")
            .args([
                "-c",
                script,
                &session.display().to_string(),
                &other.display().to_string(),
            ])
            .envs(env)
            .status()
            .expect("python3");
        assert!(status.success(), "guard failed: {status}");
    }

    #[cfg(unix)]
    #[test]
    fn build_invocation_does_not_load_the_dry_run_guard() {
        let _lock = EB_BIN.lock().expect("lock");
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            "#!/bin/sh\nprintf 'flag=%s\\npath=%s\\n' \"$EB_STACK_KEEP_SESSION_TMP\" \"$PYTHONPATH\"\n",
        )
        .expect("fake eb");
        std::env::remove_var("PYTHONPATH");
        let guard = dry_run_guard(dir.path()).expect("guard");
        let leaked = &guard
            .iter()
            .find(|(key, _)| key == "PYTHONPATH")
            .expect("path")
            .1;
        std::env::set_var("EB_STACK_EB", &fake);
        std::env::set_var("EB_STACK_KEEP_SESSION_TMP", "1");
        std::env::set_var("PYTHONPATH", format!("{leaked}:/tmp/not-dry-run-guard"));
        let build_out = dir.path().join("build.txt");
        let dry_out = dir.path().join("dry.txt");
        let build = run_eb(&["build".into()], Duration::from_secs(5), &build_out).expect("build");
        let dry =
            run_eb_with(&["-x".into()], Duration::from_secs(5), &dry_out, &guard).expect("dry");
        std::env::remove_var("EB_STACK_EB");
        std::env::remove_var("EB_STACK_KEEP_SESSION_TMP");
        std::env::remove_var("PYTHONPATH");
        let build_text = std::fs::read_to_string(&build_out).expect("build out");
        let dry_text = std::fs::read_to_string(&dry_out).expect("dry out");
        assert_eq!((build.exit_code, dry.exit_code), (Some(0), Some(0)));
        assert!(
            build_text.starts_with("flag=\n")
                && build_text.contains("path=/tmp/not-dry-run-guard\n")
                && !build_text.contains("/dry-run-guard"),
            "{build_text}"
        );
        assert!(
            dry_text.starts_with("flag=1\n") && dry_text.contains("/dry-run-guard"),
            "{dry_text}"
        );
    }

    /// proof r6: `eb_build_test` killed `eb` at the time limit. The install
    /// lock stayed, and the retry aborted with `Lock ... already exists`.
    #[cfg(unix)]
    #[test]
    fn a_killed_build_leaves_its_lock_until_the_next_build() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock = dir.path().join(".locks").join("pkg.lock");
        std::fs::create_dir_all(lock.parent().expect("parent")).expect("locks");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            &format!(
                "#!/bin/sh\nlock='{lock}'\n\
                 if [ -d \"$lock\" ]; then\n\
                 echo \"Lock $lock already exists, aborting!\"\nexit 1\nfi\n\
                 mkdir -p \"$lock\"\n\
                 echo \"Creating lock at $lock...\"\n\
                 echo \"Lock created: $lock\"\n\
                 [ \"$1\" = hold ] && sleep 60\nexit 0\n",
                lock = lock.display()
            ),
        )
        .expect("fake eb");
        let out = dir.path().join("eb.out");
        let hold = ["hold".to_string()];
        let go: [String; 0] = [];

        let killed = run_program(&fake, &hold, Duration::from_secs(3), &out).expect("killed");
        assert!(killed.timed_out && killed.exit_code.is_none(), "{killed:?}");
        assert!(lock.is_dir(), "a killed build leaves the install lock");
        let refused = run_program(&fake, &go, Duration::from_secs(3), &out).expect("refused");
        assert_eq!(refused.exit_code, Some(1), "{refused:?}");
        let text = std::fs::read_to_string(&out).expect("output");
        assert!(text.contains("already exists"), "{text}");

        std::fs::remove_dir(&lock).expect("reset");
        let again = run_eb_build(&fake, &hold, Duration::from_secs(3), &out).expect("tool");
        assert!(again.timed_out, "{again:?}");
        assert!(
            !lock.exists(),
            "the tool removes the lock after it kills eb"
        );
        let retry = run_eb_build(&fake, &go, Duration::from_secs(3), &out).expect("retry");
        assert_eq!(retry.exit_code, Some(0), "{retry:?}");
        let retry_text = std::fs::read_to_string(&out).expect("retry output");
        assert!(!retry_text.contains("already exists"), "{retry_text}");
    }

    /// A lock that was already there, a non-empty directory, a file, and a
    /// path outside `.locks` stay. An empty lock this run added does not.
    #[cfg(unix)]
    #[test]
    fn a_killed_build_leaves_preexisting_locks_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("install");
        let locks = root.join("software").join(".locks");
        std::fs::create_dir_all(&locks).expect("locks");
        let held = locks.join("held.lock");
        let file_lock = locks.join("file.lock");
        let outside = dir.path().join("outside.lock");
        std::fs::create_dir(&held).expect("held");
        std::fs::write(&file_lock, b"not a directory").expect("file");
        std::fs::create_dir(&outside).expect("outside");
        let fresh = locks.join("fresh.lock");
        let logged = locks.join("logged.lock");
        let filled = locks.join("filled.lock");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            &format!(
                "#!/bin/sh\n\
                 mkdir -p '{fresh}' '{logged}' '{filled}'\n\
                 echo x > '{filled}/pid'\n\
                 echo 'Creating lock at {logged}...'\n\
                 echo 'Lock created: {logged}'\n\
                 echo 'Creating lock at {held}...'\n\
                 echo 'Creating lock at {outside}...'\n\
                 sleep 60\n",
                fresh = fresh.display(),
                logged = logged.display(),
                filled = filled.display(),
                held = held.display(),
                outside = outside.display(),
            ),
        )
        .expect("fake eb");
        let out = dir.path().join("eb.out");
        let args = [format!("--installpath={}", root.display())];
        let run = run_eb_build(&fake, &args, Duration::from_secs(3), &out).expect("run");
        assert!(run.timed_out, "{run:?}");
        assert!(held.is_dir(), "a lock that predated the run stays");
        assert!(file_lock.is_file(), "a file is not a lock directory");
        assert!(outside.is_dir(), "a path outside .locks stays");
        assert!(filled.is_dir(), "a non-empty directory stays");
        assert!(
            !fresh.exists(),
            "an empty lock created during the run is removed"
        );
        assert!(
            !logged.exists(),
            "a lock the output logged as created is removed"
        );
    }

    #[test]
    fn show_config_robot_paths_are_read_from_every_source_eb_reports() {
        for (text, want) in [
            (
                "buildpath         (D) = /p/build\nrobot-paths       (D) = /eb/easyconfigs\n",
                vec!["/eb/easyconfigs"],
            ),
            (
                "robot-paths       (E) = /env/one, /env/two\n",
                vec!["/env/one", "/env/two"],
            ),
            (
                "robot-paths       (F) = /home/u/cfg, /eb/easyconfigs\n",
                vec!["/home/u/cfg", "/eb/easyconfigs"],
            ),
            ("robot-paths       (E) = /a,b, /c\n", vec!["/a,b", "/c"]),
            ("robot-paths       (D) = \n", vec![]),
        ] {
            assert_eq!(parse_show_config_robot_paths(text).unwrap(), want, "{text}");
        }
        assert!(parse_show_config_robot_paths("buildpath (D) = /p\n").is_err());
        assert!(parse_show_config_robot_paths("robot-paths (E) = /a:b, /c\n").is_err());
    }

    #[test]
    fn robot_paths_are_searched_before_the_configured_ones_in_order() {
        let invocation = EbInvocation {
            recipe: "x.eb".into(),
            robot: vec!["/ws/one".into(), "/ws/two".into()],
            ..Default::default()
        };
        let configured = vec!["/env/one".to_string(), "/eb/easyconfigs".to_string()];
        let args = invocation
            .args_with_configured(&configured, &["-x".to_string()])
            .unwrap();
        assert_eq!(
            args,
            [
                "x.eb",
                "--robot",
                "--robot-paths=/ws/one:/ws/two:/env/one:/eb/easyconfigs",
                "-x"
            ]
        );
        assert!(!args.iter().any(|arg| arg.ends_with(':')), "{args:?}");
        let dry = invocation
            .dry_run_args_with_configured(Path::new("/w/d"), &configured)
            .unwrap();
        assert_eq!(dry[2], args[2]);
        assert!(dry.contains(&"--tmpdir=/w/d/tmp".to_string()), "{dry:?}");
        // With nothing configured the paths are still listed, with no empty
        // element standing for a default.
        let bare = invocation.args_with_configured(&[], &[]).unwrap();
        assert_eq!(bare[2], "--robot-paths=/ws/one:/ws/two");
    }

    #[test]
    fn without_extra_robot_paths_easybuild_keeps_its_own() {
        let invocation = EbInvocation {
            recipe: "x.eb".into(),
            ..Default::default()
        };
        let args = invocation
            .args_with_configured(&["/env/one".to_string()], &[])
            .unwrap();
        assert_eq!(args, invocation.args(&[]).expect("args"));
        assert!(
            !args.iter().any(|arg| arg.starts_with("--robot-paths")),
            "{args:?}"
        );
    }

    #[test]
    fn a_robot_path_with_a_separator_is_refused() {
        let invocation = EbInvocation {
            recipe: "x.eb".into(),
            robot: vec!["/ws/a:b".into()],
            ..Default::default()
        };
        assert!(invocation.args_with_configured(&[], &[]).is_err());
        assert!(invocation.args(&[]).is_err());
        assert!(invocation
            .dry_run_args(Path::new("/w/.eb-stack/dry-run/001"))
            .is_err());
        let comma = EbInvocation {
            recipe: "x.eb".into(),
            easyblocks: vec!["/ws/blocks/x,/tmp/evil.py".into()],
            ..Default::default()
        };
        assert!(comma.args(&[]).is_err());
        assert!(comma
            .dry_run_args(Path::new("/w/.eb-stack/dry-run/001"))
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn configured_robot_paths_asks_eb_with_the_run_environment_and_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            "#!/bin/sh\necho \"$@\" > args\necho \"$EB_TEST_MARK\" > mark\necho 'buildpath         (D) = /p/build'\necho 'robot-paths       (E) = /site/one, /site/two'\n",
        )
        .expect("fake eb");
        let cwd = dir.path().join("run");
        std::fs::create_dir_all(&cwd).expect("cwd");
        let paths = configured_robot_paths(
            &fake,
            &cwd.join("show-config.out"),
            Deadline::after(Duration::from_secs(30)),
            &[("EB_TEST_MARK".to_string(), "guard".to_string())],
        )
        .expect("paths");
        assert_eq!(paths, ["/site/one", "/site/two"]);
        assert_eq!(
            std::fs::read_to_string(cwd.join("args")).unwrap().trim(),
            "--show-config"
        );
        assert_eq!(
            std::fs::read_to_string(cwd.join("mark")).unwrap().trim(),
            "guard"
        );

        let failing = dir.path().join("eb-fail");
        write_executable(
            &failing,
            "#!/bin/sh\necho 'ERROR: broken config' >&2\nexit 2\n",
        )
        .expect("failing eb");
        let error = configured_robot_paths(
            &failing,
            &cwd.join("show-config.out"),
            Deadline::after(Duration::from_secs(30)),
            &[],
        )
        .unwrap_err();
        assert!(
            error.contains("exited 2") && error.contains("broken config"),
            "{error}"
        );
    }

    #[cfg(unix)]
    fn alive(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map(|stat| {
                !stat
                    .rsplit(')')
                    .next()
                    .unwrap_or("")
                    .trim_start()
                    .starts_with('Z')
            })
            .unwrap_or(false)
    }

    #[cfg(unix)]
    fn gone_within(pid: u32, wait: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < wait {
            if !alive(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        !alive(pid)
    }

    #[cfg(unix)]
    #[test]
    fn a_hanging_probe_and_its_child_stop_at_the_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        write_executable(&fake, "#!/bin/sh\nsleep 300 &\necho $! > child.pid\nwait\n")
            .expect("fake eb");
        let started = Instant::now();
        let error = configured_robot_paths(
            &fake,
            &dir.path().join("show-config.out"),
            Deadline::after(Duration::from_secs(1)),
            &[],
        )
        .unwrap_err();
        let took = started.elapsed();
        assert!(error.contains("did not finish within"), "{error}");
        assert!(
            error.contains("stopped with every process it started"),
            "{error}"
        );
        assert!(took < Duration::from_secs(5), "took {took:?}");
        let child: u32 = std::fs::read_to_string(dir.path().join("child.pid"))
            .expect("child pid")
            .trim()
            .parse()
            .expect("pid");
        assert!(
            gone_within(child, Duration::from_secs(3)),
            "child {child} still runs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_forking_probe_leaves_no_child_after_the_root_is_stopped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        write_executable(
            &fake,
            "#!/bin/sh\nwhile :; do sleep 300 & echo $! >> children.pid; sleep 0.02; done\n",
        )
        .expect("fake eb");
        let error = configured_robot_paths(
            &fake,
            &dir.path().join("show-config.out"),
            Deadline::after(Duration::from_secs(1)),
            &[],
        )
        .unwrap_err();
        assert!(error.contains("did not finish within"), "{error}");
        let children: std::collections::BTreeSet<u32> =
            std::fs::read_to_string(dir.path().join("children.pid"))
                .expect("children")
                .lines()
                .map(|line| line.parse().expect("child pid"))
                .collect();
        assert!(!children.is_empty(), "probe spawned no child");
        for child in children {
            assert!(
                gone_within(child, Duration::from_secs(3)),
                "child {child} still runs"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_that_floods_its_output_is_stopped_at_the_size_limit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("eb");
        // The writer is a child of the probe, so the limit has to reach it.
        write_executable(
            &fake,
            "#!/bin/sh\nyes robot-paths &\necho $! > child.pid\nwait\n",
        )
        .expect("fake eb");
        let output = dir.path().join("show-config.out");
        let started = Instant::now();
        let error = configured_robot_paths(
            &fake,
            &output,
            Deadline::after(Duration::from_secs(60)),
            &[],
        )
        .unwrap_err();
        assert!(error.contains("wrote more than"), "{error}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        let size = std::fs::metadata(&output).expect("output").len();
        assert!(size <= SHOW_CONFIG_OUTPUT_LIMIT, "{size} bytes");
        let child: u32 = std::fs::read_to_string(dir.path().join("child.pid"))
            .expect("child pid")
            .trim()
            .parse()
            .expect("pid");
        assert!(
            gone_within(child, Duration::from_secs(3)),
            "writer {child} still runs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_absent_or_failing_probe_is_an_error_not_a_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let output = dir.path().join("show-config.out");
        let deadline = Deadline::after(Duration::from_secs(30));
        let error = configured_robot_paths(&dir.path().join("no-such-eb"), &output, deadline, &[])
            .unwrap_err();
        assert!(error.contains("start"), "{error}");
        let silent = dir.path().join("eb-silent");
        write_executable(&silent, "#!/bin/sh\necho 'buildpath (D) = /p'\n").expect("fake eb");
        let error = configured_robot_paths(&silent, &output, deadline, &[]).unwrap_err();
        assert!(error.contains("no robot-paths line"), "{error}");
        let killed = dir.path().join("eb-killed");
        write_executable(
            &killed,
            "#!/bin/sh\necho 'robot-paths (E) = /a'\nkill -9 $$\n",
        )
        .expect("fake eb");
        let error = configured_robot_paths(&killed, &output, deadline, &[]).unwrap_err();
        assert!(error.contains("exited on a signal"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn the_run_after_the_probe_gets_only_the_time_that_is_left() {
        let dir = tempfile::tempdir().expect("tempdir");
        let probe = dir.path().join("eb-probe");
        write_executable(
            &probe,
            "#!/bin/sh\nsleep 1\necho 'robot-paths       (E) = /site/one'\n",
        )
        .expect("probe");
        let run = dir.path().join("eb-run");
        write_executable(&run, "#!/bin/sh\nsleep 30\n").expect("run");
        let started = Instant::now();
        let deadline = Deadline::after(Duration::from_millis(2500));
        let paths =
            configured_robot_paths(&probe, &dir.path().join("show-config.out"), deadline, &[])
                .expect("paths");
        assert_eq!(paths, ["/site/one"]);
        let left = deadline.remaining();
        assert!(
            left < Duration::from_millis(1600),
            "{left:?} left after a 1 s probe"
        );
        let outcome =
            run_program(&run, &[], deadline.remaining(), &dir.path().join("eb.out")).expect("run");
        assert!(outcome.timed_out);
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(3300),
            "probe and run took {took:?} under a 2.5 s limit"
        );
        assert_eq!(deadline.remaining(), Duration::ZERO);
    }
}
