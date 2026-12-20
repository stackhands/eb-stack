//! What a conda-forge build script does that the easyconfig does not.
//!
//! A conda-forge recipe builds through `build.sh` (or `build.bat`) beside
//! it, or through its own `build: script:` lines. The plan reproduces the
//! build system's configure, build and install steps; anything else the
//! script does before them, such as running a helper from the recipe
//! directory, deleting Meson wrap files or editing sources with `sed -i`, is
//! lost unless a reviewer reads the script. Those steps are summarised here
//! as a judgment residual, so the plan says what still has to be ported.
//!
//! A source unpacked into `subprojects/<name>` by `target_directory` is a
//! related gap. Meson uses a populated subproject directory as it stands, so
//! a wrap file's `diff_files`, `patch_directory` or patch archive never
//! reach it, and a wrap whose `directory` differs from `<name>` points at a
//! directory nobody populated. With `--wrap-mode=nodownload` Meson will not
//! fetch the subproject either. That check needs the wrap file, so it runs
//! only when the unpacked source tree sits next to the recipe; plan time
//! downloads nothing.

use crate::foreign::ForeignRecipe;
use crate::package::{PackagePlan, Residual, ResidualSeverity, ResidualStage};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// How many steps the residual summary names before it gives a count.
const SUMMARY_STEPS: usize = 5;

/// Longest step text kept in a summary.
const STEP_WIDTH: usize = 72;

fn regex<'a>(cell: &'a OnceLock<Option<Regex>>, pattern: &str) -> Option<&'a Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

/// Raise the build-script and Meson wrap overlay residuals for a
/// conda-forge plan whose recipe is at `recipe_path`.
pub(crate) fn raise_conda_script_residuals(
    plan: &mut PackagePlan,
    recipe: &ForeignRecipe,
    recipe_path: &Path,
) {
    let recipe_dir = recipe_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Some(residual) = build_script_residual(recipe, recipe_path, recipe_dir) {
        push_unique(plan, residual);
    }
    for residual in wrap_overlay_residuals(recipe, recipe_dir) {
        push_unique(plan, residual);
    }
}

fn push_unique(plan: &mut PackagePlan, residual: Residual) {
    if plan.residuals.iter().all(|known| known.id != residual.id) {
        plan.residuals.push(residual);
    }
}

/// Which script the recipe builds with, as a label and its lines.
fn build_script(
    recipe: &ForeignRecipe,
    recipe_path: &Path,
    recipe_dir: &Path,
) -> Option<(String, Vec<String>, ScriptKind)> {
    if !recipe.build_script.is_empty() {
        if let [only] = recipe.build_script.as_slice() {
            if let Some(file) = named_script_file(only, recipe_dir) {
                let text = std::fs::read_to_string(recipe_dir.join(&file)).ok()?;
                let kind = ScriptKind::for_file(&file);
                return Some((file, text.lines().map(str::to_string).collect(), kind));
            }
        }
        let label = recipe_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("recipe")
            .to_string();
        return Some((label, recipe.build_script.clone(), ScriptKind::Shell));
    }
    for file in ["build.sh", "build.bat"] {
        if let Ok(text) = std::fs::read_to_string(recipe_dir.join(file)) {
            let kind = ScriptKind::for_file(file);
            return Some((
                file.into(),
                text.lines().map(str::to_string).collect(),
                kind,
            ));
        }
    }
    None
}

/// The recipe-directory file a one-line `script:` runs, if it names one.
fn named_script_file(line: &str, recipe_dir: &Path) -> Option<String> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    let named = regex(
        &CELL,
        r#"^(?:(?:bash|sh|call|cmd\s+/c)\s+)?["']?(?:(?:\$\{?RECIPE_DIR\}?|%RECIPE_DIR%)[/\\])?([A-Za-z0-9_.\-]+\.(?:sh|bat))["']?$"#,
    );
    let file = named
        .and_then(|re| re.captures(line.trim()))?
        .get(1)?
        .as_str()
        .to_string();
    recipe_dir.join(&file).is_file().then_some(file)
}

fn build_script_residual(
    recipe: &ForeignRecipe,
    recipe_path: &Path,
    recipe_dir: &Path,
) -> Option<Residual> {
    let (label, lines, kind) = build_script(recipe, recipe_path, recipe_dir)?;
    let steps = unreproduced_steps(&lines, kind);
    if steps.is_empty() {
        return None;
    }
    let mut named = steps
        .iter()
        .take(SUMMARY_STEPS)
        .map(|step| short(step))
        .collect::<Vec<_>>()
        .join("; ");
    if steps.len() > SUMMARY_STEPS {
        named.push_str(&format!("; and {} more", steps.len() - SUMMARY_STEPS));
    }
    Some(Residual {
        id: format!("build-script:{label}"),
        stage: ResidualStage::Normalize,
        category: "build-script".into(),
        severity: ResidualSeverity::Judgment,
        summary: format!(
            "{label} runs {} step(s) the easyconfig does not reproduce: {named}; port them as \
             patches, preconfigopts or a package config",
            steps.len()
        ),
        evidence: Some(steps.join("\n")),
        provenance: None,
    })
}

fn short(step: &str) -> String {
    if step.chars().count() <= STEP_WIDTH {
        return step.to_string();
    }
    let mut cut = step.chars().take(STEP_WIDTH - 3).collect::<String>();
    cut.push_str("...");
    cut
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptKind {
    Shell,
    Batch,
}

impl ScriptKind {
    fn for_file(file: &str) -> Self {
        if file.to_ascii_lowercase().ends_with(".bat") {
            Self::Batch
        } else {
            Self::Shell
        }
    }
}

/// The steps of a build script the easyconfig does not reproduce.
///
/// Named are helper files run from the recipe directory, removals, moves
/// and copies, `patch` and `git apply`, and in-place `sed`/`perl` edits.
/// Configure, build and install commands of a build system, environment
/// setup, shell options, comments, licence bookkeeping and blocks guarded
/// for macOS or Windows are not.
fn unreproduced_steps(lines: &[String], kind: ScriptKind) -> Vec<String> {
    let mut steps = Vec::new();
    // One frame per open `if`: whether the current branch is skipped, and
    // whether the condition named a platform (so `else` is the other one).
    let mut frames: Vec<(bool, bool)> = Vec::new();
    let mut heredoc: Option<String> = None;
    for line in logical_lines(lines) {
        let trimmed = line.trim();
        if let Some(end) = &heredoc {
            if trimmed == end.as_str() {
                heredoc = None;
            }
            continue;
        }
        if kind == ScriptKind::Shell {
            if let Some(end) = heredoc_terminator(trimmed) {
                heredoc = Some(end);
            }
        }
        let command = strip_comment(trimmed, kind);
        if command.is_empty() {
            continue;
        }
        if kind == ScriptKind::Shell {
            let word = first_word(command);
            match word {
                "if" => {
                    let platform = names_platform(command);
                    let skipped = platform && !applies_to_linux(command);
                    if command.ends_with("fi") || command.ends_with("fi;") {
                        if skipped || frames.iter().any(|frame| frame.0) {
                            continue;
                        }
                        if let Some((_, body)) = command.split_once("then") {
                            let body = body.trim().trim_end_matches(';').trim();
                            let body = body.strip_suffix("fi").unwrap_or(body);
                            classify_into(body.trim().trim_end_matches(';'), kind, &mut steps);
                        }
                        continue;
                    }
                    frames.push((skipped, platform));
                    continue;
                }
                "elif" => {
                    if let Some(frame) = frames.last_mut() {
                        let platform = names_platform(command);
                        frame.0 = platform && !applies_to_linux(command);
                        frame.1 = platform;
                    }
                    continue;
                }
                "else" => {
                    if let Some(frame) = frames.last_mut() {
                        if frame.1 {
                            frame.0 = !frame.0;
                        }
                    }
                    continue;
                }
                "fi" => {
                    frames.pop();
                    continue;
                }
                _ => {}
            }
            if frames.iter().any(|frame| frame.0) {
                continue;
            }
        }
        classify_into(command, kind, &mut steps);
    }
    steps
}

fn classify_into(command: &str, kind: ScriptKind, steps: &mut Vec<String>) {
    for part in command.split("&&") {
        let part = part
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        if part.is_empty() {
            continue;
        }
        if let Some(step) = unreproduced_step(part, kind) {
            steps.push(step);
        }
    }
}

/// Join `\` (shell) or `^` (batch) continuations into one line.
fn logical_lines(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = String::new();
    for line in lines {
        let trimmed = line.trim_end();
        if let Some(head) = trimmed
            .strip_suffix('\\')
            .or_else(|| trimmed.strip_suffix('^'))
        {
            pending.push_str(head.trim_end());
            pending.push(' ');
            continue;
        }
        pending.push_str(trimmed);
        out.push(std::mem::take(&mut pending));
    }
    if !pending.is_empty() {
        out.push(pending);
    }
    out
}

fn heredoc_terminator(line: &str) -> Option<String> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    let heredoc = regex(&CELL, r#"<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?"#);
    heredoc
        .and_then(|re| re.captures(line))
        .and_then(|caps| caps.get(1))
        .map(|word| word.as_str().to_string())
}

/// The line without a trailing comment, honouring quotes.
fn strip_comment(line: &str, kind: ScriptKind) -> &str {
    let lower = line.to_ascii_lowercase();
    if kind == ScriptKind::Batch {
        let bare = lower.trim_start_matches('@');
        if bare.starts_with("rem ") || bare == "rem" || bare.starts_with("::") {
            return "";
        }
        return line.trim_start_matches('@').trim();
    }
    let mut single = false;
    let mut double = false;
    let mut previous = ' ';
    for (index, character) in line.char_indices() {
        match character {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '#' if !single && !double && previous.is_whitespace() => {
                return line[..index].trim();
            }
            _ => {}
        }
        previous = character;
    }
    line.trim()
}

fn first_word(command: &str) -> &str {
    command
        .split(|character: char| character.is_whitespace() || character == ';')
        .next()
        .unwrap_or("")
}

fn names_platform(condition: &str) -> bool {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    regex(
        &CELL,
        r"(?i)darwin|osx|macos|\bwin(32|64)?\b|\bwindows\b|linux|uname|OSTYPE|target_platform",
    )
    .is_some_and(|re| re.is_match(condition))
}

/// Whether a platform condition holds on Linux.
fn applies_to_linux(condition: &str) -> bool {
    static NEGATED: OnceLock<Option<Regex>> = OnceLock::new();
    let lower = condition.to_ascii_lowercase();
    let negated = regex(&NEGATED, r"!=|!\s*\[|\bnot\b").is_some_and(|re| re.is_match(&lower));
    let names_linux = lower.contains("linux");
    let names_other = lower.contains("darwin")
        || lower.contains("osx")
        || lower.contains("macos")
        || lower.contains("win");
    if names_linux {
        return !negated;
    }
    if names_other {
        return negated;
    }
    true
}

/// The step text when a command is one the easyconfig does not reproduce.
fn unreproduced_step(command: &str, kind: ScriptKind) -> Option<String> {
    let collapsed = command.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = collapsed.to_ascii_lowercase();
    if lower.contains("licen") || lower.contains("thirdparty") {
        return None;
    }
    if let Some(helper) = recipe_dir_helper(&collapsed) {
        return Some(format!(
            "runs {helper} from the recipe directory ({collapsed})"
        ));
    }
    let words = strip_assignments(&collapsed);
    let lower_words = words.to_ascii_lowercase();
    let word = first_word(&lower_words);
    let report = match kind {
        ScriptKind::Shell => {
            matches!(word, "rm" | "mv" | "cp" | "ln" | "rsync" | "patch")
                || lower_words.starts_with("git apply")
                || lower_words.starts_with("git am")
                || is_in_place_edit(&lower_words)
                || (word == "find"
                    && (lower_words.contains("-delete") || lower_words.contains("-exec rm")))
        }
        ScriptKind::Batch => {
            matches!(
                word,
                "del"
                    | "erase"
                    | "rmdir"
                    | "rd"
                    | "copy"
                    | "xcopy"
                    | "robocopy"
                    | "move"
                    | "ren"
                    | "rename"
                    | "patch"
                    | "mklink"
            ) || lower_words.starts_with("git apply")
                || is_in_place_edit(&lower_words)
        }
    };
    report.then_some(collapsed)
}

/// `sed -i`, `sed --in-place` and `perl -pi` edit source files in place.
fn is_in_place_edit(command: &str) -> bool {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    regex(
        &CELL,
        r"^(?:g?sed\s+(?:-[A-Za-z]*\s+)*(?:-[A-Za-z]*i|--in-place)|perl\s+(?:-[A-Za-z]*\s+)*-[A-Za-z]*i)",
    )
    .is_some_and(|re| re.is_match(command))
}

/// Leading `NAME=value` assignments are environment for the command.
fn strip_assignments(command: &str) -> &str {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    let assignment = regex(
        &CELL,
        r#"^(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+)+"#,
    );
    match assignment.and_then(|re| re.find(command)) {
        Some(found) => &command[found.end()..],
        None => command,
    }
}

/// The file a command runs or reads from the recipe directory.
fn recipe_dir_helper(command: &str) -> Option<String> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    let helper = regex(
        &CELL,
        r"(?:\$\{RECIPE_DIR\}|\$RECIPE_DIR|%RECIPE_DIR%)[/\\]([A-Za-z0-9_.\-/\\]+)",
    );
    helper
        .and_then(|re| re.captures(command))
        .and_then(|caps| caps.get(1))
        .map(|file| file.as_str().to_string())
}

/// Meson wrap fields that never reach a subproject directory conda fills.
#[derive(Debug, Default)]
struct WrapOverlay {
    directory: Option<String>,
    diff_files: Option<String>,
    patch_directory: Option<String>,
    patch_archive: Option<String>,
}

fn read_wrap(text: &str) -> WrapOverlay {
    let mut wrap = WrapOverlay::default();
    let mut in_wrap_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_wrap_section = line.starts_with("[wrap-");
            continue;
        }
        if !in_wrap_section || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = Some(value.trim().to_string()).filter(|value| !value.is_empty());
        match key.trim() {
            "directory" => wrap.directory = value,
            "diff_files" => wrap.diff_files = value,
            "patch_directory" => wrap.patch_directory = value,
            "patch_filename" | "patch_url" => {
                wrap.patch_archive = wrap.patch_archive.take().or(value);
            }
            _ => {}
        }
    }
    wrap
}

/// An unpacked source tree beside the recipe that holds `subprojects/`.
///
/// Looked for in the recipe directory and its parent, under the package
/// name, `<name>-<version>` or `<name>-v<version>` in any case. A directory
/// holding a single top-level directory is descended into, the way a
/// release tarball unpacks.
fn local_source_tree(recipe: &ForeignRecipe, recipe_dir: &Path) -> Option<PathBuf> {
    let name = recipe.name.to_ascii_lowercase();
    let version = recipe.version.to_ascii_lowercase();
    let wanted = [
        name.clone(),
        format!("{name}-{version}"),
        format!("{name}-v{version}"),
    ];
    let mut roots = vec![recipe_dir.to_path_buf()];
    if let Some(parent) = recipe_dir.parent() {
        roots.push(parent.to_path_buf());
    }
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        let mut matches = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| crate::workspace_fs::link_stays_in_roots(path) && path.is_dir())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| wanted.contains(&name.to_ascii_lowercase()))
            })
            .collect::<Vec<_>>();
        matches.sort();
        for candidate in matches {
            if candidate.join("subprojects").is_dir() {
                return Some(candidate);
            }
            let children = std::fs::read_dir(&candidate)
                .map(|entries| {
                    entries
                        .flatten()
                        .map(|entry| entry.path())
                        .filter(|path| {
                            crate::workspace_fs::link_stays_in_roots(path) && path.is_dir()
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if let [only] = children.as_slice() {
                if only.join("subprojects").is_dir() {
                    return Some(only.clone());
                }
            }
        }
    }
    None
}

fn wrap_overlay_residuals(recipe: &ForeignRecipe, recipe_dir: &Path) -> Vec<Residual> {
    let subprojects = recipe
        .sources
        .iter()
        .filter_map(|source| source.target_directory.as_deref())
        .filter_map(|target| {
            let target = target.trim().trim_start_matches("./").trim_end_matches('/');
            let name = target.strip_prefix("subprojects/")?;
            (!name.is_empty() && !name.contains('/')).then(|| name.to_string())
        })
        .collect::<Vec<_>>();
    if subprojects.is_empty() {
        return Vec::new();
    }
    let Some(tree) = local_source_tree(recipe, recipe_dir) else {
        return Vec::new();
    };
    let mut residuals = Vec::new();
    for name in subprojects {
        let Ok(text) =
            std::fs::read_to_string(tree.join("subprojects").join(format!("{name}.wrap")))
        else {
            continue;
        };
        let wrap = read_wrap(&text);
        let mut missed = Vec::new();
        if let Some(files) = &wrap.diff_files {
            missed.push(format!("diff_files {files}"));
        }
        if let Some(directory) = &wrap.patch_directory {
            missed.push(format!("patch_directory {directory}"));
        }
        if let Some(archive) = &wrap.patch_archive {
            missed.push(format!("patch archive {archive}"));
        }
        let moved = wrap
            .directory
            .as_ref()
            .filter(|directory| directory.as_str() != name);
        if missed.is_empty() && moved.is_none() {
            continue;
        }
        let mut gaps = Vec::new();
        if !missed.is_empty() {
            gaps.push(format!("it never gets the wrap's {}", missed.join(", ")));
        }
        if let Some(directory) = moved {
            gaps.push(format!(
                "the wrap names directory {directory}, so Meson looks for \
                 subprojects/{directory} and not the unpacked one"
            ));
        }
        residuals.push(Residual {
            id: format!("meson-wrap-overlay:{name}"),
            stage: ResidualStage::Normalize,
            category: "meson-wrap".into(),
            severity: ResidualSeverity::Judgment,
            summary: format!(
                "source unpacked to subprojects/{name}: {}; Meson will not fetch it under \
                 --wrap-mode=nodownload, so carry the overlay as a patch on the easyconfig",
                gaps.join("; ")
            ),
            evidence: Some(text.trim().to_string()),
            provenance: None,
        });
    }
    residuals
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(script: &str) -> Vec<String> {
        let lines = script.lines().map(str::to_string).collect::<Vec<_>>();
        unreproduced_steps(&lines, ScriptKind::Shell)
    }

    #[test]
    fn build_system_lines_are_not_steps() {
        let found = steps(
            "set -o xtrace -o errexit\n\
             export CARGO_HOME=\"${SRC_DIR}/.cargo-home\"\n\
             mkdir -p \"${CARGO_HOME}\"\n\
             cargo-bundle-licenses --format yaml --output THIRDPARTY.yml\n\
             meson setup ${MESON_ARGS} \\\n    -Dfoo=true build\n\
             meson compile -C build\n\
             meson install -C build\n\
             cmake -S . -B build && cmake --build build && cmake --install build\n\
             make -j${CPU_COUNT} && make install\n\
             ninja -C build install\n\
             $PYTHON -m pip install . -vv --no-deps\n\
             cargo install --locked --root ${PREFIX} --path .\n",
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn helpers_removals_patches_and_edits_are_steps() {
        let found = steps(
            "python3 \"${RECIPE_DIR}/prepare.py\"\n\
             rm -f subprojects/xtb.wrap  # conda ships xtb\n\
             (cd sub && patch -p1 < fix.diff)\n\
             sed -i 's/a/b/' meson.build\n\
             sed 's/a/b/' in > out\n\
             cp extra.h include/\n",
        );
        assert_eq!(
            found,
            vec![
                "runs prepare.py from the recipe directory (python3 \"${RECIPE_DIR}/prepare.py\")",
                "rm -f subprojects/xtb.wrap",
                "patch -p1 < fix.diff",
                "sed -i 's/a/b/' meson.build",
                "cp extra.h include/",
            ]
        );
    }

    #[test]
    fn macos_blocks_and_heredocs_are_skipped() {
        let found = steps(
            "tee native.ini <<EOF\nrm -f not-a-command\nEOF\n\
             if [[ \"$(uname)\" == \"Darwin\" ]]; then\n  rm -f a.dylib\nelse\n  rm -f linux.so\nfi\n\
             if [[ $(uname) == \"Linux\" ]]; then\n  rm -f also-linux\nfi\n",
        );
        assert_eq!(found, vec!["rm -f linux.so", "rm -f also-linux"]);
    }

    #[test]
    fn wrap_overlay_fields_are_read() {
        let wrap = read_wrap(
            "[wrap-file]\ndirectory = rgi-0.1.0\nsource_url = https://x\n\
             patch_directory = rgi\ndiff_files = a.diff\n\n[provide]\ndirectory = no\n",
        );
        assert_eq!(wrap.directory.as_deref(), Some("rgi-0.1.0"));
        assert_eq!(wrap.patch_directory.as_deref(), Some("rgi"));
        assert_eq!(wrap.diff_files.as_deref(), Some("a.diff"));
    }
}
