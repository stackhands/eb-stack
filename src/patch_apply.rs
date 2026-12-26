//! Decide a bumped patch set from the new source itself.
//!
//! Without a same-version sibling in the tree, [`crate::patch_evolution`]
//! can only flag a patch whose name pins another release. When the bump has
//! downloaded the new source, the strongest evidence is the one EasyBuild
//! will produce at build time: whether `patch` accepts the file against the
//! unpacked source. Each patch is tried in recipe order, the way
//! `EasyBlock.patch_step` applies them, with EasyBuild's own command
//! (`patch -p<level> -i <file>`, plus the entry's `opts` when every option
//! is one `allowed_patch_opts` passes; another option leaves the entry
//! undecided and `patch` does not run) and the level it
//! would guess from the files the patch names:
//!
//! * the patch applies: it is carried, and applied to the scratch tree so a
//!   later patch sees what it would see at build time;
//! * the patch reverse-applies: the new release already contains it, so it is
//!   dropped from `patches` and from `checksums`;
//! * none of the files it modifies exists in the new source: the code it
//!   fixed is gone, so it is dropped;
//! * anything else stays undecided, with the hunks that failed as evidence.
//!
//! Nothing here writes a patch. A patch that needs rebasing is a residual.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::eb_parse::resolve_easyconfig_str;
use crate::package::ResidualSeverity;
use crate::package_workflow::PackageBundle;
use crate::source_fetch::SourceFetch;

/// A directory under the system temporary directory, removed on drop, that
/// holds the unpacked source while the patches are tried.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "eb-stack-patch-{}-{nanos}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the new source says about one patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceVerdict {
    /// `patch` accepts it at this level.
    Applies(u32),
    /// `patch -R` accepts it at this level: the release already has it.
    Upstream(u32),
    /// None of the files it modifies exists in the source.
    TargetsGone(Vec<String>),
    /// The patch only creates files, and the source already has every one
    /// of them: the release ships what the patch added.
    Shipped(Vec<String>),
    /// Neither direction applies, yet every change block's new lines stand
    /// in the target file and its removed lines do not: the release carries
    /// the change with different lines around it. Each entry is `path:line`.
    Moved(Vec<String>),
    /// The patch only adds `bazel_dep` pins to `MODULE.bazel` for modules
    /// the release already declares, as `(module, declared version)`.
    /// Bazel refuses a second `bazel_dep` on one module.
    PinDeclared(Vec<(String, String)>),
    /// Neither direction applies; the lines `patch` reported.
    Fails(String),
    /// The entry only copies a file into the build directory.
    CopyOnly,
}

/// One `patches` entry as EasyBuild reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PatchEntry {
    /// Resolved patch file name.
    pub name: String,
    /// `level` from a `(name, N)` tuple or a dict's `'level'`.
    pub level: Option<u32>,
    /// A dict's `'opts'`, passed to `patch` after the file once
    /// `allowed_patch_opts` accepts every option in it.
    pub opts: Option<String>,
    /// A `(name, 'subdir')` tuple or a dict with `'copy'`: not applied.
    pub copy_only: bool,
}

/// Read the `patches` entries of `text` in order, with the resolved names.
pub(crate) fn patch_entries(text: &str) -> Vec<PatchEntry> {
    let Ok(recipe) = resolve_easyconfig_str(text) else {
        return Vec::new();
    };
    let Ok(Some((start, end))) = crate::eb_emit::easyconfig_list_span(text, "patches") else {
        return Vec::new();
    };
    let body = &text[start..end];
    let spans = entry_spans(body);
    if spans.len() != recipe.patch_names.len() {
        return Vec::new();
    }
    spans
        .iter()
        .zip(&recipe.patch_names)
        .map(|((s, e), name)| parse_entry(strip_comments(&body[*s..*e]).trim(), name))
        .collect()
}

/// Entry spans of a list body without the comment lines that open them: the
/// comment trailing one entry lands at the head of the next span when the
/// list is split on commas, and belongs to the line it is on.
fn entry_spans(body: &str) -> Vec<(usize, usize)> {
    crate::index_bump::top_level_spans(body)
        .into_iter()
        .filter_map(|(start, end)| {
            let skip = crate::index_bump::leading_comment_len(&body[start..end]);
            (start + skip < end).then_some((start + skip, end))
        })
        .collect()
}

fn strip_comments(entry: &str) -> String {
    entry
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_entry(raw: &str, name: &str) -> PatchEntry {
    let mut entry = PatchEntry {
        name: name.to_string(),
        level: None,
        opts: None,
        copy_only: false,
    };
    if raw.starts_with('(') {
        let inner = raw.trim_start_matches('(').trim_end_matches(')');
        if let Some((_, second)) = inner.split_once(',') {
            let second = second.trim().trim_end_matches(',').trim();
            if let Ok(level) = second.parse::<u32>() {
                entry.level = Some(level);
            } else if second.starts_with('\'') || second.starts_with('"') {
                entry.copy_only = true;
            }
        }
    } else if raw.starts_with('{') {
        if let Some(level) = dict_value(raw, "level").and_then(|v| v.parse::<u32>().ok()) {
            entry.level = Some(level);
        }
        entry.opts = dict_value(raw, "opts").map(|v| unquote(&v));
        entry.copy_only = dict_value(raw, "copy").is_some();
    }
    entry
}

fn dict_value(raw: &str, key: &str) -> Option<String> {
    let pattern =
        regex::Regex::new(&format!(r#"['"]{key}['"]\s*:\s*('[^']*'|"[^"]*"|[^,}}]+)"#)).ok()?;
    pattern
        .captures(raw)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().trim().to_string())
}

fn unquote(value: &str) -> String {
    value.trim_matches(|c| c == '\'' || c == '"').to_string()
}

/// Files a patch creates or modifies, from its `+++` lines, as EasyBuild's
/// `det_patched_files` reads them. The flag is true when the patch creates
/// the file: the matching `---` side is `/dev/null`, or, as `diff -N`
/// writes it, the file's only hunk starts from an empty original
/// (`@@ -0,0 ...`).
pub(crate) fn patched_files(patch: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut previous_minus: Option<String> = None;
    // The entry the next hunk header belongs to, and how many hunks it had.
    let mut open: Option<(usize, usize)> = None;
    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix("--- ") {
            previous_minus = rest.split_whitespace().next().map(str::to_string);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            open = None;
            if let Some(path) = rest.split_whitespace().next() {
                if path == "/dev/null" {
                    continue;
                }
                let created = previous_minus.as_deref() == Some("/dev/null");
                if !out.iter().any(|(seen, _)| seen == path) {
                    out.push((path.to_string(), created));
                    open = Some((out.len() - 1, 0));
                }
            }
            previous_minus = None;
        } else if line.starts_with("@@ ") {
            if let Some((index, hunks)) = open.as_mut() {
                *hunks += 1;
                if *hunks == 1 && line.starts_with("@@ -0,0 ") {
                    out[*index].1 = true;
                } else if *hunks > 1 {
                    out[*index].1 = false;
                }
            }
        }
    }
    out
}

/// EasyBuild's `guess_patch_level`: the first patched file that exists in
/// `root` once its leading components are stripped decides the level.
/// An absolute path, a NUL byte and `..` are not probed. A `.` component
/// counts as one level, as it does for EasyBuild and for `patch -p`.
pub(crate) fn guess_patch_level(files: &[(String, bool)], root: &Path) -> Option<u32> {
    let Ok(base) = root.canonicalize() else {
        return None;
    };
    for (file, _) in files {
        if file.starts_with('/') || file.contains(['\\', '\0']) {
            continue;
        }
        let parts: Vec<&str> = file.split('/').filter(|part| !part.is_empty()).collect();
        if parts.contains(&"..") {
            continue;
        }
        for level in 0..parts.len() {
            let probe = base.join(parts[level..].join("/"));
            let inside = probe
                .canonicalize()
                .is_ok_and(|real| real.starts_with(&base) && real.is_file());
            if inside {
                return Some(level as u32);
            }
        }
    }
    None
}

/// The options `allowed_patch_opts` accepts, as a refusal message lists them.
const ALLOWED_PATCH_OPTS: &str = "-l, --ignore-whitespace, --binary, -E, --remove-empty-files, -R, --reverse, -N, --forward, -F<n>, --fuzz=<n>";

/// The `patch` options a recipe's `'opts'` may carry, split into arguments.
///
/// `opts` comes from a recipe file, and `patch` takes options that leave the
/// unpacked tree: `-d DIR` changes directory, `-o FILE` and `-r FILE` write
/// a named file, `-i` and `-p` replace the patch file and the level this
/// module sets. Only options that change how hunks match are passed on:
/// `-l`/`--ignore-whitespace`, `--binary`, `-E`/`--remove-empty-files`,
/// `-R`/`--reverse`, `-N`/`--forward`, and `-F<n>`/`--fuzz=<n>` with a
/// decimal `n`. The error names the first option outside that list.
pub(crate) fn allowed_patch_opts(opts: &str) -> Result<Vec<String>, String> {
    const FLAGS: &[&str] = &[
        "-l",
        "--ignore-whitespace",
        "--binary",
        "-E",
        "--remove-empty-files",
        "-R",
        "--reverse",
        "-N",
        "--forward",
    ];
    let is_number = |text: &str| {
        !text.is_empty() && text.len() <= 4 && text.bytes().all(|b| b.is_ascii_digit())
    };
    let mut out = Vec::new();
    for token in opts.split_whitespace() {
        let fuzz = token
            .strip_prefix("--fuzz=")
            .or_else(|| token.strip_prefix("-F"));
        if FLAGS.contains(&token) || fuzz.is_some_and(is_number) {
            out.push(token.to_string());
        } else {
            return Err(token.to_string());
        }
    }
    Ok(out)
}

fn run_patch(
    root: &Path,
    patch: &Path,
    level: u32,
    extra: &[&str],
    opts: &[String],
) -> (bool, String) {
    let mut command = Command::new("patch");
    command
        .current_dir(root)
        .args(extra)
        .arg("--reject-file=-")
        .arg(format!("-p{level}"))
        .arg("-i")
        .arg(patch);
    command.args(opts);
    match command.output() {
        Ok(output) => (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr),
        ),
        Err(error) => (false, format!("patch could not run: {error}")),
    }
}

/// The lines of `patch` output that say why it refused.
fn failure_lines(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .filter(|line| {
            line.contains("FAILED")
                || line.contains("No file to patch")
                || line.contains("can't find file")
                || line.contains("Reversed (or previously applied)")
                || line.contains("could not run")
                || line.contains("would create the file")
                || line.contains("which already exists")
                || line.starts_with("checking file")
        })
        .collect();
    let mut kept: Vec<&str> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        // A `checking file` line is kept only when the next line is its failure.
        if line.starts_with("checking file") {
            if lines
                .get(index + 1)
                .is_some_and(|next| !next.starts_with("checking file"))
            {
                kept.push(line);
            }
        } else {
            kept.push(line);
        }
    }
    kept.truncate(6);
    kept.join("; ")
}

/// Judge one patch against the scratch tree, applying it when it applies.
pub(crate) fn judge(entry: &PatchEntry, patch_path: &Path, root: &Path) -> SourceVerdict {
    if entry.copy_only {
        return SourceVerdict::CopyOnly;
    }
    let text = match std::fs::read(patch_path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => return SourceVerdict::Fails(format!("patch file unreadable: {error}")),
    };
    let files = patched_files(&text);
    let level = entry.level.or_else(|| guess_patch_level(&files, root));
    let Some(level) = level else {
        let modified: Vec<String> = files
            .iter()
            .filter(|(_, created)| !created)
            .map(|(file, _)| file.clone())
            .collect();
        if !modified.is_empty() && modified.len() == files.len() {
            return SourceVerdict::TargetsGone(modified);
        }
        return SourceVerdict::Fails("no file the patch names exists at any strip level".into());
    };
    let opts = match allowed_patch_opts(entry.opts.as_deref().unwrap_or("")) {
        Ok(opts) => opts,
        Err(option) => {
            let name = &entry.name;
            return SourceVerdict::Fails(format!(
                "the recipe entry for {name} sets 'opts' with {option:?}, which is not passed to patch; allowed: {ALLOWED_PATCH_OPTS}"
            ));
        }
    };
    let opts = opts.as_slice();
    if let Err(error) = patch_paths_stay_inside(&text, level, root) {
        return SourceVerdict::Fails(error);
    }
    let (forward, forward_output) = run_patch(
        root,
        patch_path,
        level,
        &["--dry-run", "-N", "-f", "-s"],
        opts,
    );
    if forward {
        let (applied, output) = run_patch(root, patch_path, level, &["-N", "-f", "-s"], opts);
        if !applied {
            return SourceVerdict::Fails(failure_lines(&output));
        }
        return SourceVerdict::Applies(level);
    }
    let (reverse, _) = run_patch(
        root,
        patch_path,
        level,
        &["--dry-run", "-R", "-f", "-s"],
        opts,
    );
    if reverse {
        return SourceVerdict::Upstream(level);
    }
    if let Some(shipped) = created_files_shipped(&files, level, root) {
        return SourceVerdict::Shipped(shipped);
    }
    let parsed = parse_unified(&text);
    if let Some(pins) = pins_declared(&parsed, level, root) {
        return SourceVerdict::PinDeclared(pins);
    }
    if let Some(locations) = changes_present(&parsed, level, root) {
        return SourceVerdict::Moved(locations);
    }
    let (_, verbose) = run_patch(root, patch_path, level, &["--dry-run", "-N", "-f"], opts);
    let reason = failure_lines(&verbose);
    let reason = if reason.is_empty() {
        failure_lines(&forward_output)
    } else {
        reason
    };
    SourceVerdict::Fails(if reason.is_empty() {
        format!("patch -p{level} exited non-zero without naming a hunk")
    } else {
        reason
    })
}

/// Strip `level` leading slashes the way GNU `patch -p` does.
///
/// `-p0` keeps a leading `/`. Counting starts at the first slash and does
/// not drop an empty component first, so an absolute path stays absolute
/// until a strip level removes that slash.
fn gnu_patch_strip(path: &str, level: u32) -> String {
    if level == 0 {
        return path.to_string();
    }
    let bytes = path.as_bytes();
    let mut slashes = 0u32;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'/' {
            slashes += 1;
            while index < bytes.len() && bytes[index] == b'/' {
                index += 1;
            }
            if slashes == level {
                return path[index..].to_string();
            }
        } else {
            index += 1;
        }
    }
    String::new()
}

/// Every `---` / `+++` path, after `-p level`, stays inside `root`.
///
/// A target that is absolute, contains `..`, a backslash, or a symlink
/// component is refused before `patch` runs.
fn patch_paths_stay_inside(patch: &str, level: u32, root: &Path) -> Result<(), String> {
    for line in patch.lines() {
        let Some(rest) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("+++ "))
        else {
            continue;
        };
        let Some(path) = rest.split_whitespace().next() else {
            continue;
        };
        if path == "/dev/null" {
            continue;
        }
        if path.contains('\\') || path.contains('\0') {
            return Err(format!(
                "patch target {path} escapes the scratch tree at -p{level}"
            ));
        }
        let stripped = gnu_patch_strip(path, level);
        if stripped.is_empty()
            || Path::new(&stripped).is_absolute()
            || stripped
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(format!(
                "patch target {path} escapes the scratch tree at -p{level}"
            ));
        }
        check_no_symlink_ancestors(root, Path::new(&stripped))
            .map_err(|_| format!("patch target {path} escapes the scratch tree at -p{level}"))?;
    }
    Ok(())
}

/// `path` with its first `level` components removed, as `patch -p` reads it.
fn strip_level(path: &str, level: u32) -> Option<String> {
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let level = level as usize;
    (parts.len() > level).then(|| parts[level..].join("/"))
}

/// The files a creation-only patch adds, when the source already has every
/// one of them. `None` when the patch modifies an existing file as well,
/// since then the source having the new files says nothing about the rest.
fn created_files_shipped(files: &[(String, bool)], level: u32, root: &Path) -> Option<Vec<String>> {
    if files.is_empty() || !files.iter().all(|(_, created)| *created) {
        return None;
    }
    let mut shipped = Vec::new();
    for (file, _) in files {
        let relative = strip_level(file, level)?;
        if !root.join(&relative).is_file() {
            return None;
        }
        shipped.push(relative);
    }
    Some(shipped)
}

/// One run of `-` and `+` lines in a hunk, between context lines.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ChangeBlock {
    removed: Vec<String>,
    added: Vec<String>,
}

/// The change blocks of one file in a unified diff.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct FileChanges {
    /// The `+++` path as written.
    path: String,
    blocks: Vec<ChangeBlock>,
}

/// Read a unified diff into per-file change blocks. Headers, `diff` lines
/// and prose around the hunks are skipped.
fn parse_unified(patch: &str) -> Vec<FileChanges> {
    let mut files: Vec<FileChanges> = Vec::new();
    let mut in_hunk = false;
    let mut current: Option<ChangeBlock> = None;
    let flush = |files: &mut Vec<FileChanges>, current: &mut Option<ChangeBlock>| {
        if let (Some(block), Some(file)) = (current.take(), files.last_mut()) {
            if !block.removed.is_empty() || !block.added.is_empty() {
                file.blocks.push(block);
            }
        }
    };
    let mut lines = patch.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with("--- ") && lines.peek().is_some_and(|next| next.starts_with("+++ ")) {
            flush(&mut files, &mut current);
            let plus = lines.next().unwrap_or_default();
            let path = plus[4..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            files.push(FileChanges {
                path,
                blocks: Vec::new(),
            });
            in_hunk = false;
            continue;
        }
        if line.starts_with("@@") {
            flush(&mut files, &mut current);
            in_hunk = true;
            continue;
        }
        if !in_hunk {
            continue;
        }
        if let Some(rest) = line.strip_prefix('-') {
            current
                .get_or_insert_with(ChangeBlock::default)
                .removed
                .push(rest.to_string());
        } else if let Some(rest) = line.strip_prefix('+') {
            current
                .get_or_insert_with(ChangeBlock::default)
                .added
                .push(rest.to_string());
        } else if line.starts_with(' ') || line.is_empty() {
            flush(&mut files, &mut current);
        } else if line.starts_with('\\') {
            continue;
        } else {
            flush(&mut files, &mut current);
            in_hunk = false;
        }
    }
    flush(&mut files, &mut current);
    files
}

/// First line (1-based) at which `needle` stands as consecutive lines of
/// `haystack`, comparing without trailing whitespace.
fn find_block(haystack: &[&str], needle: &[String]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    (0..=haystack.len() - needle.len())
        .find(|start| {
            needle
                .iter()
                .zip(&haystack[*start..])
                .all(|(want, have)| want.trim_end() == have.trim_end())
        })
        .map(|start| start + 1)
}

/// A line that identifies its place: more than punctuation and a keyword.
fn distinctive(line: &str) -> bool {
    line.trim().chars().filter(|c| c.is_alphanumeric()).count() >= 6
}

/// Where the source already carries every change block of the patch: the
/// new lines stand together in the target file and the removed lines do not.
/// A block that only removes lines, or adds nothing distinctive, cannot be
/// located this way, so it leaves the patch undecided.
fn changes_present(files: &[FileChanges], level: u32, root: &Path) -> Option<Vec<String>> {
    if files.is_empty() {
        return None;
    }
    let mut locations = Vec::new();
    for file in files {
        if file.blocks.is_empty() {
            return None;
        }
        let relative = strip_level(&file.path, level)?;
        let text = std::fs::read_to_string(root.join(&relative)).ok()?;
        let lines: Vec<&str> = text.lines().collect();
        for block in &file.blocks {
            if !block.added.iter().any(|line| distinctive(line)) {
                return None;
            }
            let at = find_block(&lines, &block.added)?;
            if find_block(&lines, &block.removed).is_some() {
                return None;
            }
            locations.push(format!("{relative}:{at}"));
        }
    }
    Some(locations)
}

/// `bazel_dep(name = "X", version = "V")` declarations in a MODULE.bazel text.
fn bazel_deps(text: &str) -> Vec<(String, String)> {
    let Ok(dep) = regex::Regex::new(
        r#"(?s)bazel_dep\(\s*name\s*=\s*"([^"]+)"\s*,\s*version\s*=\s*"([^"]*)""#,
    ) else {
        return Vec::new();
    };
    dep.captures_iter(text)
        .map(|caps| (caps[1].to_string(), caps[2].to_string()))
        .collect()
}

/// Strip `#` comments from Starlark lines that hold no string with a `#`.
fn starlark_code(line: &str) -> &str {
    match line.find('#') {
        Some(at) if !line[..at].contains('"') => &line[..at],
        _ => line,
    }
}

/// The modules a patch pins in `MODULE.bazel` when that is all it does and
/// the release declares every one of them itself. Each pin is answered with
/// the version the release declares.
fn pins_declared(files: &[FileChanges], level: u32, root: &Path) -> Option<Vec<(String, String)>> {
    let [file] = files else {
        return None;
    };
    let relative = strip_level(&file.path, level)?;
    if relative != "MODULE.bazel" || file.blocks.is_empty() {
        return None;
    }
    let mut added = String::new();
    for block in &file.blocks {
        if !block.removed.is_empty() {
            return None;
        }
        for line in &block.added {
            added.push_str(starlark_code(line));
            added.push('\n');
        }
    }
    let call = regex::Regex::new(
        r#"(?s)(bazel_dep|single_version_override)\(\s*(?:name|module_name)\s*=\s*"([^"]+)"[^()]*\)"#,
    )
    .ok()?;
    let mut modules: Vec<String> = Vec::new();
    for caps in call.captures_iter(&added) {
        let module = caps[2].to_string();
        if !modules.contains(&module) {
            modules.push(module);
        }
    }
    if modules.is_empty() || !call.replace_all(&added, "").trim().is_empty() {
        return None;
    }
    let release = std::fs::read_to_string(root.join(&relative)).ok()?;
    let declared = bazel_deps(&release);
    modules
        .into_iter()
        .map(|module| {
            declared
                .iter()
                .find(|(name, _)| *name == module)
                .map(|(name, version)| (name.clone(), version.clone()))
        })
        .collect()
}

/// Validate that an archive member path stays strictly inside the target tree.
fn check_archive_member_path(member: &str) -> Result<(), String> {
    let trimmed = member.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(format!(
            "archive member {trimmed:?} escapes extraction root"
        ));
    }
    if trimmed.starts_with('/') {
        return Err(format!("archive member {trimmed:?} is absolute"));
    }
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(format!(
                    "archive member {trimmed:?} escapes extraction root"
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Normalize a relative path lexically without hitting the filesystem,
/// returning `Err` if any `..` component would escape above the root.
fn normalize_relative_within_root(base: &Path, target: &Path) -> Result<PathBuf, String> {
    if target.is_absolute() {
        return Err(format!(
            "archive link target {} is absolute",
            target.display()
        ));
    }
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in base.components().chain(target.components()) {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => parts.push(name.to_os_string()),
            std::path::Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(format!(
                        "archive link target {} escapes extraction root",
                        target.display()
                    ));
                }
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(format!(
                    "archive link target {} escapes extraction root",
                    target.display()
                ));
            }
        }
    }
    let mut out = PathBuf::new();
    for part in parts {
        out.push(part);
    }
    Ok(out)
}

/// Verify no ancestor directory component of `rel` inside `root` is a symlink.
/// Prevents Tar-Slip symlink-then-write traversal before creating any file.
fn check_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<(), String> {
    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(name) = comp {
            cursor.push(name);
            if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "archive member {} traverses symlink component {}",
                        rel.display(),
                        cursor.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Walk `target` from `parent_rel`, following symlinks already extracted under `root`.
///
/// A missing final component is fine. A `..` that leaves `root`, an absolute
/// link, or a hop through a symlink that leaves `root` is not. `canonicalize`
/// is not used: it fails open when the final path does not exist yet.
fn resolve_extracted_link(root: &Path, parent_rel: &Path, target: &Path) -> Result<(), String> {
    if target.is_absolute() {
        return Err("absolute".into());
    }
    enum Step {
        Up,
        Name(std::ffi::OsString),
    }
    let mut stack: Vec<std::ffi::OsString> = parent_rel
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();
    let mut pending = Vec::new();
    for component in target.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => pending.push(Step::Up),
            std::path::Component::Normal(name) => pending.push(Step::Name(name.to_os_string())),
            _ => return Err("absolute".into()),
        }
    }
    let mut hops = 0u32;
    while !pending.is_empty() {
        let step = pending.remove(0);
        match step {
            Step::Up => {
                if stack.pop().is_none() {
                    return Err("escapes".into());
                }
            }
            Step::Name(name) => {
                let mut cursor = root.to_path_buf();
                for part in &stack {
                    cursor.push(part);
                }
                cursor.push(&name);
                let followed = std::fs::symlink_metadata(&cursor)
                    .ok()
                    .is_some_and(|meta| meta.file_type().is_symlink());
                if followed {
                    hops += 1;
                    if hops > 40 {
                        return Err("escapes".into());
                    }
                    let link = std::fs::read_link(&cursor).map_err(|error| error.to_string())?;
                    if link.is_absolute() {
                        return Err("absolute".into());
                    }
                    let mut next = Vec::new();
                    for component in link.components() {
                        match component {
                            std::path::Component::CurDir => {}
                            std::path::Component::ParentDir => next.push(Step::Up),
                            std::path::Component::Normal(part) => {
                                next.push(Step::Name(part.to_os_string()))
                            }
                            _ => return Err("absolute".into()),
                        }
                    }
                    next.append(&mut pending);
                    pending = next;
                } else {
                    stack.push(name);
                }
            }
        }
    }
    Ok(())
}

/// Verify no symlink extracted under `root` resolves outside `root`,
/// including dangling relative symlinks and links that hop through another link.
fn check_no_escaping_symlinks(root: &Path, dir: &Path) -> Result<(), String> {
    for entry in std::fs::read_dir(dir)
        .map_err(|error| format!("read unpacked dir {}: {error}", dir.display()))?
    {
        let entry = entry.map_err(|error| format!("read unpacked entry: {error}"))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|error| format!("stat {}: {error}", path.display()))?;
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .map_err(|error| format!("readlink {}: {error}", path.display()))?;
            if target.is_absolute() {
                return Err(format!(
                    "archive symlink {} points to absolute path {}",
                    path.display(),
                    target.display()
                ));
            }
            let rel_parent = path
                .parent()
                .and_then(|parent| parent.strip_prefix(root).ok())
                .unwrap_or_else(|| Path::new(""));
            normalize_relative_within_root(rel_parent, &target).map_err(|_| {
                format!("archive symlink {} escapes extraction root", path.display())
            })?;
            resolve_extracted_link(root, rel_parent, &target).map_err(|_| {
                format!("archive symlink {} escapes extraction root", path.display())
            })?;
        } else if meta.file_type().is_dir() {
            check_no_escaping_symlinks(root, &path)?;
        }
    }
    Ok(())
}

/// Safely extract a tar stream in-process, validating every member path,
/// symlink target (including dangling relative symlinks), hardlink target,
/// and ancestor component BEFORE creating any file or link on disk.
fn extract_tar_safe<R: std::io::Read>(reader: R, tree: &Path) -> Result<(), String> {
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|error| format!("read tar entries: {error}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|error| format!("read tar entry: {error}"))?;
        let rel = entry
            .path()
            .map_err(|error| format!("read tar member path: {error}"))?
            .into_owned();
        let rel_str = rel.to_string_lossy();
        check_archive_member_path(&rel_str)?;
        // Strip leading `./` components into a clean relative path.
        let clean_rel = normalize_relative_within_root(Path::new(""), &rel)?;
        if clean_rel.as_os_str().is_empty() {
            continue;
        }
        let parent_rel = clean_rel.parent().unwrap_or_else(|| Path::new(""));
        check_no_symlink_ancestors(tree, parent_rel)?;
        let dest = tree.join(&clean_rel);
        let entry_type = entry.header().entry_type();
        match entry_type {
            tar::EntryType::Directory => {
                check_no_symlink_ancestors(tree, &clean_rel)?;
                std::fs::create_dir_all(&dest)
                    .map_err(|error| format!("create dir {}: {error}", dest.display()))?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                check_no_symlink_ancestors(tree, &clean_rel)?;
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("create dir {}: {error}", parent.display()))?;
                }
                let mut out = std::fs::File::create(&dest)
                    .map_err(|error| format!("create file {}: {error}", dest.display()))?;
                std::io::copy(&mut entry, &mut out)
                    .map_err(|error| format!("write file {}: {error}", dest.display()))?;
                #[cfg(unix)]
                if let Ok(mode) = entry.header().mode() {
                    use std::os::unix::fs::PermissionsExt;
                    // Keep user read/write so patch(1) can edit unpacked files, mask setuid/setgid/sticky.
                    let safe_mode = (mode & 0o0777) | 0o0600;
                    let _ =
                        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(safe_mode));
                }
            }
            tar::EntryType::Symlink => {
                let target = entry
                    .link_name()
                    .map_err(|error| format!("read symlink target: {error}"))?
                    .ok_or_else(|| format!("symlink {} missing target", clean_rel.display()))?;
                normalize_relative_within_root(parent_rel, &target).map_err(|_| {
                    format!(
                        "archive symlink {} escapes extraction root",
                        clean_rel.display()
                    )
                })?;
                resolve_extracted_link(tree, parent_rel, &target).map_err(|_| {
                    format!(
                        "archive symlink {} escapes extraction root",
                        clean_rel.display()
                    )
                })?;
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("create dir {}: {error}", parent.display()))?;
                }
                if std::fs::symlink_metadata(&dest).is_ok() {
                    let _ = std::fs::remove_file(&dest);
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &dest)
                    .map_err(|error| format!("create symlink {}: {error}", dest.display()))?;
            }
            tar::EntryType::Link => {
                let target = entry
                    .link_name()
                    .map_err(|error| format!("read hardlink target: {error}"))?
                    .ok_or_else(|| format!("hardlink {} missing target", clean_rel.display()))?;
                let target_str = target.to_string_lossy();
                check_archive_member_path(&target_str)?;
                let clean_target = normalize_relative_within_root(Path::new(""), &target)?;
                check_no_symlink_ancestors(tree, &clean_target)?;
                resolve_extracted_link(tree, Path::new(""), &clean_target).map_err(|_| {
                    format!(
                        "archive hardlink {} escapes extraction root",
                        clean_rel.display()
                    )
                })?;
                let target_path = tree.join(&clean_target);
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|error| format!("create dir {}: {error}", parent.display()))?;
                }
                if std::fs::symlink_metadata(&dest).is_ok() {
                    let _ = std::fs::remove_file(&dest);
                }
                std::fs::hard_link(&target_path, &dest)
                    .map_err(|error| format!("create hardlink {}: {error}", dest.display()))?;
            }
            tar::EntryType::XHeader
            | tar::EntryType::XGlobalHeader
            | tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink => {}
            other => {
                return Err(format!(
                    "archive member {} has unsupported entry type {:?}",
                    clean_rel.display(),
                    other
                ));
            }
        }
    }
    Ok(())
}

/// Decompress with an external tool and extract the tar stream in-process.
///
/// `tar -xf` creates a symlink and then extracts the next member through it.
/// The decompressor only inflates bytes; [`extract_tar_safe`] is what creates files.
fn extract_decompressed_tar(filename: &str, bytes: &[u8], tree: &Path) -> Result<(), String> {
    let (program, flag) = if filename.ends_with(".tar.bz2") || filename.ends_with(".tbz2") {
        ("bzip2", "-dc")
    } else if filename.ends_with(".tar.xz") || filename.ends_with(".txz") {
        ("xz", "-dc")
    } else if filename.ends_with(".tar.zst") || filename.ends_with(".tzst") {
        ("zstd", "-dc")
    } else {
        return Err(format!("unsupported archive {filename}"));
    };
    let mut child = Command::new(program)
        .arg(flag)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("decompress {filename}: {error}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| format!("decompress {filename}: no stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("decompress {filename}: no stdout"))?;
    let payload = bytes.to_vec();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(&payload);
    });
    let extracted = extract_tar_safe(stdout, tree);
    let _ = writer.join();
    let status = child
        .wait()
        .map_err(|error| format!("decompress {filename}: {error}"))?;
    extracted?;
    if !status.success() {
        return Err(format!("decompress {filename}: {program} exited {status}"));
    }
    Ok(())
}

fn zip_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

fn zip_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
        *bytes.get(at + 2)?,
        *bytes.get(at + 3)?,
    ]))
}

/// Refuse a zip whose central directory names a symlink, a hard link, or a path
/// `unzip` would treat as outside the tree. Checked before `unzip` runs.
fn zip_members_safe(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 22 {
        return Err("zip archive is truncated".into());
    }
    let start = bytes.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    let mut index = bytes.len() - 22;
    loop {
        if bytes.get(index..index + 4) == Some(&[0x50, 0x4b, 0x05, 0x06]) {
            eocd = Some(index);
            break;
        }
        if index == start {
            break;
        }
        index -= 1;
    }
    let eocd = eocd.ok_or_else(|| "zip archive has no central directory".to_string())?;
    let entries =
        zip_u16(bytes, eocd + 10).ok_or_else(|| "zip archive is truncated".to_string())?;
    let offset = zip_u32(bytes, eocd + 16).ok_or_else(|| "zip archive is truncated".to_string())?;
    if offset == u32::MAX {
        return Err("zip64 archive is not extracted".into());
    }
    let mut cursor = offset as usize;
    for _ in 0..entries {
        if bytes.get(cursor..cursor + 4) != Some(&[0x50, 0x4b, 0x01, 0x02]) {
            return Err("zip central directory is truncated".into());
        }
        let made_by =
            zip_u16(bytes, cursor + 4).ok_or_else(|| "zip archive is truncated".to_string())?;
        let name_len = zip_u16(bytes, cursor + 28)
            .ok_or_else(|| "zip archive is truncated".to_string())? as usize;
        let extra_len = zip_u16(bytes, cursor + 30)
            .ok_or_else(|| "zip archive is truncated".to_string())?
            as usize;
        let comment_len = zip_u16(bytes, cursor + 32)
            .ok_or_else(|| "zip archive is truncated".to_string())?
            as usize;
        let external =
            zip_u32(bytes, cursor + 38).ok_or_else(|| "zip archive is truncated".to_string())?;
        let name_at = cursor + 46;
        let name_bytes = bytes
            .get(name_at..name_at + name_len)
            .ok_or_else(|| "zip archive is truncated".to_string())?;
        let name = String::from_utf8_lossy(name_bytes);
        check_archive_member_path(&name)?;
        let unix = (made_by >> 8) == 3;
        if unix {
            let mode = (external >> 16) & 0o170000;
            if mode == 0o120000 {
                return Err(format!(
                    "archive member {name} is a symlink and is not extracted"
                ));
            }
        }
        cursor = name_at + name_len + extra_len + comment_len;
    }
    Ok(())
}

/// Unpack `bytes` saved as `filename` under `into`, and return the
/// directory EasyBuild would patch: the single top-level directory when the
/// archive has one, else `into` itself.
pub(crate) fn unpack(filename: &str, bytes: &[u8], into: &Path) -> Result<PathBuf, String> {
    let safe_name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.starts_with('-'))
        .ok_or_else(|| format!("unsafe archive filename {filename:?}"))?;
    let tree = into.join("tree");
    std::fs::create_dir_all(&tree).map_err(|error| format!("scratch tree: {error}"))?;
    let lower = safe_name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(bytes));
        extract_tar_safe(gz, &tree)?;
    } else if lower.ends_with(".tar") {
        extract_tar_safe(std::io::Cursor::new(bytes), &tree)?;
    } else if lower.ends_with(".zip") {
        zip_members_safe(bytes)?;
        let archive = into.join(".archive").join(safe_name);
        std::fs::create_dir_all(archive.parent().unwrap_or(into))
            .map_err(|error| format!("scratch directory: {error}"))?;
        std::fs::write(&archive, bytes).map_err(|error| format!("write archive: {error}"))?;
        let listing = Command::new("unzip")
            .arg("-Z1")
            .arg("--")
            .arg(&archive)
            .output()
            .map_err(|error| format!("inspect {safe_name}: {error}"))?;
        if !listing.status.success() {
            return Err(format!(
                "inspect {safe_name}: {}",
                String::from_utf8_lossy(&listing.stderr).trim()
            ));
        }
        for line in String::from_utf8_lossy(&listing.stdout).lines() {
            check_archive_member_path(line)?;
        }
        let output = Command::new("unzip")
            .arg("-q")
            .arg("--")
            .arg(&archive)
            .arg("-d")
            .arg(&tree)
            .output()
            .map_err(|error| format!("unpack {safe_name}: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "unpack {safe_name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    } else if lower.ends_with(".tar.xz")
        || lower.ends_with(".txz")
        || lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
        || lower.ends_with(".tar.zst")
        || lower.ends_with(".tzst")
    {
        extract_decompressed_tar(safe_name, bytes, &tree)?;
    } else {
        return Err(format!("unsupported archive {safe_name}"));
    }
    check_no_escaping_symlinks(&tree, &tree)?;
    let entries: Vec<PathBuf> = std::fs::read_dir(&tree)
        .map_err(|error| format!("read unpacked tree: {error}"))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    if entries.len() == 1 && entries[0].is_dir() {
        return Ok(entries[0].clone());
    }
    Ok(tree)
}

/// Summary prefix [`crate::package_workflow`] writes for a patch decided
/// without a sibling, which is the set this module may revisit.
fn residual_prefixes(name: &str) -> [String; 2] {
    [
        format!("undecided {name}: no "),
        format!("carry {name}: no "),
    ]
}

/// What the operator brings to a bump's patch decisions besides the source.
#[derive(Debug, Clone, Default)]
pub(crate) struct PatchInputs {
    /// Directories searched, in order, for a patch rebased on the new
    /// release: the source recipe's own directory, then
    /// `<letter>/<Name>` under each easyconfigs root.
    pub rebased_dirs: Vec<PathBuf>,
    /// Patches the operator drops, by file name, with the reason recorded
    /// in the plan.
    pub drops: Vec<(String, String)>,
}

impl PatchInputs {
    fn drop_reason(&self, name: &str) -> Option<&str> {
        self.drops
            .iter()
            .find(|(drop, _)| drop == name)
            .map(|(_, reason)| reason.as_str())
    }
}

/// The names a patch rebased on `new_version` would carry: EasyBuild's
/// `<Name>-<version>_<description>.patch`, and the old file's own spelling
/// with the version replaced. Empty when the old name holds no version
/// followed by a description.
pub(crate) fn rebased_names(old: &str, name: &str, new_version: &str) -> Vec<String> {
    let Ok(shape) = regex::Regex::new(
        r"^(?P<head>.+?[-_])(?P<version>\d[0-9A-Za-z.+]*?)(?P<sep>[-_])(?P<desc>[A-Za-z].*)\.patch$",
    ) else {
        return Vec::new();
    };
    let Some(caps) = shape.captures(old) else {
        return Vec::new();
    };
    let desc = &caps["desc"];
    let mut names = vec![format!("{name}-{new_version}_{desc}.patch")];
    let own = format!("{}{new_version}{}{desc}.patch", &caps["head"], &caps["sep"]);
    if !names.contains(&own) {
        names.push(own);
    }
    names.retain(|candidate| candidate != old);
    names
}

/// The first rebased file for `old` in `dirs`.
fn find_rebased(old: &str, name: &str, new_version: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    let names = rebased_names(old, name, new_version);
    dirs.iter()
        .flat_map(|dir| names.iter().map(move |candidate| dir.join(candidate)))
        .find(|path| path.is_file())
}

/// Revisit every patch the tree could not decide against the downloaded
/// source, rewrite the recipe for the ones the source drops, and replace
/// their decision records. A patch the source leaves undecided is replaced
/// by a rebased file found through `inputs` when that file applies. An
/// operator drop in `inputs` wins over the source and is recorded with its
/// reason; the names it consumed are pushed to `used_drops`. Returns the
/// names still undecided.
pub(crate) fn decide_from_source(
    bundle: &mut PackageBundle,
    new_version: &str,
    fetched: &[SourceFetch],
    inputs: &PatchInputs,
    used_drops: &mut Vec<String>,
) -> Vec<String> {
    let Some(easyconfig) = bundle.easyconfigs.first() else {
        return Vec::new();
    };
    let entries = patch_entries(&easyconfig.text);
    let package = bundle.plan.package.name.clone();
    let open: Vec<&PatchEntry> = entries
        .iter()
        .filter(|entry| {
            let prefixes = residual_prefixes(&entry.name);
            bundle.plan.residuals.iter().any(|residual| {
                residual.category == "patch-decision"
                    && prefixes.iter().any(|prefix| {
                        residual.summary.starts_with(prefix)
                            && residual.summary[prefix.len()..]
                                .starts_with(&format!("{new_version} sibling"))
                    })
            })
        })
        .collect();
    let operator = entries
        .iter()
        .any(|entry| inputs.drop_reason(&entry.name).is_some());
    if open.is_empty() && !operator {
        return undecided_names(bundle);
    }
    let Some(source) = fetched.first() else {
        return undecided_names(bundle);
    };
    let Some(bytes) = source.bytes.as_deref() else {
        return undecided_names(bundle);
    };
    let Ok(scratch) = Scratch::new() else {
        return undecided_names(bundle);
    };
    let root = match unpack(&source.filename, bytes, scratch.path()) {
        Ok(root) => root,
        Err(_) => return undecided_names(bundle),
    };
    let label = format!("{} source", source.filename);
    let mut dropped = Vec::new();
    let mut replaced: Vec<(String, String, String, PathBuf)> = Vec::new();
    let mut judged = 0usize;
    for entry in &entries {
        let is_open = open.iter().any(|candidate| candidate.name == entry.name);
        let path = bundle
            .plan
            .build
            .patches
            .iter()
            .find(|patch| patch.filename == entry.name)
            .and_then(|patch| {
                patch
                    .resolved_source
                    .clone()
                    .or_else(|| patch.source.as_ref().map(PathBuf::from))
            });
        let Some(path) = path else {
            continue;
        };
        let verdict = judge(entry, &path, &root);
        let (mut decision, mut evidence, mut severity) = verdict_record(&verdict, &label);
        if let Some(reason) = inputs.drop_reason(&entry.name) {
            used_drops.push(entry.name.clone());
            decision = "drop";
            evidence = format!("{reason} (operator decision; the source alone: {evidence})");
            severity = ResidualSeverity::Mechanical;
        } else if !is_open {
            continue;
        } else if matches!(verdict, SourceVerdict::Fails(_)) {
            if let Some(rebased) =
                find_rebased(&entry.name, &package, new_version, &inputs.rebased_dirs)
            {
                let rebased_name = rebased
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                match judge(entry, &rebased, &root) {
                    SourceVerdict::Applies(level) => {
                        if let Ok(bytes) = std::fs::read(&rebased) {
                            let digest = crate::package_workflow::sha256_hex(&bytes);
                            let failed = evidence
                                .split_once("does not reverse-apply: ")
                                .map(|(_, lines)| lines.to_string())
                                .unwrap_or_else(|| evidence.clone());
                            replaced.push((
                                entry.name.clone(),
                                rebased_name.clone(),
                                digest,
                                rebased.clone(),
                            ));
                            decision = "replace";
                            evidence = format!(
                                "with {rebased_name}, which applies to the {label} at -p{level} \
                                 (the old patch: {failed})"
                            );
                            severity = ResidualSeverity::Mechanical;
                        }
                    }
                    other => {
                        let (_, rebased_evidence, _) = verdict_record(&other, &label);
                        evidence = format!(
                            "{evidence}; the rebased {rebased_name} does not settle it either: \
                             {rebased_evidence}"
                        );
                    }
                }
            }
        }
        if is_open {
            judged += 1;
        }
        if decision == "drop" {
            dropped.push(entry.name.clone());
        }
        let prefixes = residual_prefixes(&entry.name);
        let summary = format!("{decision} {}: {evidence}", entry.name);
        let named = format!("{}: ", entry.name);
        let existing = bundle.plan.residuals.iter_mut().find(|residual| {
            residual.category == "patch-decision"
                && (prefixes
                    .iter()
                    .any(|prefix| residual.summary.starts_with(prefix))
                    || residual
                        .summary
                        .split_once(' ')
                        .is_some_and(|(_, rest)| rest.starts_with(&named)))
        });
        match existing {
            Some(residual) => {
                residual.summary = summary;
                residual.severity = severity;
            }
            None => bundle.plan.residuals.push(crate::package::Residual {
                id: format!("patch-decision:operator:{}", entry.name),
                stage: crate::package::ResidualStage::Emit,
                category: "patch-decision".into(),
                severity,
                summary,
                evidence: None,
                provenance: None,
            }),
        }
    }
    for (old, new, digest, path) in &replaced {
        if let Some(easyconfig) = bundle.easyconfigs.first_mut() {
            easyconfig.text = replace_patch(&easyconfig.text, old, new, digest);
        }
        if let Some(patch) = bundle
            .plan
            .build
            .patches
            .iter_mut()
            .find(|patch| &patch.filename == old)
        {
            patch.filename = new.clone();
            patch.sha256 = Some(digest.clone());
            patch.source = Some(path.display().to_string());
            patch.resolved_source = Some(path.clone());
        }
    }
    if !dropped.is_empty() {
        if let Some(easyconfig) = bundle.easyconfigs.first_mut() {
            easyconfig.text = remove_patches(&easyconfig.text, &dropped);
        }
        bundle
            .plan
            .build
            .patches
            .retain(|patch| !dropped.contains(&patch.filename));
    }
    // Per-patch source evidence supersedes the blanket review warning, as a
    // sibling's patch list does; a patch the source leaves undecided keeps
    // its own judgment record.
    if judged == open.len() {
        bundle.plan.residuals.retain(|residual| {
            !(residual.category == "bump-warning"
                && residual.summary.contains("patches were not modified"))
        });
    }
    undecided_names(bundle)
}

/// Judge the patches of the extension that is the package itself against
/// the extension archive at the new version, as [`decide_from_source`] does
/// for the recipe's own `patches`. EasyBuild applies them in the unpacked
/// extension, so a bump that moves the extension moves the evidence too.
pub(crate) fn decide_extension_patches(
    bundle: &mut PackageBundle,
    prior_version: Option<&str>,
    client: &dyn crate::registry::RegistryClient,
    inputs: &PatchInputs,
    used_drops: &mut Vec<String>,
) {
    let Some(easyconfig) = bundle.easyconfigs.first() else {
        return;
    };
    let text = easyconfig.text.clone();
    let Ok(recipe) = resolve_easyconfig_str(&text) else {
        return;
    };
    if prior_version.is_none_or(|prior| prior == recipe.version) {
        return;
    }
    let Some(own) = crate::index_bump::own_extension(&text, client) else {
        return;
    };
    let raw = &text[own.span.0..own.span.1];
    let Some((patch_start, patch_end)) = crate::index_bump::dict_list_span(raw, "patches") else {
        return;
    };
    let body = &raw[patch_start..patch_end];
    let entries: Vec<(PatchEntry, (usize, usize))> = entry_spans(body)
        .into_iter()
        .filter_map(|(s, e)| {
            let entry = strip_comments(&body[s..e]);
            let name = first_literal(&entry)?;
            Some((parse_entry(entry.trim(), &name), (s, e)))
        })
        .collect();
    if entries.is_empty() {
        return;
    }
    let Ok(scratch) = Scratch::new() else {
        return;
    };
    let label = format!("{} {} extension archive", recipe.name, recipe.version);
    let root = match unpack("extension.tar.gz", &own.archive, scratch.path()) {
        Ok(root) => root,
        Err(_) => return,
    };
    let mut dropped: Vec<String> = Vec::new();
    for (index, (entry, _)) in entries.iter().enumerate() {
        let path = bundle
            .plan
            .build
            .patches
            .iter()
            .find(|patch| patch.filename == entry.name)
            .and_then(|patch| {
                patch
                    .resolved_source
                    .clone()
                    .or_else(|| patch.source.as_ref().map(PathBuf::from))
            });
        let (mut decision, mut evidence, mut severity) = match path {
            None => (
                "undecided",
                "the patch file is not beside the source recipe".to_string(),
                ResidualSeverity::Judgment,
            ),
            Some(path) => verdict_record(&judge(entry, &path, &root), &label),
        };
        if let Some(reason) = inputs.drop_reason(&entry.name) {
            used_drops.push(entry.name.clone());
            decision = "drop";
            evidence = format!("{reason} (operator decision; the source alone: {evidence})");
            severity = ResidualSeverity::Mechanical;
        }
        if decision == "drop" {
            dropped.push(entry.name.clone());
        }
        bundle.plan.residuals.push(crate::package::Residual {
            id: format!("patch-decision:extension:{index}"),
            stage: crate::package::ResidualStage::Emit,
            category: "patch-decision".into(),
            severity,
            summary: format!("{decision} {}: {evidence}", entry.name),
            evidence: None,
            provenance: None,
        });
    }
    if dropped.is_empty() {
        return;
    }
    let mut rewritten = raw.to_string();
    for key in ["checksums", "patches"] {
        let Some((start, end)) = crate::index_bump::dict_list_span(&rewritten, key) else {
            continue;
        };
        let list = rewritten[start..end].to_string();
        let remove: Vec<(usize, usize)> = entry_spans(&list)
            .into_iter()
            .filter(|(s, e)| {
                let own_text = &list[*s..*e];
                let trailing = list[*e..].lines().next().unwrap_or("");
                dropped.iter().any(|name| {
                    own_text.contains(name.as_str()) || trailing.contains(name.as_str())
                })
            })
            .collect();
        let cut = remove_spans(&list, &remove);
        rewritten = format!("{}{}{}", &rewritten[..start], cut, &rewritten[end..]);
    }
    if let Ok(empty) = regex::Regex::new(r#"\n[ \t]*['"]patches['"]\s*:\s*\[\s*\],?"#) {
        rewritten = empty.replace(&rewritten, "").into_owned();
    }
    if let Some(easyconfig) = bundle.easyconfigs.first_mut() {
        easyconfig.text = format!(
            "{}{}{}",
            &text[..own.span.0],
            rewritten,
            &text[own.span.1..]
        );
    }
    bundle
        .plan
        .build
        .patches
        .retain(|patch| !dropped.contains(&patch.filename));
}

/// First quoted literal of an entry: the patch name of a string, tuple or
/// `{'name': ...}` dict entry.
fn first_literal(entry: &str) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.starts_with('{') {
        return dict_value(trimmed, "name").map(|value| unquote(&value));
    }
    let pattern = regex::Regex::new(r#"'([^'\n]*)'|"([^"\n]*)""#).ok()?;
    let caps = pattern.captures(trimmed)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .map(|m| m.as_str().to_string())
}

/// Decision, evidence and severity for one source verdict.
fn verdict_record(
    verdict: &SourceVerdict,
    label: &str,
) -> (&'static str, String, ResidualSeverity) {
    match verdict {
        SourceVerdict::Applies(level) => (
            "carry",
            format!("applies to the {label} at -p{level}"),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::Upstream(level) => (
            "drop",
            format!("the {label} already contains it: it reverse-applies at -p{level}"),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::TargetsGone(files) => (
            "drop",
            format!(
                "no file it modifies exists in the {label} ({})",
                files.join(", ")
            ),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::Shipped(files) => (
            "drop",
            format!(
                "it only creates files the {label} already ships ({})",
                files.join(", ")
            ),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::Moved(locations) => (
            "drop",
            format!(
                "the {label} already carries each change with different lines around it \
                 (new lines at {}, removed lines absent)",
                locations.join(", ")
            ),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::PinDeclared(pins) => (
            "drop",
            format!(
                "it only pins modules the {label} declares itself in MODULE.bazel ({}); \
                 Bazel refuses a second bazel_dep on one module",
                pins.iter()
                    .map(|(module, version)| format!("bazel_dep {module} {version}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::CopyOnly => (
            "carry",
            "copied into the build directory, not applied".to_string(),
            ResidualSeverity::Mechanical,
        ),
        SourceVerdict::Fails(lines) => (
            "undecided",
            format!("does not apply to the {label} and does not reverse-apply: {lines}"),
            ResidualSeverity::Judgment,
        ),
    }
}

fn undecided_names(bundle: &PackageBundle) -> Vec<String> {
    bundle
        .plan
        .residuals
        .iter()
        .filter(|residual| residual.category == "patch-decision")
        .filter_map(|residual| residual.summary.strip_prefix("undecided "))
        .filter_map(|rest| rest.split_once(": ").map(|(name, _)| name.to_string()))
        .collect()
}

/// Remove the named patches from `patches` and their entries from
/// `checksums`. A checksum entry is found by its key or trailing comment,
/// else by position when the list is purely positional.
pub(crate) fn remove_patches(text: &str, names: &[String]) -> String {
    let Ok(recipe) = resolve_easyconfig_str(text) else {
        return text.to_string();
    };
    let positions: Vec<usize> = recipe
        .patch_names
        .iter()
        .enumerate()
        .filter(|(_, name)| names.contains(name))
        .map(|(index, _)| index)
        .collect();
    let mut out = text.to_string();
    // Checksums first: positional lookup needs the patch indices of the
    // recipe as written.
    if let Ok(Some((start, end))) = crate::eb_emit::easyconfig_list_span(&out, "checksums") {
        let body = out[start..end].to_string();
        let spans = entry_spans(&body);
        let positional = recipe.checksum_entry_keys.iter().all(Vec::is_empty)
            && spans.len() == recipe.sources_count + recipe.patch_names.len();
        let mut remove: Vec<(usize, usize)> = Vec::new();
        for (patch_index, name) in recipe.patch_names.iter().enumerate() {
            if !names.contains(name) {
                continue;
            }
            let by_name = spans.iter().position(|(s, e)| {
                // The span holds the entry and, for the last entry, its inline
                // comment; a comment after a comma follows the span.
                let own = &body[*s..*e];
                let trailing = body[*e..].lines().next().unwrap_or("");
                literal_names(own, name, &recipe)
                    || own.contains(name.as_str())
                    || trailing.contains(name.as_str())
            });
            let found =
                by_name.or_else(|| positional.then_some(recipe.sources_count + patch_index));
            if let Some(index) = found {
                if let Some(span) = spans.get(index) {
                    remove.push(*span);
                }
            }
        }
        let rewritten = remove_spans(&body, &remove);
        out = format!("{}{}{}", &out[..start], rewritten, &out[end..]);
    }
    if let Ok(Some((start, end))) = crate::eb_emit::easyconfig_list_span(&out, "patches") {
        let body = out[start..end].to_string();
        let spans = entry_spans(&body);
        let remove: Vec<(usize, usize)> = positions
            .iter()
            .filter_map(|index| spans.get(*index).copied())
            .collect();
        let rewritten = remove_spans(&body, &remove);
        out = format!("{}{}{}", &out[..start], rewritten, &out[end..]);
        if entry_spans(&rewritten).is_empty() {
            if let Ok(Some((assign_start, assign_end))) =
                crate::eb_emit::find_list_assignment_span(&out, "patches")
            {
                let mut cut_end = assign_end;
                if out[cut_end..].starts_with('\n') {
                    cut_end += 1;
                }
                out = format!("{}{}", &out[..assign_start], &out[cut_end..]);
            }
        }
    }
    out
}

/// Rewrite the `checksums` entry of the file `old` to name `new` with
/// `digest`. The entry is found by its key, by a comment naming the file,
/// or, in a purely positional list, at `position` (sources first, then
/// patches). A dict entry keeps its place and is wrapped the way the
/// easyconfigs tree wraps a long one; a positional entry keeps its comment
/// with the new name. `recipe` is `text` resolved.
pub(crate) fn replace_checksum(
    text: &str,
    recipe: &crate::eb_parse::ResolvedEasyconfig,
    old: &str,
    new: &str,
    digest: &str,
    position: usize,
) -> String {
    let Ok(literal) = regex::Regex::new(r#"'([^'\n]*)'|"([^"\n]*)""#) else {
        return text.to_string();
    };
    let Ok(Some((start, end))) = crate::eb_emit::easyconfig_list_span(text, "checksums") else {
        return text.to_string();
    };
    let body = &text[start..end];
    let spans = entry_spans(body);
    let positional = recipe.checksum_entry_keys.iter().all(Vec::is_empty)
        && spans.len() == recipe.sources_count + recipe.patch_names.len();
    let by_name = spans.iter().position(|(s, e)| {
        let own = &body[*s..*e];
        let trailing = body[*e..].lines().next().unwrap_or("");
        literal_names(own, old, recipe) || own.contains(old) || trailing.contains(old)
    });
    let found = by_name.or_else(|| positional.then_some(position));
    let Some((s, e)) = found.and_then(|index| spans.get(index).copied()) else {
        return text.to_string();
    };
    let entry = &body[s..e];
    let replacement = if let Some(open) = entry.find('{') {
        let close = entry.rfind('}').unwrap_or(entry.len() - 1);
        let column = s - body[..s].rfind('\n').map(|at| at + 1).unwrap_or(0);
        let inline = format!("{{'{new}': '{digest}'}}");
        let dict = if column + inline.len() + 1 > 120 {
            format!("{{'{new}':\n{} '{digest}'}}", " ".repeat(column))
        } else {
            inline
        };
        format!(
            "{}{dict}{}",
            &entry[..open],
            entry[close + 1..].replace(old, new)
        )
    } else {
        // A positional entry: its first literal is the digest, and a comment
        // after it may name the file.
        match literal.find(entry) {
            Some(found) => format!(
                "{}'{digest}'{}",
                &entry[..found.start()],
                entry[found.end()..].replace(old, new)
            ),
            None => entry.to_string(),
        }
    };
    let line_end = body[e..].find('\n').map(|at| e + at).unwrap_or(body.len());
    let trailing = body[e..line_end].replace(old, new);
    format!(
        "{}{}{}{}{}{}",
        &text[..start],
        &body[..s],
        replacement,
        trailing,
        &body[line_end..],
        &text[end..]
    )
}

/// Put `new` with `digest` where the recipe lists the patch `old`: its
/// `patches` entry keeps its tuple or dict shape and its `%(name)s` prefix,
/// and its `checksums` entry names the new file and digest (see
/// [`replace_checksum`]).
pub(crate) fn replace_patch(text: &str, old: &str, new: &str, digest: &str) -> String {
    let Ok(recipe) = resolve_easyconfig_str(text) else {
        return text.to_string();
    };
    let Some(patch_index) = recipe.patch_names.iter().position(|name| name == old) else {
        return text.to_string();
    };
    let Ok(literal) = regex::Regex::new(r#"'([^'\n]*)'|"([^"\n]*)""#) else {
        return text.to_string();
    };
    let mut out = replace_checksum(
        text,
        &recipe,
        old,
        new,
        digest,
        recipe.sources_count + patch_index,
    );
    if let Ok(Some((start, end))) = crate::eb_emit::easyconfig_list_span(&out, "patches") {
        let body = out[start..end].to_string();
        let spans = entry_spans(&body);
        if let Some((s, e)) = spans.get(patch_index).copied() {
            let entry = &body[s..e];
            if let Some(found) = literal.find(entry) {
                let quoted = found.as_str();
                let inner = &quoted[1..quoted.len() - 1];
                let spelled = match inner.strip_prefix("%(name)s") {
                    Some(_) => new
                        .strip_prefix(recipe.name.as_str())
                        .map(|rest| format!("%(name)s{rest}"))
                        .unwrap_or_else(|| new.to_string()),
                    None => new.to_string(),
                };
                let quote = &quoted[..1];
                let rewritten_entry = format!(
                    "{}{quote}{spelled}{quote}{}",
                    &entry[..found.start()],
                    &entry[found.end()..]
                );
                let rewritten = format!("{}{}{}", &body[..s], rewritten_entry, &body[e..]);
                out = format!("{}{}{}", &out[..start], rewritten, &out[end..]);
            }
        }
    }
    out
}

/// Whether a checksum entry's key spells `name`, literally or through the
/// name and version templates.
fn literal_names(entry: &str, name: &str, recipe: &crate::eb_parse::ResolvedEasyconfig) -> bool {
    let Ok(literal) = regex::Regex::new(r#"'([^'\n]*)'|"([^"\n]*)""#) else {
        return false;
    };
    let named = literal.captures_iter(entry).any(|caps| {
        let inner = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| m.as_str())
            .unwrap_or("");
        let expanded = inner
            .replace("%(namelower)s", &recipe.name.to_ascii_lowercase())
            .replace("%(name)s", &recipe.name)
            .replace("%(version)s", &recipe.version);
        expanded == name
    });
    named
}

/// Cut list entries out of a list body. An entry alone on its lines goes
/// with its lines, trailing comma and comment; an inline one goes with the
/// comma and space that separate it from its neighbour.
fn remove_spans(body: &str, spans: &[(usize, usize)]) -> String {
    let mut spans = spans.to_vec();
    spans.sort_unstable();
    spans.dedup();
    let mut out = body.to_string();
    for (start, end) in spans.into_iter().rev() {
        let line_start = out[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let alone_before = out[line_start..start].trim().is_empty() && line_start > 0;
        let after = &out[end..];
        let line_end = after.find('\n').map(|i| end + i);
        let tail = line_end.map(|le| &out[end..le]).unwrap_or(after);
        let tail_trim = tail.trim_start().trim_start_matches(',').trim_start();
        let alone_after = tail_trim.is_empty() || tail_trim.starts_with('#');
        if alone_before && alone_after {
            if let Some(le) = line_end {
                out.replace_range(line_start..le + 1, "");
                continue;
            }
        }
        // Inline: take the following comma and whitespace, else the
        // preceding ones.
        let mut cut_end = end;
        let rest = &out[end..];
        let skipped = rest.len() - rest.trim_start().len();
        if rest.trim_start().starts_with(',') {
            cut_end = end + skipped + 1;
            let more = &out[cut_end..];
            cut_end += more.len() - more.trim_start().len();
            out.replace_range(start..cut_end, "");
        } else {
            let before = &out[..start];
            let trimmed = before.trim_end();
            let cut_start = if trimmed.ends_with(',') {
                trimmed.len() - 1
            } else {
                start
            };
            out.replace_range(cut_start..cut_end, "");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_level_probe_stays_inside_the_root() {
        let outer = tempfile::tempdir().expect("outer");
        let root = outer.path().join("root");
        std::fs::create_dir(&root).expect("root");
        std::fs::write(outer.path().join("outside"), "x").expect("outside");
        let climb = vec![("../outside".to_string(), false)];
        assert_eq!(guess_patch_level(&climb, &root), None);
        let absolute = vec![(outer.path().join("outside").display().to_string(), false)];
        assert_eq!(guess_patch_level(&absolute, &root), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outer.path().join("outside"), root.join("link"))
                .expect("link");
            let linked = vec![("a/link".to_string(), false)];
            assert_eq!(guess_patch_level(&linked, &root), None);
        }
        std::fs::write(root.join("inside"), "x").expect("inside");
        let kept = vec![("a/inside".to_string(), false)];
        assert_eq!(guess_patch_level(&kept, &root), Some(1));
    }

    #[test]
    fn a_dot_component_counts_as_one_strip_level() {
        if Command::new("patch").arg("--version").output().is_err() {
            panic!("GNU patch is required by this test");
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("pkg-2.0");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/a.txt"), "one\ntwo\nthree\n").unwrap();
        let here = vec![("./src/a.txt".to_string(), false)];
        assert_eq!(guess_patch_level(&here, &root), Some(0));
        let climb = vec![("./pkg/../src/a.txt".to_string(), false)];
        assert_eq!(guess_patch_level(&climb, &root), None);
        let patch = temp.path().join("dot.patch");
        std::fs::write(
            &patch,
            "--- ./pkg.orig/src/a.txt\n+++ ./pkg/src/a.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+TWO\n three\n",
        )
        .unwrap();
        assert_eq!(
            judge(&plain_entry(None), &patch, &root),
            SourceVerdict::Applies(2)
        );
        std::fs::write(root.join("top.txt"), "x").unwrap();
        let cases: [(&str, Option<u32>); 9] = [
            ("./src/a.txt", Some(0)),
            ("src/a.txt", Some(0)),
            ("./pkg/src/a.txt", Some(2)),
            ("pkg/./src/a.txt", Some(1)),
            ("././src/a.txt", Some(0)),
            ("./pkg/./src/a.txt", Some(2)),
            ("./pkg/../src/a.txt", None),
            ("./pkg/../top.txt", None),
            ("./other/a.txt", None),
        ];
        for (file, level) in cases {
            let files = vec![(file.to_string(), false)];
            assert_eq!(guess_patch_level(&files, &root), level, "{file}");
        }
    }

    #[test]
    fn entries_read_levels_opts_and_copies() {
        let text = "name = 'Pkg'\nversion = '2.0'\ntoolchain = SYSTEM\n\
            patches = [\n    'a.patch',\n    ('b.patch', 1),\n    ('c.txt', 'sub'),\n    \
            {'name': 'd.patch', 'opts': '--binary', 'level': 2},\n]\n";
        let entries = patch_entries(text);
        assert_eq!(entries.len(), 4, "{entries:?}");
        assert_eq!(entries[0].level, None);
        assert_eq!(entries[1].level, Some(1));
        assert!(entries[2].copy_only);
        assert_eq!(entries[3].level, Some(2));
        assert_eq!(entries[3].opts.as_deref(), Some("--binary"));
    }

    #[test]
    fn patched_files_mark_created_files() {
        let patch = "--- a/src/x.c\n+++ b/src/x.c\n@@\n--- /dev/null\n+++ b/src/new.c\n@@\n";
        assert_eq!(
            patched_files(patch),
            vec![
                ("b/src/x.c".to_string(), false),
                ("b/src/new.c".to_string(), true)
            ]
        );
    }

    #[test]
    fn the_level_is_guessed_from_the_first_file_that_exists() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("src")).unwrap();
        std::fs::write(temp.path().join("src/x.c"), "x").unwrap();
        let files = vec![("pkg-1.0.orig/src/x.c".to_string(), false)];
        assert_eq!(guess_patch_level(&files, temp.path()), Some(1));
        let gone = vec![("a/plugins/gone.c".to_string(), false)];
        assert_eq!(guess_patch_level(&gone, temp.path()), None);
    }

    #[test]
    fn a_dropped_patch_leaves_patches_and_its_checksum() {
        let text = "name = 'Pkg'\nversion = '2.0'\ntoolchain = SYSTEM\n\
            sources = ['pkg-2.0.tar.gz']\n\
            patches = [\n    'Pkg-1.0_a.patch',\n    'Pkg-1.0_b.patch',\n]\n\
            checksums = [\n    {'pkg-2.0.tar.gz': 'aa'},\n    {'Pkg-1.0_a.patch': 'bb'},\n    \
            {'Pkg-1.0_b.patch':\n     'cc'},\n]\nmoduleclass = 'tools'\n";
        let out = remove_patches(text, &["Pkg-1.0_b.patch".to_string()]);
        assert!(
            out.contains("patches = [\n    'Pkg-1.0_a.patch',\n]"),
            "{out}"
        );
        assert!(!out.contains("'cc'"), "{out}");
        assert!(out.contains("{'Pkg-1.0_a.patch': 'bb'},\n]"), "{out}");
    }

    #[test]
    fn dropping_every_patch_removes_the_list_and_positional_checksums() {
        let text = "name = 'Pkg'\nversion = '2.0'\ntoolchain = SYSTEM\n\
            sources = ['pkg-2.0.tar.gz']\n\
            patches = ['Pkg_one.patch',\n           'Pkg_two.patch']\n\
            checksums = [\n    'aa',  # pkg-2.0.tar.gz\n    'bb',  # Pkg_one.patch\n    'cc',  # Pkg_two.patch\n]\n\
            moduleclass = 'tools'\n";
        let out = remove_patches(
            text,
            &["Pkg_one.patch".to_string(), "Pkg_two.patch".to_string()],
        );
        assert!(!out.contains("patches"), "{out}");
        assert!(
            out.contains("checksums = [\n    'aa',  # pkg-2.0.tar.gz\n]"),
            "{out}"
        );
    }

    #[test]
    fn a_patch_is_carried_dropped_or_left_by_what_patch_says() {
        if Command::new("patch").arg("--version").output().is_err() {
            panic!("GNU patch is required by this test");
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("pkg-2.0");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.txt"), "one\ntwo\nthree\n").unwrap();
        let entry = PatchEntry {
            name: "fix.patch".into(),
            level: None,
            opts: None,
            copy_only: false,
        };
        let applies = temp.path().join("applies.patch");
        std::fs::write(
            &applies,
            "--- pkg.orig/a.txt\n+++ pkg/a.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+TWO\n three\n",
        )
        .unwrap();
        assert_eq!(judge(&entry, &applies, &root), SourceVerdict::Applies(1));
        // Applied to the scratch tree, so the same patch now reverse-applies.
        assert_eq!(judge(&entry, &applies, &root), SourceVerdict::Upstream(1));
        let fails = temp.path().join("fails.patch");
        std::fs::write(
            &fails,
            "--- pkg.orig/a.txt\n+++ pkg/a.txt\n@@ -1,3 +1,3 @@\n uno\n-dos\n+DOS\n tres\n",
        )
        .unwrap();
        assert!(matches!(
            judge(&entry, &fails, &root),
            SourceVerdict::Fails(_)
        ));
        let gone = temp.path().join("gone.patch");
        std::fs::write(
            &gone,
            "--- pkg.orig/plugins/x.c\n+++ pkg/plugins/x.c\n@@ -1 +1 @@\n-a\n+b\n",
        )
        .unwrap();
        assert_eq!(
            judge(&entry, &gone, &root),
            SourceVerdict::TargetsGone(vec!["pkg/plugins/x.c".into()])
        );
    }

    #[test]
    fn patch_opts_pass_only_the_matching_options() {
        assert_eq!(allowed_patch_opts(""), Ok(Vec::new()));
        assert_eq!(
            allowed_patch_opts("-l --binary -E -R -N -F3 --fuzz=2"),
            Ok(["-l", "--binary", "-E", "-R", "-N", "-F3", "--fuzz=2"]
                .map(String::from)
                .to_vec())
        );
        assert_eq!(
            allowed_patch_opts("--ignore-whitespace --remove-empty-files --reverse --forward"),
            Ok([
                "--ignore-whitespace",
                "--remove-empty-files",
                "--reverse",
                "--forward"
            ]
            .map(String::from)
            .to_vec())
        );
        for (opts, refused) in [
            ("-d /somewhere", "-d"),
            ("-l -o /tmp/out", "-o"),
            ("--directory=/somewhere", "--directory=/somewhere"),
            ("--output=x", "--output=x"),
            ("-r rej", "-r"),
            ("-p0", "-p0"),
            ("-i other.patch", "-i"),
            ("-F", "-F"),
            ("-Fx", "-Fx"),
            ("--fuzz=", "--fuzz="),
            ("--fuzz=1;x", "--fuzz=1;x"),
            ("-lo/tmp/out", "-lo/tmp/out"),
            ("x", "x"),
        ] {
            assert_eq!(allowed_patch_opts(opts), Err(refused.to_string()), "{opts}");
        }
    }

    #[test]
    fn a_patch_entry_with_a_refused_option_does_not_run_patch() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("pkg-2.0");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a.txt"), "one\ntwo\nthree\n").unwrap();
        std::fs::write(outside.join("a.txt"), "one\ntwo\nthree\n").unwrap();
        let patch = temp.path().join("fix.patch");
        std::fs::write(
            &patch,
            "--- pkg.orig/a.txt\n+++ pkg/a.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+TWO\n three\n",
        )
        .unwrap();
        let entry = PatchEntry {
            name: "fix.patch".into(),
            level: Some(1),
            opts: Some(format!("-d {}", outside.display())),
            copy_only: false,
        };
        let SourceVerdict::Fails(reason) = judge(&entry, &patch, &root) else {
            panic!("a refused option must leave the patch undecided");
        };
        assert!(reason.contains("fix.patch"), "{reason}");
        assert!(reason.contains("\"-d\""), "{reason}");
        for dir in [&root, &outside] {
            assert_eq!(
                std::fs::read_to_string(dir.join("a.txt")).unwrap(),
                "one\ntwo\nthree\n"
            );
        }
    }

    fn plain_entry(level: Option<u32>) -> PatchEntry {
        PatchEntry {
            name: "fix.patch".into(),
            level,
            opts: None,
            copy_only: false,
        }
    }

    #[test]
    fn a_rebased_name_keeps_the_description_and_takes_the_new_version() {
        assert_eq!(
            rebased_names(
                "UCX-CUDA-1.18.0_link_against_existing_UCX_libs.patch",
                "UCX-CUDA",
                "1.22.0"
            ),
            vec!["UCX-CUDA-1.22.0_link_against_existing_UCX_libs.patch".to_string()]
        );
        assert_eq!(
            rebased_names(
                "RStudio-Server-2026.06.0+242_fix-fmt-include-order.patch",
                "RStudio-Server",
                "2026.10.1+239"
            ),
            vec!["RStudio-Server-2026.10.1+239_fix-fmt-include-order.patch".to_string()]
        );
        assert_eq!(
            rebased_names("bazel-7.7.0-bazel_features.patch", "Bazel", "9.3.1"),
            vec![
                "Bazel-9.3.1_bazel_features.patch".to_string(),
                "bazel-9.3.1-bazel_features.patch".to_string()
            ]
        );
        assert_eq!(
            rebased_names(
                "Wannier90_3.1.0_fix_mpi_include.patch",
                "Wannier90",
                "4.0.3"
            ),
            vec![
                "Wannier90-4.0.3_fix_mpi_include.patch".to_string(),
                "Wannier90_4.0.3_fix_mpi_include.patch".to_string()
            ]
        );
        assert!(rebased_names("fix_env.patch", "Pkg", "2.0").is_empty());
    }

    #[test]
    fn a_replaced_patch_keeps_its_entry_shape_and_takes_the_new_digest() {
        let text = "name = 'Pkg'\nversion = '2.0'\ntoolchain = SYSTEM\n\
            sources = ['pkg-2.0.tar.gz']\n\
            patches = ['%(name)s-1.0_fix.patch', ('Pkg-1.0_keep.patch', 1)]\n\
            checksums = [\n    {'pkg-2.0.tar.gz': 'aa'},\n    {'Pkg-1.0_fix.patch':\n     'bb'},\n    \
            {'Pkg-1.0_keep.patch': 'cc'},\n]\nmoduleclass = 'tools'\n";
        let out = replace_patch(text, "Pkg-1.0_fix.patch", "Pkg-2.0_fix.patch", "dd");
        assert!(
            out.contains("patches = ['%(name)s-2.0_fix.patch', ('Pkg-1.0_keep.patch', 1)]"),
            "{out}"
        );
        assert!(out.contains("    {'Pkg-2.0_fix.patch': 'dd'},\n"), "{out}");
        assert!(!out.contains("'bb'"), "{out}");
        assert!(out.contains("{'Pkg-1.0_keep.patch': 'cc'}"), "{out}");
        let recipe = resolve_easyconfig_str(&out).unwrap();
        assert_eq!(recipe.patch_names[0], "Pkg-2.0_fix.patch");

        let positional = "name = 'Pkg'\nversion = '2.0'\ntoolchain = SYSTEM\n\
            sources = ['pkg-2.0.tar.gz']\npatches = [('Pkg-1.0_fix.patch', 1)]\n\
            checksums = [\n    'aa',  # pkg-2.0.tar.gz\n    'bb',  # Pkg-1.0_fix.patch\n]\n\
            moduleclass = 'tools'\n";
        let out = replace_patch(positional, "Pkg-1.0_fix.patch", "Pkg-2.0_fix.patch", "dd");
        assert!(
            out.contains("patches = [('Pkg-2.0_fix.patch', 1)]"),
            "{out}"
        );
        assert!(out.contains("    'dd',  # Pkg-2.0_fix.patch\n"), "{out}");
        assert!(out.contains("    'aa',  # pkg-2.0.tar.gz\n"), "{out}");
    }

    #[test]
    fn a_diff_n_hunk_from_an_empty_original_marks_a_created_file() {
        let patch = "--- old/a/new.inc\t1970-01-01 01:00:00\n+++ new/a/new.inc\t2024-02-14\n\
            @@ -0,0 +1,2 @@\n+one\n+two\n--- old/a/x.c\n+++ new/a/x.c\n@@ -1,2 +1,2 @@\n-a\n+b\n c\n";
        assert_eq!(
            patched_files(patch),
            vec![
                ("new/a/new.inc".to_string(), true),
                ("new/a/x.c".to_string(), false)
            ]
        );
    }

    #[test]
    fn a_creation_patch_whose_file_the_release_ships_is_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("pkg-2.0");
        std::fs::create_dir_all(root.join("include")).unwrap();
        std::fs::write(root.join("include/extra.inc"), "release\ncontent\n").unwrap();
        let patch = temp.path().join("create.patch");
        std::fs::write(
            &patch,
            "--- old/include/extra.inc\t1970-01-01 01:00:00\n+++ new/include/extra.inc\t2024-01-01\n\
             @@ -0,0 +1,2 @@\n+patched\n+content\n",
        )
        .unwrap();
        assert_eq!(
            judge(&plain_entry(Some(1)), &patch, &root),
            SourceVerdict::Shipped(vec!["include/extra.inc".into()])
        );
        // A patch that also modifies an existing file is not decided by the
        // created file alone.
        std::fs::write(root.join("main.c"), "int x;\n").unwrap();
        let mixed = temp.path().join("mixed.patch");
        std::fs::write(
            &mixed,
            "--- old/include/extra.inc\t1970-01-01 01:00:00\n+++ new/include/extra.inc\t2024-01-01\n\
             @@ -0,0 +1,1 @@\n+patched\n--- old/main.c\n+++ new/main.c\n@@ -1 +1 @@\n-int y;\n+int z;\n",
        )
        .unwrap();
        assert!(matches!(
            judge(&plain_entry(Some(1)), &mixed, &root),
            SourceVerdict::Fails(_)
        ));
    }

    #[test]
    fn a_change_the_release_carries_under_moved_context_is_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("pkg-2.0");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("CMakeLists.txt"),
            "add_subdirectory(ext)\n\n# Bundled headers win over system ones.\n\
             # (several lines of new commentary)\ninclude_directories(BEFORE \"${FMT_SOURCE_DIR}/include\")\n\n\
             add_subdirectory(shared_core)\n",
        )
        .unwrap();
        let patch = temp.path().join("moved.patch");
        std::fs::write(
            &patch,
            "--- a/CMakeLists.txt\n+++ b/CMakeLists.txt\n@@ -1,7 +1,7 @@\n \n # external libraries\n \
             add_subdirectory(ext)\n-include_directories(SYSTEM \"${FMT_SOURCE_DIR}/include\")\n\
             +include_directories(BEFORE \"${FMT_SOURCE_DIR}/include\")\n \n # shared library\n \
             add_subdirectory(shared_core)\n",
        )
        .unwrap();
        assert_eq!(
            judge(&plain_entry(None), &patch, &root),
            SourceVerdict::Moved(vec!["CMakeLists.txt:5".into()])
        );
        // The removed line still standing means the change is not in.
        std::fs::write(
            root.join("CMakeLists.txt"),
            "foo()\ninclude_directories(SYSTEM \"${FMT_SOURCE_DIR}/include\")\n\
             include_directories(BEFORE \"${FMT_SOURCE_DIR}/include\")\nbar()\n",
        )
        .unwrap();
        assert!(matches!(
            judge(&plain_entry(None), &patch, &root),
            SourceVerdict::Fails(_)
        ));
        // A change of a line that is not distinctive is never located.
        std::fs::write(root.join("CMakeLists.txt"), "x\n}\ny\n").unwrap();
        let brace = temp.path().join("brace.patch");
        std::fs::write(
            &brace,
            "--- a/CMakeLists.txt\n+++ b/CMakeLists.txt\n@@ -1,7 +1,7 @@\n a1\n a2\n a3\n-);\n+}\n b1\n b2\n b3\n",
        )
        .unwrap();
        assert!(matches!(
            judge(&plain_entry(None), &brace, &root),
            SourceVerdict::Fails(_)
        ));
    }

    #[test]
    fn a_module_pin_the_release_declares_is_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("bazel-9.0");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("MODULE.bazel"),
            "module(\n    name = \"bazel\",\n)\n\n# deps\n\
             bazel_dep(name = \"abseil-cpp\", version = \"20250814.1\")\n\
             bazel_dep(name = \"bazel_features\", version = \"1.42.1\")\n",
        )
        .unwrap();
        let pin = "--- a/MODULE.bazel\n+++ b/MODULE.bazel\n@@ -10,7 +10,15 @@ module(\n \
             # =====\n # Bazel module dependencies\n # =====\n \n+# Pin bazel_features for Bazel 7.x\n\
             +bazel_dep(name = \"bazel_features\", version = \"1.21.0\")\n+\n+single_version_override(\n\
             +    module_name = \"bazel_features\",\n+    version = \"1.21.0\",\n+)\n+\n \
             bazel_dep(name = \"rules_license\", version = \"0.0.7\")\n \
             bazel_dep(name = \"bazel_skylib\", version = \"1.7.1\")\n \
             bazel_dep(name = \"protobuf\", version = \"21.7\")\n";
        let patch = temp.path().join("pin.patch");
        std::fs::write(&patch, pin).unwrap();
        assert_eq!(
            judge(&plain_entry(Some(1)), &patch, &root),
            SourceVerdict::PinDeclared(vec![("bazel_features".into(), "1.42.1".into())])
        );
        // A pin of a module the release does not declare is a real change.
        std::fs::write(
            root.join("MODULE.bazel"),
            "module(\n    name = \"bazel\",\n)\n\nbazel_dep(name = \"abseil-cpp\", version = \"1\")\n",
        )
        .unwrap();
        assert!(matches!(
            judge(&plain_entry(Some(1)), &patch, &root),
            SourceVerdict::Fails(_)
        ));
        // Anything besides pins in the added lines is a real change too.
        std::fs::write(
            root.join("MODULE.bazel"),
            "bazel_dep(name = \"bazel_features\", version = \"1.42.1\")\n",
        )
        .unwrap();
        let other = temp.path().join("other.patch");
        std::fs::write(
            &other,
            pin.replace("+)\n+\n", "+)\n+register_toolchains(\"//x\")\n"),
        )
        .unwrap();
        assert!(matches!(
            judge(&plain_entry(Some(1)), &other, &root),
            SourceVerdict::Fails(_)
        ));
    }

    #[test]
    fn unpack_tar_gz_in_process_blocks_tar_slip_and_dangling_escape() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        fn build_tgz(build: impl FnOnce(&mut tar::Builder<GzEncoder<Vec<u8>>>)) -> Vec<u8> {
            let enc = GzEncoder::new(Vec::new(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            build(&mut builder);
            builder.into_inner().unwrap().finish().unwrap()
        }

        // 1. Clean .tar.gz unpacks in-process without calling external tar.
        let clean = build_tgz(|b| {
            let mut h = tar::Header::new_gnu();
            let body = b"hello\n";
            h.set_size(body.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "pkg-1.0/README.txt", &body[..])
                .unwrap();
        });
        let dir1 = tempfile::tempdir().unwrap();
        let unpacked = unpack("pkg-1.0.tar.gz", &clean, dir1.path()).unwrap();
        assert_eq!(unpacked.file_name().unwrap(), "pkg-1.0");
        assert_eq!(
            std::fs::read_to_string(unpacked.join("README.txt")).unwrap(),
            "hello\n"
        );

        // 2. Dangling relative symlink escaping extraction root is rejected BEFORE creation.
        let dangling = build_tgz(|b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append_link(&mut h, "pkg-1.0/escape", "../../nonexistent-outside")
                .unwrap();
        });
        let dir2 = tempfile::tempdir().unwrap();
        let err = unpack("dangling.tar.gz", &dangling, dir2.path()).unwrap_err();
        assert!(err.contains("escapes extraction root"), "{err}");

        // 3. Tar-Slip: internal symlink to dir followed by file through that symlink is blocked.
        let slip = build_tgz(|b| {
            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(tar::EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "pkg-1.0/sub", ".").unwrap();

            let mut fh = tar::Header::new_gnu();
            let body = b"pwned";
            fh.set_size(body.len() as u64);
            fh.set_mode(0o644);
            fh.set_cksum();
            b.append_data(&mut fh, "pkg-1.0/sub/file.txt", &body[..])
                .unwrap();
        });
        let dir3 = tempfile::tempdir().unwrap();
        let err = unpack("slip.tar.gz", &slip, dir3.path()).unwrap_err();
        assert!(err.contains("traverses symlink component"), "{err}");
    }

    #[test]
    fn archive_member_paths_reject_backslashes() {
        assert!(check_archive_member_path(r"foo\..\..\tmp\eb-zip-slip").is_err());
        assert!(check_archive_member_path("pkg/file.c").is_ok());
        assert!(check_archive_member_path("../escape").is_err());
    }

    #[test]
    fn patch_targets_outside_the_scratch_tree_are_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path();
        std::fs::write(root.join("real.c"), "old\n").expect("file");
        let mixed = "\
--- a/real.c
+++ b/real.c
@@ -1 +1 @@
-old
+new
--- /dev/null
+++ b/../../outside
@@ -0,0 +1 @@
+pwned
";
        let error = patch_paths_stay_inside(mixed, 1, root).expect_err("dotdot");
        assert!(error.contains("escapes the scratch tree"), "{error}");
        let absolute = "\
--- /dev/null
+++ /tmp/eb-pwned
@@ -0,0 +1 @@
+pwned
";
        assert!(patch_paths_stay_inside(absolute, 0, root).is_err());
        assert!(zip_members_safe(b"not a zip").is_err());
    }
}
