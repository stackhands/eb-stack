//! Show an easyconfig the way a maintainer's `eb --review-pr` does.
//!
//! The framework does not print a patch for a pull request. For each
//! easyconfig it finds the easyconfigs already in the repository for the same
//! software (`find_related_easyconfigs`) and prints a multi-way diff against
//! them (`review_pr`, `multidiff`). A new easyconfig that differs from its
//! closest sibling by more than the version, the checksums and the dependency
//! versions reads as a large change.
//!
//! [`select_related`] applies the framework's selection order to file names:
//! the software name, then each software-version pattern (exact, major and
//! minor, major, any), and within each of those the six `versionsuffix` and
//! toolchain criteria. [`review_recipes`] diffs a recipe against the first file
//! selected and sorts every differing line into [`Class::Expected`],
//! [`Class::Structural`] or [`Class::Gratuitous`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Serialize;

use crate::eb_parse::resolve_easyconfig_file;
use crate::eb_style::{hunks, Hunk};

/// How a differing line reads to a reviewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// Follows from the new version: version, versionsuffix, toolchain
    /// version, checksums, a source URL that embeds the version, a
    /// dependency version bump.
    Expected,
    /// Changes what the recipe does: a parameter or dependency added or
    /// removed, changed configopts or buildopts.
    Structural,
    /// Differs from the sibling without a reason a reviewer can accept:
    /// parameter order, whitespace or quoting, reworded description or
    /// homepage, comment-only changes.
    Gratuitous,
}

/// An easyconfig file that may relate to a recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Path as found under its root.
    pub path: PathBuf,
    /// `./` plus the path below the root, separated by `/`. The framework's
    /// patterns start with `\S+/`, which a path with a space in the root
    /// would not satisfy, so they run on this form.
    rel: String,
}

impl Candidate {
    /// A candidate at `path` below `root`.
    pub fn new(root: &Path, path: PathBuf) -> Self {
        let below = path.strip_prefix(root).unwrap_or(&path);
        let rel = format!(
            "./{}",
            below
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        );
        // A root written `.` leaves a leading `./` that only adds noise.
        let path = path
            .strip_prefix(".")
            .map_or_else(|_| path.clone(), Path::to_path_buf);
        Self { path, rel }
    }

    fn sort_key(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

/// What the framework matches an easyconfig on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Software name.
    pub name: String,
    /// Software version.
    pub version: String,
    /// Versionsuffix, empty when none.
    pub versionsuffix: String,
    /// Toolchain name, `system` for the system toolchain.
    pub toolchain_name: String,
    /// Toolchain version.
    pub toolchain_version: String,
}

/// The related easyconfigs the first matching pattern selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// Every file the pattern matched, in the framework's order: reverse
    /// sorted by path. The first is the closest.
    pub files: Vec<Candidate>,
    /// Which software-version pattern matched: `exact`, `major.minor`,
    /// `major`, or `any`.
    pub version_match: &'static str,
    /// Which criterion matched: `i` to `vi`.
    pub criterion: &'static str,
}

const CRITERIA: [(&str, &str); 6] = [
    ("i", "same versionsuffix and toolchain name and version"),
    ("ii", "same versionsuffix and toolchain name"),
    ("iii", "same versionsuffix"),
    ("iv", "same toolchain name and version"),
    ("v", "same toolchain name"),
    ("vi", "no extra requirement"),
];

/// The criterion's description, from its numeral.
pub fn criterion_text(numeral: &str) -> &'static str {
    CRITERIA
        .iter()
        .find(|(n, _)| *n == numeral)
        .map(|(_, text)| *text)
        .unwrap_or("")
}

/// Components of a version as `LooseVersion` splits it: runs of digits (read
/// as integers), runs of lowercase letters, and any other text between them.
fn loose_version_parts(version: &str) -> Vec<String> {
    let Some(re) = Regex::new(r"\d+|[a-z]+|\.").ok() else {
        return vec![version.to_string()];
    };
    let mut parts: Vec<String> = Vec::new();
    let mut last = 0;
    for found in re.find_iter(version) {
        if found.start() > last {
            parts.push(version[last..found.start()].to_string());
        }
        if found.as_str() != "." {
            parts.push(found.as_str().to_string());
        }
        last = found.end();
    }
    if last < version.len() {
        parts.push(version[last..].to_string());
    }
    parts
        .into_iter()
        .map(|part| {
            if part.bytes().all(|b| b.is_ascii_digit()) {
                part.parse::<u128>()
                    .map_or(part.clone(), |number| number.to_string())
            } else {
                part
            }
        })
        .collect()
}

/// The directory `create_paths` uses below the root: the lowercased first
/// letter of the name, or `0` outside `a` to `z`.
fn letter_dir_for(name: &str) -> String {
    match name.to_lowercase().chars().next() {
        Some(letter) if letter.is_ascii_lowercase() => letter.to_string(),
        _ => "0".to_string(),
    }
}

/// Files `find_related_easyconfigs` globs for `name` below each root:
/// `<name>/*.eb`, `<name>/<name>-*.eb`, `<letter>/<name>/<name>-*.eb`, and
/// `<name>-*.eb`.
pub fn list_candidates(roots: &[PathBuf], name: &str) -> Vec<Candidate> {
    let prefix = format!("{name}-");
    let letter = letter_dir_for(name);
    let mut found: BTreeMap<PathBuf, Candidate> = BTreeMap::new();
    for root in roots {
        let places = [
            (root.join(name), false),
            (root.join(name), true),
            (root.join(&letter).join(name), true),
            (root.clone(), true),
        ];
        for (dir, needs_prefix) in places {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let file = entry.file_name().to_string_lossy().into_owned();
                if !file.ends_with(".eb") || (needs_prefix && !file.starts_with(&prefix)) {
                    continue;
                }
                let path = dir.join(&file);
                if path.is_file() {
                    found
                        .entry(path.clone())
                        .or_insert_with(|| Candidate::new(root, path));
                }
            }
        }
    }
    found.into_values().collect()
}

/// `find_related_easyconfigs`: the files for the same software chosen by the
/// first of 24 patterns that matches anything.
///
/// The files are sorted in reverse by path. The patterns run in this order:
/// for each software-version pattern (the exact version; major and minor when
/// the version has two or more components; major, which the framework adds
/// for every version; any version) the six criteria
/// `versionsuffix` and toolchain name and version, `versionsuffix` and
/// toolchain name, `versionsuffix`, toolchain name and version, toolchain
/// name, and none. The system toolchain contributes no toolchain text. The
/// version and toolchain text enter the patterns unescaped, as in the
/// framework; a pattern that does not compile matches nothing.
pub fn select_related(mut candidates: Vec<Candidate>, query: &Query) -> Option<Selection> {
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.sort_key()));
    let (tc_name_pattern, tc_pattern) = if query.toolchain_name == "system" {
        (String::new(), String::new())
    } else {
        (
            format!(r"-{}-\S+", query.toolchain_name),
            format!("-{}-{}", query.toolchain_name, query.toolchain_version),
        )
    };
    let parts = loose_version_parts(&query.version);
    let mut version_patterns: Vec<(&'static str, String)> = vec![("exact", query.version.clone())];
    if parts.len() >= 2 {
        version_patterns.push(("major.minor", format!(r"{}\.{}\.\w+", parts[0], parts[1])));
    }
    if let Some(first) = parts.first() {
        version_patterns.push(("major", format!(r"{first}\.[\d-]+(\.\w+)*")));
    }
    version_patterns.push(("any", r"[\w.]+".to_string()));
    let suffix = &query.versionsuffix;
    for &(label, ref version_pattern) in &version_patterns {
        let tails = [
            format!("{tc_pattern}{suffix}"),
            format!("{tc_name_pattern}{suffix}"),
            format!(r"\S*{suffix}"),
            tc_pattern.clone(),
            tc_name_pattern.clone(),
            r"\S*".to_string(),
        ];
        for (&(numeral, _), tail) in CRITERIA.iter().zip(tails) {
            let pattern = format!(
                r"^\S+/{}-{}{}\.eb$",
                regex::escape(&query.name),
                version_pattern,
                tail
            );
            let Ok(re) = Regex::new(&pattern) else {
                continue;
            };
            let files: Vec<Candidate> = candidates
                .iter()
                .filter(|candidate| re.is_match(&candidate.rel))
                .cloned()
                .collect();
            if !files.is_empty() {
                return Some(Selection {
                    files,
                    version_match: label,
                    criterion: numeral,
                });
            }
        }
    }
    None
}

/// The easyconfig directories to search: a checkout's
/// `easybuild/easyconfigs` when it has one, else the directory itself; a
/// file stands for the directory it sits in.
pub fn easyconfig_roots(repo: Option<&Path>, robot: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    for path in repo.into_iter().chain(robot.iter().map(PathBuf::as_path)) {
        let dir = if path.is_file() {
            path.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
        } else {
            path
        };
        if !dir.is_dir() {
            bail!("easyconfigs path {} is not a directory", path.display());
        }
        let nested = dir.join("easybuild").join("easyconfigs");
        let root = if nested.is_dir() {
            nested
        } else {
            dir.to_path_buf()
        };
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    Ok(roots)
}

/// One line of the diff, with its verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// `sibling` for a removed line, `recipe` for an added one.
    pub side: &'static str,
    /// 1-based line in that file.
    pub line: usize,
    /// The line.
    pub text: String,
    /// How a reviewer reads it.
    pub class: Class,
    /// What kind of difference it is.
    pub kind: String,
    /// The top-level parameter it belongs to, empty outside one.
    pub param: String,
}

/// A difference to remove before the pull request is opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gratuitous {
    /// `parameter order`, `whitespace or quoting`, `reworded description`,
    /// `reworded homepage`, or `comment-only change`.
    pub kind: String,
    /// The parameter, empty for a comment.
    pub param: String,
    /// 1-based line in the recipe where it starts.
    pub line: usize,
    /// 1-based line in the sibling, when the sibling has one.
    pub sibling_line: Option<usize>,
    /// The recipe's text.
    pub recipe: String,
    /// The sibling's text: the form to copy.
    pub sibling: String,
    /// What to change.
    pub advice: String,
}

/// Counts of differing lines (`-` and `+` lines) by class.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Lines [`Class::Expected`].
    pub expected: usize,
    /// Lines [`Class::Structural`].
    pub structural: usize,
    /// Lines [`Class::Gratuitous`].
    pub gratuitous: usize,
}

/// The sibling a recipe is diffed against, and what else the framework
/// selected with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SiblingInfo {
    /// The closest related easyconfig.
    pub path: String,
    /// `exact`, `major.minor`, `major`, or `any`.
    pub version_match: String,
    /// The criterion numeral, `i` to `vi`.
    pub criterion: String,
    /// The criterion in words.
    pub criterion_text: String,
    /// Every file the framework would diff against, closest first.
    pub considered: Vec<String>,
}

/// The review of one recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecipeReview {
    /// The recipe path.
    pub recipe: String,
    /// Software name.
    pub name: String,
    /// Software version.
    pub version: String,
    /// Versionsuffix, empty when none.
    pub versionsuffix: String,
    /// Toolchain name.
    pub toolchain_name: String,
    /// Toolchain version.
    pub toolchain_version: String,
    /// The sibling, or `None` when the software has no easyconfig yet.
    pub sibling: Option<SiblingInfo>,
    /// The unified diff from the sibling to the recipe.
    pub unified_diff: Option<String>,
    /// Every differing line with its verdict.
    pub changes: Vec<Change>,
    /// Differing lines by class.
    pub counts: Counts,
    /// The differences to remove, each with the sibling's form.
    pub gratuitous: Vec<Gratuitous>,
    /// True when no difference is gratuitous.
    pub minimal: bool,
}

/// The review of every recipe given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewReport {
    /// One review per recipe, in argument order.
    pub recipes: Vec<RecipeReview>,
    /// Gratuitous differences over all recipes.
    pub gratuitous_total: usize,
}

struct Block {
    key: String,
    param: String,
    start: usize,
    lines: Vec<String>,
}

struct Parsed {
    lines: Vec<String>,
    blocks: Vec<Block>,
    owner: Vec<Option<usize>>,
}

impl Parsed {
    fn block(&self, key: &str) -> Option<&Block> {
        self.blocks.iter().find(|block| block.key == key)
    }
}

/// Name of the statement a column-0 line starts: an assignment's target, or
/// `stmt:<word>` for any other statement.
fn statement_head(line: &str) -> String {
    let name: String = line
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let rest = line[name.len()..].trim_start();
    if (rest.starts_with('=') && !rest.starts_with("==")) || rest.starts_with("+=") {
        name
    } else {
        format!("stmt:{name}")
    }
}

/// Split a file into top-level statements. A statement runs from its column-0
/// line over the indented and closing lines after it; a blank line or a
/// column-0 comment ends it.
fn parse_blocks(text: &str) -> Parsed {
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut owner = vec![None; lines.len()];
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut current: Option<usize> = None;
    for (index, line) in lines.iter().enumerate() {
        let first = line.chars().next().unwrap_or(' ');
        if line.trim().is_empty() || first == '#' {
            current = None;
            continue;
        }
        let indented = first == ' ' || first == '\t';
        if !indented && (first.is_ascii_alphabetic() || first == '_') {
            let param = statement_head(line);
            let count = seen.entry(param.clone()).or_insert(0);
            *count += 1;
            blocks.push(Block {
                key: format!("{param}#{count}"),
                param,
                start: index,
                lines: vec![line.clone()],
            });
            current = Some(blocks.len() - 1);
            owner[index] = current;
        } else if let Some(block) = current {
            blocks[block].lines.push(line.clone());
            owner[index] = Some(block);
        }
    }
    Parsed {
        lines,
        blocks,
        owner,
    }
}

/// Text with whitespace removed, double quotes read as single, and a
/// trailing comma before a closing bracket dropped.
fn normalized(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| if c == '"' { '\'' } else { c })
        .collect::<String>()
        .replace(",]", "]")
        .replace(",)", ")")
        .replace(",}", "}")
}

fn version_forms(version: &str) -> [String; 3] {
    [
        version.to_string(),
        version.replace('.', "_"),
        version.replace('.', "-"),
    ]
}

/// True when replacing the sibling's version with the recipe's turns the
/// sibling's text into the recipe's.
fn differs_by_version_only(sibling: &str, recipe: &str, old: &str, new: &str) -> bool {
    if old.is_empty() || old == new {
        return false;
    }
    version_forms(old)
        .iter()
        .zip(version_forms(new).iter())
        .any(|(from, to)| normalized(&sibling.replace(from.as_str(), to)) == normalized(recipe))
}

/// Name and the text after the version of a dependency tuple on one line,
/// which may follow `param = [`.
fn dependency_entry(line: &str) -> Option<(String, String)> {
    static ENTRY: OnceLock<Option<Regex>> = OnceLock::new();
    let re = ENTRY
        .get_or_init(|| {
            Regex::new(r#"^\s*(?:\w+\s*\+?=\s*\[\s*)?\(\s*(?:'([^']+)'|"([^"]+)")\s*,\s*(.*)$"#)
                .ok()
        })
        .as_ref()?;
    let caps = re.captures(line)?;
    let name = caps.get(1).or_else(|| caps.get(2))?.as_str().to_string();
    let rest = caps.get(3)?.as_str();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut cut = rest.len();
    for (at, c) in rest.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '\'' | '"' => quote = Some(c),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' if depth > 0 => depth -= 1,
                ',' | ')' if depth == 0 => {
                    cut = at;
                    break;
                }
                _ => {}
            },
        }
    }
    let tail: String = rest[cut..].chars().filter(|c| !c.is_whitespace()).collect();
    Some((name, tail))
}

/// Class, kind and parameter of one differing line.
type Judgement = (Class, String, String);

#[derive(Clone)]
enum Verdict {
    Whole(Class, String),
    Dependencies,
    Extensions,
}

const DEPENDENCY_PARAMS: [&str; 3] = ["dependencies", "builddependencies", "hiddendependencies"];
const VERSIONED_PARAMS: [&str; 5] = [
    "sources",
    "source_urls",
    "source_tmpl",
    "download_filename",
    "homepage",
];

fn toolchain_name(text: &str) -> Option<String> {
    static NAME: OnceLock<Option<Regex>> = OnceLock::new();
    let re = NAME
        .get_or_init(|| Regex::new(r#"['"]name['"]\s*:\s*['"]([^'"]+)"#).ok())
        .as_ref()?;
    re.captures(text).map(|caps| caps[1].to_string())
}

struct Analysis {
    sibling: Parsed,
    recipe: Parsed,
    verdicts: BTreeMap<String, Verdict>,
}

impl Analysis {
    fn new(sibling_text: &str, recipe_text: &str, old_version: &str, new_version: &str) -> Self {
        let sibling = parse_blocks(sibling_text);
        let recipe = parse_blocks(recipe_text);
        let mut verdicts = BTreeMap::new();
        for block in &sibling.blocks {
            let verdict = match recipe.block(&block.key) {
                Some(other) => block_verdict(block, other, old_version, new_version),
                None => Verdict::Whole(Class::Structural, "parameter removed".into()),
            };
            verdicts.insert(block.key.clone(), verdict);
        }
        for block in &recipe.blocks {
            verdicts
                .entry(block.key.clone())
                .or_insert_with(|| Verdict::Whole(Class::Structural, "parameter added".into()));
        }
        Self {
            sibling,
            recipe,
            verdicts,
        }
    }

    /// Verdict for one differing line; `None` for a blank line.
    fn judge(&self, recipe_side: bool, index: usize) -> Option<Judgement> {
        let (own, other) = if recipe_side {
            (&self.recipe, &self.sibling)
        } else {
            (&self.sibling, &self.recipe)
        };
        let text = &own.lines[index];
        if text.trim().is_empty() {
            return None;
        }
        static HEX: OnceLock<Option<Regex>> = OnceLock::new();
        let hex = HEX.get_or_init(|| Regex::new(r"[0-9a-f]{64}").ok());
        let block = own.owner[index].map(|at| &own.blocks[at]);
        let param = block.map(|b| b.param.clone()).unwrap_or_default();
        if text.trim_start().starts_with('#') {
            return Some((Class::Gratuitous, "comment-only change".into(), param));
        }
        if hex.as_ref().is_some_and(|re| re.is_match(text)) {
            return Some((Class::Expected, "checksum".into(), param));
        }
        let Some(block) = block else {
            return Some((Class::Structural, "other change".into(), param));
        };
        let judged = match self.verdicts.get(&block.key) {
            Some(Verdict::Whole(class, kind)) => (*class, kind.clone()),
            Some(Verdict::Dependencies) => {
                list_entry_verdict(text, other.block(&block.key), recipe_side, "dependency")
            }
            Some(Verdict::Extensions) => {
                list_entry_verdict(text, other.block(&block.key), recipe_side, "extension")
            }
            None => (Class::Structural, "other change".into()),
        };
        Some((judged.0, judged.1, param))
    }
}

fn block_verdict(sibling: &Block, recipe: &Block, old_version: &str, new_version: &str) -> Verdict {
    let param = sibling.param.as_str();
    if sibling.lines == recipe.lines {
        return Verdict::Whole(Class::Gratuitous, "parameter order".into());
    }
    let sibling_text = sibling.lines.join("\n");
    let recipe_text = recipe.lines.join("\n");
    if normalized(&sibling_text) == normalized(&recipe_text) {
        return Verdict::Whole(Class::Gratuitous, "whitespace or quoting".into());
    }
    match param {
        "version" | "versionsuffix" | "versionprefix" => {
            return Verdict::Whole(Class::Expected, param.to_string());
        }
        "checksums" => return Verdict::Whole(Class::Expected, "checksums".into()),
        "toolchain" => {
            return if toolchain_name(&sibling_text) == toolchain_name(&recipe_text) {
                Verdict::Whole(Class::Expected, "toolchain version".into())
            } else {
                Verdict::Whole(Class::Structural, "toolchain changed".into())
            };
        }
        "exts_list" => return Verdict::Extensions,
        _ => {}
    }
    if DEPENDENCY_PARAMS.contains(&param) {
        return Verdict::Dependencies;
    }
    if VERSIONED_PARAMS.contains(&param)
        && differs_by_version_only(&sibling_text, &recipe_text, old_version, new_version)
    {
        return Verdict::Whole(Class::Expected, "version in source or URL".into());
    }
    match param {
        "description" => Verdict::Whole(Class::Gratuitous, "reworded description".into()),
        "homepage" => Verdict::Whole(Class::Gratuitous, "reworded homepage".into()),
        _ => Verdict::Whole(Class::Structural, format!("changed {param}")),
    }
}

/// Verdict for a line of a dependency or extension list, against the same
/// list on the other side.
fn list_entry_verdict(
    line: &str,
    other: Option<&Block>,
    recipe_side: bool,
    noun: &str,
) -> (Class, String) {
    let Some((name, tail)) = dependency_entry(line) else {
        return (Class::Structural, format!("{noun} list changed"));
    };
    let Some(other) = other else {
        return (Class::Structural, format!("{noun} list changed"));
    };
    if other.lines.iter().any(|l| l.trim() == line.trim()) {
        return (Class::Gratuitous, format!("{noun} order"));
    }
    let mut same_name = false;
    for other_line in &other.lines {
        if let Some((other_name, other_tail)) = dependency_entry(other_line) {
            if other_name == name {
                same_name = true;
                if other_tail == tail {
                    return (Class::Expected, format!("{noun} version"));
                }
            }
        }
    }
    if same_name {
        (Class::Structural, format!("{noun} changed"))
    } else if recipe_side {
        (Class::Structural, format!("{noun} added"))
    } else {
        (Class::Structural, format!("{noun} removed"))
    }
}

/// Keys of the blocks in both files whose relative order differs: those
/// outside a longest common subsequence of the two orders.
fn moved_keys(sibling: &Parsed, recipe: &Parsed) -> BTreeSet<String> {
    let position: BTreeMap<&str, usize> = sibling
        .blocks
        .iter()
        .enumerate()
        .map(|(at, block)| (block.key.as_str(), at))
        .collect();
    let common: Vec<(&str, usize)> = recipe
        .blocks
        .iter()
        .filter_map(|block| {
            position
                .get(block.key.as_str())
                .map(|at| (block.key.as_str(), *at))
        })
        .collect();
    let n = common.len();
    let mut best = vec![1usize; n];
    let mut prev: Vec<Option<usize>> = vec![None; n];
    for i in 0..n {
        for j in 0..i {
            if common[j].1 < common[i].1 && best[j] + 1 > best[i] {
                best[i] = best[j] + 1;
                prev[i] = Some(j);
            }
        }
    }
    let mut kept = BTreeSet::new();
    let mut at = (0..n).max_by_key(|i| (best[*i], std::cmp::Reverse(*i)));
    while let Some(i) = at {
        kept.insert(common[i].0.to_string());
        at = prev[i];
    }
    common
        .iter()
        .filter(|(key, _)| !kept.contains(*key))
        .map(|(key, _)| (*key).to_string())
        .collect()
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("")
}

/// Unified diff text, three lines of context.
fn render_unified(
    sibling_path: &str,
    recipe_path: &str,
    old: &[String],
    all: &[Hunk],
) -> Option<String> {
    const CONTEXT: usize = 3;
    if all.is_empty() {
        return None;
    }
    let mut out = format!("--- {sibling_path}\n+++ {recipe_path}\n");
    let mut at = 0;
    while at < all.len() {
        let mut end = at;
        while end + 1 < all.len() {
            let tail = all[end].old_start - 1 + all[end].removed.len();
            if all[end + 1].old_start - 1 <= tail + 2 * CONTEXT {
                end += 1;
            } else {
                break;
            }
        }
        let group = &all[at..=end];
        let first = &group[0];
        let from = (first.old_start - 1).saturating_sub(CONTEXT);
        let new_from = (first.new_start - 1) - ((first.old_start - 1) - from);
        let mut body = String::new();
        let mut cursor = from;
        let (mut removed, mut added) = (0usize, 0usize);
        for hunk in group {
            for line in &old[cursor..hunk.old_start - 1] {
                body.push_str(&format!(" {line}\n"));
            }
            for line in &hunk.removed {
                body.push_str(&format!("-{line}\n"));
            }
            for line in &hunk.added {
                body.push_str(&format!("+{line}\n"));
            }
            removed += hunk.removed.len();
            added += hunk.added.len();
            cursor = hunk.old_start - 1 + hunk.removed.len();
        }
        let stop = (cursor + CONTEXT).min(old.len());
        for line in &old[cursor..stop] {
            body.push_str(&format!(" {line}\n"));
        }
        let old_count = stop - from;
        let new_count = old_count - removed + added;
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n{body}",
            from + 1,
            old_count,
            new_from + 1,
            new_count
        ));
        at = end + 1;
    }
    Some(out)
}

fn review_one(recipe_path: &Path, roots: &[PathBuf]) -> Result<RecipeReview> {
    let recipe_text = std::fs::read_to_string(recipe_path)
        .with_context(|| format!("read {}", recipe_path.display()))?;
    let parsed = resolve_easyconfig_file(recipe_path)
        .with_context(|| format!("parse {}", recipe_path.display()))?;
    let query = Query {
        name: parsed.name.clone(),
        version: parsed.version.clone(),
        versionsuffix: parsed.versionsuffix.clone().unwrap_or_default(),
        toolchain_name: parsed.toolchain.name.clone(),
        toolchain_version: parsed.toolchain.version.clone(),
    };
    let own = std::fs::canonicalize(recipe_path).ok();
    let candidates: Vec<Candidate> = list_candidates(roots, &query.name)
        .into_iter()
        .filter(|candidate| own.is_none() || std::fs::canonicalize(&candidate.path).ok() != own)
        .collect();
    let mut review = RecipeReview {
        recipe: recipe_path.display().to_string(),
        name: query.name.clone(),
        version: query.version.clone(),
        versionsuffix: query.versionsuffix.clone(),
        toolchain_name: query.toolchain_name.clone(),
        toolchain_version: query.toolchain_version.clone(),
        sibling: None,
        unified_diff: None,
        changes: Vec::new(),
        counts: Counts::default(),
        gratuitous: Vec::new(),
        minimal: true,
    };
    let Some(selection) = select_related(candidates, &query) else {
        return Ok(review);
    };
    let closest = &selection.files[0].path;
    let sibling_text =
        std::fs::read_to_string(closest).with_context(|| format!("read {}", closest.display()))?;
    // The sibling's own version, from its file name, drives the check that a
    // URL differs by the version only.
    let sibling_version = resolve_easyconfig_file(closest)
        .map(|sibling| sibling.version)
        .unwrap_or_default();
    review.sibling = Some(SiblingInfo {
        path: closest.display().to_string(),
        version_match: selection.version_match.to_string(),
        criterion: selection.criterion.to_string(),
        criterion_text: criterion_text(selection.criterion).to_string(),
        considered: selection
            .files
            .iter()
            .map(|candidate| candidate.path.display().to_string())
            .collect(),
    });
    let analysis = Analysis::new(
        &sibling_text,
        &recipe_text,
        &sibling_version,
        &query.version,
    );
    let all = hunks(&sibling_text, &recipe_text);
    review.unified_diff = render_unified(
        &closest.display().to_string(),
        &review.recipe,
        &analysis.sibling.lines,
        &all,
    );
    for hunk in &all {
        let mut rows: Vec<(bool, usize)> = Vec::new();
        rows.extend((0..hunk.removed.len()).map(|k| (false, hunk.old_start - 1 + k)));
        rows.extend((0..hunk.added.len()).map(|k| (true, hunk.new_start - 1 + k)));
        let judged: Vec<Option<Judgement>> = rows
            .iter()
            .map(|(recipe_side, index)| analysis.judge(*recipe_side, *index))
            .collect();
        let lead = judged.iter().flatten().next().cloned();
        let judged_all_blank = judged.iter().all(Option::is_none);
        for ((recipe_side, index), verdict) in rows.iter().zip(judged) {
            let (class, kind, param) = match (verdict, &lead) {
                (Some(found), _) => found,
                (None, Some(lead)) => lead.clone(),
                (None, None) => (Class::Gratuitous, "blank lines".into(), String::new()),
            };
            match class {
                Class::Expected => review.counts.expected += 1,
                Class::Structural => review.counts.structural += 1,
                Class::Gratuitous => review.counts.gratuitous += 1,
            }
            let own = if *recipe_side {
                &analysis.recipe.lines
            } else {
                &analysis.sibling.lines
            };
            review.changes.push(Change {
                side: if *recipe_side { "recipe" } else { "sibling" },
                line: index + 1,
                text: own[*index].clone(),
                class,
                kind,
                param,
            });
        }
        if judged_all_blank {
            review.gratuitous.push(Gratuitous {
                kind: "blank lines".into(),
                param: String::new(),
                line: hunk.new_start,
                sibling_line: Some(hunk.old_start),
                recipe: String::new(),
                sibling: String::new(),
                advice: "use the sibling's blank lines".into(),
            });
        }
        let comments_new: Vec<&String> = hunk
            .added
            .iter()
            .filter(|l| l.trim_start().starts_with('#'))
            .collect();
        let comments_old: Vec<&String> = hunk
            .removed
            .iter()
            .filter(|l| l.trim_start().starts_with('#'))
            .collect();
        if !comments_new.is_empty() || !comments_old.is_empty() {
            let advice = if comments_old.is_empty() {
                "drop the comment; the sibling has none here"
            } else if comments_new.is_empty() {
                "keep the sibling's comment"
            } else {
                "copy the sibling's comment"
            };
            review.gratuitous.push(Gratuitous {
                kind: "comment-only change".into(),
                param: String::new(),
                line: hunk.new_start,
                sibling_line: (!comments_old.is_empty()).then_some(hunk.old_start),
                recipe: comments_new
                    .iter()
                    .map(|l| l.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                sibling: comments_old
                    .iter()
                    .map(|l| l.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                advice: advice.into(),
            });
        }
    }
    let moved = moved_keys(&analysis.sibling, &analysis.recipe);
    for block in &analysis.recipe.blocks {
        let Some(sibling_block) = analysis.sibling.block(&block.key) else {
            continue;
        };
        let after = analysis
            .sibling
            .blocks
            .iter()
            .take_while(|b| b.key != sibling_block.key)
            .filter(|b| !b.param.starts_with("stmt:"))
            .last()
            .map(|b| b.param.clone());
        let placement = match after {
            Some(prior) => format!("after `{prior}`"),
            None => "first".to_string(),
        };
        let mut push = |kind: &str, advice: String| {
            review.gratuitous.push(Gratuitous {
                kind: kind.into(),
                param: block.param.clone(),
                line: block.start + 1,
                sibling_line: Some(sibling_block.start + 1),
                recipe: block.lines.join("\n"),
                sibling: sibling_block.lines.join("\n"),
                advice,
            });
        };
        if moved.contains(&block.key) {
            push(
                "parameter order",
                format!("place `{}` {placement}, as the sibling does", block.param),
            );
        }
        if let Some(Verdict::Whole(Class::Gratuitous, kind)) = analysis.verdicts.get(&block.key) {
            if kind != "parameter order" {
                push(
                    kind,
                    format!(
                        "use the sibling's `{}`: {}",
                        block.param,
                        first_line(&sibling_block.lines.join("\n"))
                    ),
                );
            }
        }
    }
    review.gratuitous.sort_by_key(|item| item.line);
    review.minimal = review.counts.gratuitous == 0 && review.gratuitous.is_empty();
    Ok(review)
}

/// Review each recipe against the easyconfigs under `roots`.
pub fn review_recipes(recipes: &[PathBuf], roots: &[PathBuf]) -> Result<ReviewReport> {
    let mut out = Vec::new();
    for recipe in recipes {
        out.push(review_one(recipe, roots)?);
    }
    let gratuitous_total = out.iter().map(|review| review.gratuitous.len()).sum();
    Ok(ReviewReport {
        recipes: out,
        gratuitous_total,
    })
}

/// The report as text: per recipe the sibling, the diff, a summary with
/// counts, the structural lines, and the gratuitous differences with the
/// sibling's form.
pub fn render_text(report: &ReviewReport) -> String {
    let mut out = String::new();
    for review in &report.recipes {
        out.push_str(&format!(
            "== {} ({} {}, toolchain {}/{}{})\n",
            review.recipe,
            review.name,
            review.version,
            review.toolchain_name,
            review.toolchain_version,
            if review.versionsuffix.is_empty() {
                String::new()
            } else {
                format!(", versionsuffix {}", review.versionsuffix)
            }
        ));
        let Some(sibling) = &review.sibling else {
            out.push_str(&format!(
                "no related easyconfig for {}: a reviewer sees a new package, with nothing to diff against\n\n",
                review.name
            ));
            continue;
        };
        out.push_str(&format!(
            "closest: {} ({} version; {})\n",
            sibling.path, sibling.version_match, sibling.criterion_text
        ));
        let others: Vec<&String> = sibling.considered.iter().skip(1).collect();
        if others.is_empty() {
            out.push_str("no other file matched\n");
        } else {
            out.push_str(&format!("also matched ({}):\n", others.len()));
            for other in others.iter().take(10) {
                out.push_str(&format!("  {other}\n"));
            }
            if others.len() > 10 {
                out.push_str(&format!("  and {} more\n", others.len() - 10));
            }
        }
        out.push('\n');
        match &review.unified_diff {
            Some(diff) => out.push_str(diff),
            None => out.push_str("(identical to the closest easyconfig)\n"),
        }
        out.push('\n');
        out.push_str(&format!(
            "summary: {} differing lines: {} expected, {} structural, {} gratuitous\n",
            review.changes.len(),
            review.counts.expected,
            review.counts.structural,
            review.counts.gratuitous
        ));
        let structural: Vec<&Change> = review
            .changes
            .iter()
            .filter(|change| change.class == Class::Structural)
            .collect();
        if !structural.is_empty() {
            out.push_str("structural:\n");
            for change in structural {
                out.push_str(&format!(
                    "  {} line {}: {}\n",
                    change.side, change.line, change.kind
                ));
            }
        }
        if review.gratuitous.is_empty() {
            out.push_str("no gratuitous differences\n\n");
            continue;
        }
        out.push_str("gratuitous:\n");
        for item in &review.gratuitous {
            out.push_str(&format!(
                "  recipe line {}: {}: {}\n",
                item.line, item.kind, item.advice
            ));
            out.push_str(&format!("    recipe:  {}\n", first_line(&item.recipe)));
            match item.sibling_line {
                Some(line) => out.push_str(&format!(
                    "    sibling: {} (line {line})\n",
                    first_line(&item.sibling)
                )),
                None => out.push_str("    sibling: (none)\n"),
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cands(files: &[&str]) -> Vec<Candidate> {
        let root = Path::new("/r");
        files
            .iter()
            .map(|f| Candidate::new(root, root.join(f)))
            .collect()
    }

    fn query(version: &str, suffix: &str, tc: &str, tcv: &str) -> Query {
        Query {
            name: "zlib".into(),
            version: version.into(),
            versionsuffix: suffix.into(),
            toolchain_name: tc.into(),
            toolchain_version: tcv.into(),
        }
    }

    fn names(selection: &Selection) -> Vec<String> {
        selection
            .files
            .iter()
            .map(|c| c.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn loose_version_splits_like_the_framework() {
        assert_eq!(loose_version_parts("1.3.1"), ["1", "3", "1"]);
        assert_eq!(loose_version_parts("2024a"), ["2024", "a"]);
        assert_eq!(loose_version_parts("1.0-rc1"), ["1", "0", "-", "rc", "1"]);
        assert_eq!(loose_version_parts("01.5"), ["1", "5"]);
    }

    #[test]
    fn exact_version_and_toolchain_beats_a_newer_file() {
        let found = select_related(
            cands(&[
                "z/zlib/zlib-1.3.1-GCCcore-13.3.0.eb",
                "z/zlib/zlib-1.3.1-GCCcore-14.2.0.eb",
                "z/zlib/zlib-1.3.2-GCCcore-14.2.0.eb",
            ]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .unwrap();
        assert_eq!(names(&found), ["zlib-1.3.1-GCCcore-14.2.0.eb"]);
        assert_eq!((found.version_match, found.criterion), ("exact", "i"));
    }

    #[test]
    fn exact_version_wins_over_toolchain_when_the_toolchain_version_differs() {
        let found = select_related(
            cands(&[
                "z/zlib/zlib-1.3.1-GCCcore-13.3.0.eb",
                "z/zlib/zlib-1.3.1-GCCcore-12.3.0.eb",
                "z/zlib/zlib-1.3.0-GCCcore-14.2.0.eb",
            ]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .unwrap();
        // Same toolchain name, exact version, reverse path order.
        assert_eq!(
            names(&found),
            [
                "zlib-1.3.1-GCCcore-13.3.0.eb",
                "zlib-1.3.1-GCCcore-12.3.0.eb"
            ]
        );
        assert_eq!((found.version_match, found.criterion), ("exact", "ii"));
    }

    #[test]
    fn versionsuffix_is_tried_before_the_toolchain_alone() {
        let found = select_related(
            cands(&[
                "z/zlib/zlib-1.3.1-GCCcore-14.2.0.eb",
                "z/zlib/zlib-1.3.1-foss-2024a-CUDA-12.eb",
            ]),
            &query("1.3.1", "-CUDA-12", "gompi", "2025a"),
        )
        .unwrap();
        assert_eq!(names(&found), ["zlib-1.3.1-foss-2024a-CUDA-12.eb"]);
        assert_eq!((found.version_match, found.criterion), ("exact", "iii"));
    }

    #[test]
    fn major_minor_is_tried_before_major_and_any_version() {
        let found = select_related(
            cands(&[
                "z/zlib/zlib-1.2.9-GCCcore-14.2.0.eb",
                "z/zlib/zlib-1.3.4-GCCcore-14.2.0.eb",
                "z/zlib/zlib-2.0.0-GCCcore-14.2.0.eb",
            ]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .unwrap();
        assert_eq!(names(&found), ["zlib-1.3.4-GCCcore-14.2.0.eb"]);
        assert_eq!((found.version_match, found.criterion), ("major.minor", "i"));
        let major = select_related(
            cands(&[
                "z/zlib/zlib-1.2.9-GCCcore-14.2.0.eb",
                "z/zlib/zlib-2.0.0-GCCcore-14.2.0.eb",
            ]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .unwrap();
        assert_eq!(names(&major), ["zlib-1.2.9-GCCcore-14.2.0.eb"]);
        assert_eq!(major.version_match, "major");
        let any = select_related(
            cands(&["z/zlib/zlib-2.0.0-GCCcore-14.2.0.eb"]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .unwrap();
        assert_eq!(any.version_match, "any");
    }

    #[test]
    fn system_toolchain_ignores_toolchain_text() {
        let found = select_related(
            cands(&[
                "z/zlib/zlib-1.3.1.eb",
                "z/zlib/zlib-1.3.1-GCCcore-14.2.0.eb",
            ]),
            &query("1.3.1", "", "system", "system"),
        )
        .unwrap();
        // With no toolchain text, criterion i matches only the bare file name.
        assert_eq!(names(&found), ["zlib-1.3.1.eb"]);
        assert_eq!(found.criterion, "i");
    }

    #[test]
    fn other_software_does_not_match_but_a_hyphenated_name_does_last() {
        assert!(select_related(
            cands(&["z/zlib/zlibx-1.3.1.eb", "z/zlib/other-1.3.1.eb"]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .is_none());
        // `zlib-ng-2.0.eb` reads as `zlib-` + version `ng` + `-2.0`: with an empty
        // versionsuffix the any-version `\S*` criterion (iii) accepts it.
        let found = select_related(
            cands(&["z/zlib/zlib-ng-2.0.eb"]),
            &query("1.3.1", "", "GCCcore", "14.2.0"),
        )
        .unwrap();
        assert_eq!((found.version_match, found.criterion), ("any", "iii"));
    }

    #[test]
    fn identical_dependency_order_is_flagged_and_version_bumps_are_not() {
        let old =
            "name = 'x'\nversion = '1.0'\ndependencies = [\n    ('A', '1'),\n    ('B', '1'),\n]\n";
        let new =
            "name = 'x'\nversion = '1.1'\ndependencies = [\n    ('B', '2'),\n    ('A', '1'),\n]\n";
        let analysis = Analysis::new(old, new, "1.0", "1.1");
        // line 5 of the sibling is ('B', '1'), which the recipe moved and bumped.
        let verdict = analysis.judge(false, 4).unwrap();
        assert_eq!(verdict.0, Class::Expected);
        let moved = analysis.judge(false, 3).unwrap();
        assert_eq!(moved.1, "dependency order");
    }
}
