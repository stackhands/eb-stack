//! Read and write the build-list format a Jenkins easyconfigs pipeline consumes.
//!
//! One easyconfig filename per line, each optionally followed by `eb` flags
//! (`OpenMPI-5.0.8-GCC-14.3.0.eb --hooks=/sw/.../mpi_hook.py`). Lines starting
//! with `#` are comments; the pipeline reads the rest top to bottom, so the
//! order is the build order.
//!
//! A new generation's list keeps the site's per-package flags from the previous
//! one, the hooks, site easyblocks and licence acceptances. Flags that name a
//! specific recipe revision (`--from-commit`, `--from-pr`) or excuse one build
//! (`--ignore-test-failure`, `--rebuild`) describe the old version and are not
//! carried.

use crate::domain::LockPackage;

/// One non-comment line of a build list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildListLine {
    /// Easyconfig filename.
    pub file: String,
    /// The flags after it, each with its leading dashes, in file order.
    pub flags: Vec<String>,
}

/// Flags a package keeps from one generation's list to the next.
const CARRIED: &[&str] = &[
    "--hook",
    "--hooks",
    "--include-easyblocks",
    "--accept-eula-for",
];

/// Parse a build list. Comment and blank lines are skipped.
pub fn parse_build_list(text: &str) -> Vec<BuildListLine> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let file = words.next()?;
            if !file.ends_with(".eb") {
                return None;
            }
            Some(BuildListLine {
                file: file.to_string(),
                flags: words.map(str::to_string).collect(),
            })
        })
        .collect()
}

/// Whether `file` is an easyconfig of package `name`: the filename starts with
/// `name-` and the version follows, so `hwloc` does not match `hwloc-CUDA-...`.
fn names_package(file: &str, name: &str) -> bool {
    file.strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|rest| rest.chars().next())
        .is_some_and(|c| c.is_ascii_digit() || c == 'v')
}

/// The flags `name` carries over from `previous`, taken from its last line.
pub fn carried_flags(previous: &[BuildListLine], name: &str) -> Vec<String> {
    previous
        .iter()
        .rev()
        .find(|l| names_package(&l.file, name))
        .map(|l| {
            l.flags
                .iter()
                .filter(|f| {
                    let key = f.split('=').next().unwrap_or(f);
                    CARRIED.contains(&key)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// The package name a build-list filename names: everything before the first
/// `-` that a version follows (`hwloc-CUDA-2.11.2-...` is `hwloc-CUDA`).
/// `None` when no version is found.
pub fn package_name(file: &str) -> Option<&str> {
    let stem = file.strip_suffix(".eb")?;
    stem.match_indices('-').find_map(|(i, _)| {
        let rest = &stem[i + 1..];
        let mut chars = rest.chars();
        let first = chars.next()?;
        let versioned = first.is_ascii_digit()
            || (first == 'v' && chars.next().is_some_and(|c| c.is_ascii_digit()));
        versioned.then_some(&stem[..i])
    })
}

/// Options for [`format_build_list`].
#[derive(Debug, Clone, Default)]
pub struct JenkinsOptions {
    /// Previous lists whose per-package flags carry over.
    pub previous: Vec<BuildListLine>,
    /// Systems a CUDA module is restricted to with `--include-systems`, when
    /// non-empty. A module counts as CUDA when its name or versionsuffix says so.
    pub gpu_systems: Vec<String>,
    /// When set, only these package names are written. A pipeline that runs
    /// `eb --robot` on each line builds their dependencies anyway, so a list
    /// of roots keeps the site's view at one line per application.
    pub only: Option<Vec<String>>,
}

/// Render packages, already in build order, as a Jenkins build list.
///
/// The file name of each package starts its line and must be one word that
/// does not read as an option; a flag this function adds must be one word.
/// Either failing is a usage error naming the easyconfig (see
/// [`crate::list_word`]). Flags carried from a previous list are words a
/// person wrote there and are written as they are.
pub fn format_build_list<'a>(
    packages: impl IntoIterator<Item = &'a LockPackage>,
    options: &JenkinsOptions,
) -> Result<String, crate::cli_parse::UsageError> {
    let mut out = String::new();
    for p in packages {
        if options
            .only
            .as_ref()
            .is_some_and(|names| !names.iter().any(|n| n == &p.name))
        {
            continue;
        }
        let Some(file) = p
            .easyconfig_path
            .rsplit('/')
            .next()
            .filter(|f| f.ends_with(".eb"))
        else {
            continue;
        };
        out.push_str(crate::list_word::first_word(file, &p.easyconfig_path)?);
        let mut flags = carried_flags(&options.previous, &p.name);
        let cuda = p.name.contains("CUDA")
            || p.versionsuffix
                .as_deref()
                .is_some_and(|s| s.contains("CUDA"));
        if cuda
            && !options.gpu_systems.is_empty()
            && !flags.iter().any(|f| f.starts_with("--include-systems"))
        {
            let systems = format!("--include-systems={}", options.gpu_systems.join(","));
            crate::list_word::word(&systems, "the GPU systems")?;
            flags.push(systems);
        }
        for f in flags {
            out.push(' ');
            out.push_str(&f);
        }
        out.push('\n');
    }
    Ok(out)
}

/// A titled group of packages in a build list, as a `#### Title ####` header
/// and the entries below it up to the next header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The header text without its `#` marks.
    pub title: String,
    /// Package names under the header, commented-out entries included: a
    /// line a site switched off still says where that package belongs.
    pub packages: Vec<String>,
}

/// The easyconfig filename an entry line names, commented out or not, with
/// the line's text after the comment marks.
fn entry(line: &str) -> Option<(&str, &str)> {
    let body = line.trim_start_matches('#').trim();
    let file = body.split_whitespace().next()?;
    file.ends_with(".eb").then_some((file, body))
}

/// The title of a section header: three or more `#`, then text that is not an
/// entry. `## Todo: ...` and `# a remark` are comments, not headers.
fn header(line: &str) -> Option<&str> {
    let line = line.trim();
    if !line.starts_with("###") || entry(line).is_some() {
        return None;
    }
    let title = line.trim_matches('#').trim();
    (!title.is_empty()).then_some(title)
}

/// Whether `line` is a structured per-entry directive comment (`# keep:`,
/// `# route:`, `# blocker:`, `# moved:`) that travels with the entry below it.
pub fn is_directive_comment(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with('#') || trimmed.starts_with("###") || entry(trimmed).is_some() {
        return false;
    }
    let body = trimmed.trim_start_matches('#').trim_start();
    ["keep:", "route:", "blocker:", "moved:"]
        .iter()
        .any(|prefix| {
            body.get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
}

/// Built-in short names for `# route: <value>` in a build list; dotted CVMFS
/// repository names (`software.eessi.io`, `software.example.org`) are also accepted.
pub const BUILD_LIST_ROUTES: &[&str] = &[
    "eessi",
    "cvmfs",
    "site",
    "surf",
    "gpfs",
    "noarch",
    "software.eessi.io",
];

fn is_valid_route_token(route: &str) -> bool {
    if BUILD_LIST_ROUTES.contains(&route) {
        return true;
    }
    route.contains('.')
        && !route.starts_with('.')
        && !route.ends_with('.')
        && !route.contains("..")
        && route
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// A `# keep: <ticket> <reason>` annotation on a build-list entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KeepDirective {
    /// 1-based line number of the directive.
    pub line: usize,
    /// Issue or ticket identifier (`SITE-1234`, `issue-42`).
    pub ticket: String,
    /// Explanation of why the site shadows the baseline package.
    pub reason: String,
}

/// A `# blocker: <ticket> <reason>` annotation on a build-list entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BlockerDirective {
    /// 1-based line number of the directive.
    pub line: usize,
    /// Upstream PR or issue identifier blocking migration.
    pub ticket: String,
    /// Explanation of what blocks moving the line off the site build list.
    pub reason: String,
}

/// A `# moved: <ledger-record-id> [destination]` annotation on a commented-out entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MovedDirective {
    /// 1-based line number of the directive.
    pub line: usize,
    /// 64-character lowercase hex SHA-256 ledger record id.
    pub record_id: String,
    /// Optional target repository or stack (`software.example.org`, `software.eessi.io`).
    pub destination: Option<String>,
}

/// A malformed or misplaced build-list directive.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DirectiveProblem {
    /// 1-based line number in the build list.
    pub line: usize,
    /// Associated easyconfig filename, or `"<directive>"` when orphan.
    pub file: String,
    /// Associated package name, or `"<directive>"` when orphan.
    pub name: String,
    /// Explanation of why the directive was rejected.
    pub detail: String,
}

/// One build-list entry (active or commented out) together with any
/// `# keep:`, `# route:`, `# blocker:`, or `# moved:` directives attached to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotatedBuildListEntry {
    /// 1-based line number of the `.eb` line in the build list.
    pub line: usize,
    /// Easyconfig filename as written.
    pub file: String,
    /// Flags on the `.eb` line (before any inline `#` comment).
    pub flags: Vec<String>,
    /// Whether the `.eb` line itself is commented out with `#`.
    pub commented: bool,
    /// Attached `# keep: <ticket> <reason>`.
    pub keep: Option<KeepDirective>,
    /// Attached `# route: <route>` (normalized to lowercase).
    pub route: Option<String>,
    /// Attached `# blocker: <ticket> <reason>`.
    pub blocker: Option<BlockerDirective>,
    /// Attached `# moved: <record-id> [destination]`.
    pub moved: Option<MovedDirective>,
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Default)]
struct PendingDirectives {
    keep: Option<KeepDirective>,
    route: Option<(usize, String)>,
    blocker: Option<BlockerDirective>,
    moved: Option<MovedDirective>,
    errors: Vec<(usize, String)>,
}

impl PendingDirectives {
    fn is_empty(&self) -> bool {
        self.keep.is_none()
            && self.route.is_none()
            && self.blocker.is_none()
            && self.moved.is_none()
            && self.errors.is_empty()
    }

    fn flush_orphans(&mut self, problems: &mut Vec<DirectiveProblem>) {
        for (line, detail) in self.errors.drain(..) {
            problems.push(DirectiveProblem {
                line,
                file: "<directive>".into(),
                name: "<directive>".into(),
                detail,
            });
        }
        if let Some(keep) = self.keep.take() {
            problems.push(DirectiveProblem {
                line: keep.line,
                file: "<directive>".into(),
                name: "<directive>".into(),
                detail: "orphan # keep: directive has no following .eb entry".into(),
            });
        }
        if let Some((line, _)) = self.route.take() {
            problems.push(DirectiveProblem {
                line,
                file: "<directive>".into(),
                name: "<directive>".into(),
                detail: "orphan # route: directive has no following .eb entry".into(),
            });
        }
        if let Some(blocker) = self.blocker.take() {
            problems.push(DirectiveProblem {
                line: blocker.line,
                file: "<directive>".into(),
                name: "<directive>".into(),
                detail: "orphan # blocker: directive has no following .eb entry".into(),
            });
        }
        if let Some(moved) = self.moved.take() {
            problems.push(DirectiveProblem {
                line: moved.line,
                file: "<directive>".into(),
                name: "<directive>".into(),
                detail: "orphan # moved: directive has no following commented .eb entry".into(),
            });
        }
    }

    fn parse_comment_body(&mut self, line_no: usize, body: &str) {
        let trimmed = body.trim();
        let Some((tag, rest)) = trimmed.split_once(':') else {
            return;
        };
        let rest = rest.trim();
        match tag.to_ascii_lowercase().as_str() {
            "keep" => {
                let mut words = rest.split_whitespace();
                let Some(ticket) = words.next() else {
                    self.errors.push((
                        line_no,
                        "malformed # keep: directive; expected '# keep: <ticket> <reason>'".into(),
                    ));
                    return;
                };
                let reason = words.collect::<Vec<_>>().join(" ");
                if reason.is_empty() {
                    self.errors.push((
                        line_no,
                        format!(
                            "malformed # keep: directive (ticket={ticket}); expected '# keep: <ticket> <reason>'"
                        ),
                    ));
                    return;
                }
                self.keep = Some(KeepDirective {
                    line: line_no,
                    ticket: ticket.to_string(),
                    reason,
                });
            }
            "blocker" => {
                let mut words = rest.split_whitespace();
                let Some(ticket) = words.next() else {
                    self.errors.push((
                        line_no,
                        "malformed # blocker: directive; expected '# blocker: <ticket> <reason>'"
                            .into(),
                    ));
                    return;
                };
                let reason = words.collect::<Vec<_>>().join(" ");
                if reason.is_empty() {
                    self.errors.push((
                        line_no,
                        format!(
                            "malformed # blocker: directive (ticket={ticket}); expected '# blocker: <ticket> <reason>'"
                        ),
                    ));
                    return;
                }
                self.blocker = Some(BlockerDirective {
                    line: line_no,
                    ticket: ticket.to_string(),
                    reason,
                });
            }
            "route" => {
                let mut words = rest.split_whitespace();
                let Some(route_raw) = words.next() else {
                    self.errors.push((
                        line_no,
                        format!(
                            "malformed # route: directive; expected one of {}",
                            BUILD_LIST_ROUTES.join(", ")
                        ),
                    ));
                    return;
                };
                let route_norm = route_raw.to_ascii_lowercase();
                if !is_valid_route_token(&route_norm) {
                    self.errors.push((
                        line_no,
                        format!(
                            "unknown # route: {route_raw}; expected one of {} or a repository domain",
                            BUILD_LIST_ROUTES.join(", ")
                        ),
                    ));
                    return;
                }
                self.route = Some((line_no, route_norm));
            }
            "moved" => {
                let mut words = rest.split_whitespace();
                let Some(record_id) = words.next() else {
                    self.errors.push((
                        line_no,
                        "malformed # moved: directive; expected '# moved: <64-hex-ledger-id> [destination]'"
                            .into(),
                    ));
                    return;
                };
                if !is_hex64(record_id) {
                    self.errors.push((
                        line_no,
                        format!(
                            "malformed # moved: id={record_id}; expected a 64-character lowercase hex ledger record id"
                        ),
                    ));
                    return;
                }
                let destination = {
                    let rem = words.collect::<Vec<_>>().join(" ");
                    (!rem.is_empty()).then_some(rem)
                };
                self.moved = Some(MovedDirective {
                    line: line_no,
                    record_id: record_id.to_string(),
                    destination,
                });
            }
            _ => {}
        }
    }
}

/// Split an `.eb` entry body (after any leading `#` if commented out) into
/// `(file, flags, optional_inline_comment)`.
fn split_entry_and_inline_comment(body: &str) -> Option<(String, Vec<String>, Option<&str>)> {
    let (code, inline_comment) = match body.find('#') {
        Some(idx) => (body[..idx].trim(), Some(body[idx + 1..].trim())),
        None => (body.trim(), None),
    };
    let mut words = code.split_whitespace();
    let file = words.next()?;
    if !file.ends_with(".eb") {
        return None;
    }
    let flags = words.map(str::to_string).collect();
    Some((file.to_string(), flags, inline_comment))
}

fn parse_single_line_moved(
    line_no: usize,
    body: &str,
) -> Option<Result<AnnotatedBuildListEntry, DirectiveProblem>> {
    let trimmed = body.trim();
    let (tag, rest) = trimmed.split_once(':')?;
    if !tag.trim().eq_ignore_ascii_case("moved") {
        return None;
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    let eb_idx = words
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, w)| w.ends_with(".eb").then_some(i))?;
    let record_id = words[0];
    let file = words[eb_idx].to_string();
    let pkg_name = package_name(&file).unwrap_or(&file).to_string();
    if !is_hex64(record_id) {
        return Some(Err(DirectiveProblem {
            line: line_no,
            file,
            name: pkg_name,
            detail: format!(
                "malformed # moved: id={record_id}; expected a 64-character lowercase hex ledger record id"
            ),
        }));
    }
    let destination = (eb_idx > 1).then(|| words[1..eb_idx].join(" "));
    let flags = words[eb_idx + 1..]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    Some(Ok(AnnotatedBuildListEntry {
        line: line_no,
        file,
        flags,
        commented: true,
        keep: None,
        route: None,
        blocker: None,
        moved: Some(MovedDirective {
            line: line_no,
            record_id: record_id.to_string(),
            destination,
        }),
    }))
}

/// Parse a build list into entries (active and commented-out) with their
/// attached `# keep:`, `# route:`, `# blocker:`, and `# moved:` annotations,
/// plus any directive validation problems.
pub fn parse_annotated_build_list(
    text: &str,
) -> (Vec<AnnotatedBuildListEntry>, Vec<DirectiveProblem>) {
    let mut entries = Vec::new();
    let mut problems = Vec::new();
    let mut pending = PendingDirectives::default();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if !pending.is_empty() {
                pending.flush_orphans(&mut problems);
            }
            continue;
        }
        if header(trimmed).is_some() {
            if !pending.is_empty() {
                pending.flush_orphans(&mut problems);
            }
            continue;
        }
        let commented = trimmed.starts_with('#');
        let body = if commented {
            trimmed.trim_start_matches('#').trim()
        } else {
            trimmed
        };
        if let Some((file, flags, inline_comment)) = split_entry_and_inline_comment(body) {
            if let Some(inline) = inline_comment {
                pending.parse_comment_body(line_no, inline);
            }
            let pkg_name = package_name(&file).unwrap_or(&file).to_string();
            for (_, detail) in pending.errors.drain(..) {
                problems.push(DirectiveProblem {
                    line: line_no,
                    file: file.clone(),
                    name: pkg_name.clone(),
                    detail,
                });
            }
            let keep = pending.keep.take();
            let route = pending.route.take().map(|(_, r)| r);
            let blocker = pending.blocker.take();
            let moved = pending.moved.take();

            if !commented && moved.is_some() {
                problems.push(DirectiveProblem {
                    line: line_no,
                    file: file.clone(),
                    name: pkg_name.clone(),
                    detail:
                        "active build-list line carries # moved:; comment the line out once moved"
                            .into(),
                });
            }
            if commented && (keep.is_some() || blocker.is_some()) {
                problems.push(DirectiveProblem {
                    line: line_no,
                    file: file.clone(),
                    name: pkg_name.clone(),
                    detail:
                        "commented-out build-list line carries # keep: or # blocker:; uncomment the line or replace with # moved:"
                            .into(),
                });
            }
            entries.push(AnnotatedBuildListEntry {
                line: line_no,
                file,
                flags,
                commented,
                keep,
                route,
                blocker,
                moved,
            });
            continue;
        }
        if commented {
            if let Some(single) = parse_single_line_moved(line_no, body) {
                if !pending.is_empty() {
                    pending.flush_orphans(&mut problems);
                }
                match single {
                    Ok(entry) => entries.push(entry),
                    Err(problem) => problems.push(problem),
                }
            } else if is_directive_comment(trimmed) {
                pending.parse_comment_body(line_no, body);
            } else if !pending.is_empty() {
                pending.flush_orphans(&mut problems);
            }
        }
    }
    if !pending.is_empty() {
        pending.flush_orphans(&mut problems);
    }
    (entries, problems)
}

/// Whether a build-list line's flags bind it to a site/noarch installpath or
/// site-specific EasyBuild hook (`--installpath*`, `--hook*`, local `--include-easyblocks`).
pub fn has_site_only_flags(flags: &[String]) -> bool {
    flags.iter().any(|flag| {
        let key = flag.split('=').next().unwrap_or(flag);
        matches!(
            key,
            "--installpath"
                | "--installpath-software"
                | "--installpath-modules"
                | "--hook"
                | "--hooks"
                | "--include-easyblocks"
        )
    })
}

/// Whether a build-list line's flags place it in a `noarch` tree.
pub fn has_noarch_installpath(flags: &[String]) -> bool {
    let mut index = 0;
    while index < flags.len() {
        let flag = &flags[index];
        let (key, val) = match flag.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (
                flag.as_str(),
                flags
                    .get(index + 1)
                    .map(String::as_str)
                    .filter(|next| !next.starts_with('-')),
            ),
        };
        if matches!(
            key,
            "--installpath" | "--installpath-software" | "--installpath-modules"
        ) && val.is_some_and(|v| v.contains("noarch"))
        {
            return true;
        }
        index += 1;
    }
    false
}

/// Extract the EasyBuild easystack `options:` map from a build-list line's flags,
/// stripping Jenkins pipeline-only flags (`--include-systems`, `--exclude-systems`,
/// `--rebuild`, `-f`, `--force`, `--installpath*`, `--hook*`, `--include-easyblocks`).
pub fn easystack_options_from_flags(
    flags: &[String],
) -> std::collections::BTreeMap<String, String> {
    let mut map = std::collections::BTreeMap::new();
    let mut index = 0;
    while index < flags.len() {
        let flag = &flags[index];
        if matches!(flag.as_str(), "-f" | "--force" | "--rebuild") {
            index += 1;
            continue;
        }
        let Some(stripped) = flag.strip_prefix("--") else {
            index += 1;
            continue;
        };
        let (key, value) = if let Some((k, v)) = stripped.split_once('=') {
            (k, v.to_string())
        } else if index + 1 < flags.len() && !flags[index + 1].starts_with('-') {
            index += 1;
            (stripped, flags[index].clone())
        } else {
            (stripped, "true".to_string())
        };
        if matches!(
            key,
            "include-systems"
                | "exclude-systems"
                | "rebuild"
                | "force"
                | "installpath"
                | "installpath-software"
                | "installpath-modules"
                | "hook"
                | "hooks"
                | "include-easyblocks"
        ) {
            index += 1;
            continue;
        }
        map.insert(key.to_string(), value);
        index += 1;
    }
    map
}

/// Read the sections of a build list, in file order.
pub fn parse_sections(text: &str) -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    for line in text.lines() {
        if let Some(title) = header(line) {
            sections.push(Section {
                title: title.to_string(),
                packages: Vec::new(),
            });
        } else if let (Some((file, _)), Some(section)) = (entry(line), sections.last_mut()) {
            if let Some(name) = package_name(file) {
                if !section.packages.iter().any(|p| p == name) {
                    section.packages.push(name.to_string());
                }
            }
        }
    }
    sections
}

/// Regroup the entries of `list` under the sections a previous list files
/// their packages in. Each entry line is kept as written, commented out or
/// not and with its flags; within a section entries keep their order in
/// `list`. Structured directive comments (`# keep:`, `# route:`, `# blocker:`,
/// `# moved:`) immediately above an entry stay attached to that entry.
/// Entries whose package no section names go under `unfiled`, last.
/// The comment block before the first entry of `list` stays on top; other
/// comments and headers of `list` are dropped.
pub fn group_by_sections(list: &str, sections: &[Section], unfiled: &str) -> String {
    let mut preamble = Vec::new();
    let mut grouped: Vec<Vec<&str>> = vec![Vec::new(); sections.len() + 1];
    let mut pending_directives: Vec<&str> = Vec::new();
    let mut seen_entry = false;
    for line in list.lines() {
        let trimmed = line.trim_end();
        let Some((file, _)) = entry(trimmed) else {
            if is_directive_comment(trimmed) {
                pending_directives.push(trimmed);
                continue;
            }
            if !seen_entry && header(trimmed).is_none() {
                preamble.append(&mut pending_directives);
                preamble.push(trimmed);
            } else {
                pending_directives.clear();
            }
            continue;
        };
        seen_entry = true;
        let slot = package_name(file)
            .and_then(|name| {
                sections
                    .iter()
                    .position(|s| s.packages.iter().any(|p| p == name))
            })
            .unwrap_or(sections.len());
        grouped[slot].append(&mut pending_directives);
        grouped[slot].push(trimmed);
    }
    while preamble.last().is_some_and(|l| l.is_empty()) {
        preamble.pop();
    }
    let mut out = String::new();
    for line in &preamble {
        out.push_str(line);
        out.push('\n');
    }
    let titles = sections.iter().map(|s| s.title.as_str()).chain([unfiled]);
    for (title, lines) in titles.zip(&grouped) {
        if lines.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("#### {title} ####\n"));
        for line in lines {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Toolchain;

    fn pkg(name: &str, path: &str, suffix: Option<&str>) -> LockPackage {
        LockPackage {
            name: name.into(),
            version: "1".into(),
            toolchain: Toolchain {
                name: "foss".into(),
                version: "2026.1".into(),
            },
            versionsuffix: suffix.map(str::to_string),
            easyconfig_path: path.into(),
        }
    }

    const PREVIOUS: &str = "#### MPI ####\n\
OpenMPI-5.0.8-GCC-14.3.0.eb --hooks=/sw/hooks/mpi_hook.py --include-easyblocks=/sw/eb/openmpi.py --from-commit=953321cef7def8a07ac690c9c528ce859f3e9702\n\
hwloc-CUDA-2.11.2-GCCcore-14.2.0-CUDA-12.8.0.eb --skip-sanity-check\n\
hwloc-2.11.2-GCCcore-14.2.0.eb\n\
\n\
impi-2021.15.0-intel-compilers-2025.1.1.eb --accept-eula-for=Intel-oneAPI --ignore-test-failure\n";

    #[test]
    fn a_build_list_is_read_without_comments_or_blank_lines() {
        let lines = parse_build_list(PREVIOUS);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0].file, "OpenMPI-5.0.8-GCC-14.3.0.eb");
        assert_eq!(lines[0].flags.len(), 3);
    }

    #[test]
    fn site_flags_carry_and_revision_flags_do_not() {
        let previous = parse_build_list(PREVIOUS);
        assert_eq!(
            carried_flags(&previous, "OpenMPI"),
            [
                "--hooks=/sw/hooks/mpi_hook.py",
                "--include-easyblocks=/sw/eb/openmpi.py"
            ]
        );
        assert_eq!(
            carried_flags(&previous, "impi"),
            ["--accept-eula-for=Intel-oneAPI"]
        );
        // hwloc is not hwloc-CUDA, and the CUDA build's sanity-check skip stays behind.
        assert!(carried_flags(&previous, "hwloc").is_empty());
        assert!(carried_flags(&previous, "hwloc-CUDA").is_empty());
    }

    #[test]
    fn cuda_modules_are_restricted_to_the_gpu_systems() {
        let options = JenkinsOptions {
            previous: parse_build_list(PREVIOUS),
            gpu_systems: vec!["gpu-a".into(), "gpu-b".into()],
            only: None,
        };
        let packages = [
            pkg("OpenMPI", "o/OpenMPI/OpenMPI-5.0.10-GCC-15.2.0.eb", None),
            pkg(
                "GROMACS",
                "g/GROMACS/GROMACS-2026.3-foss-2026.1-CUDA-13.0.2.eb",
                Some("-CUDA-13.0.2"),
            ),
            pkg("ghost", "", None),
        ];
        let text = format_build_list(&packages, &options).unwrap();
        assert_eq!(
            text,
            "OpenMPI-5.0.10-GCC-15.2.0.eb --hooks=/sw/hooks/mpi_hook.py --include-easyblocks=/sw/eb/openmpi.py\n\
GROMACS-2026.3-foss-2026.1-CUDA-13.0.2.eb --include-systems=gpu-a,gpu-b\n"
        );
    }

    #[test]
    fn a_filename_names_its_package_up_to_the_version() {
        assert_eq!(
            package_name("hwloc-CUDA-2.11.2-GCCcore-14.2.0-CUDA-12.8.0.eb"),
            Some("hwloc-CUDA")
        );
        assert_eq!(package_name("GCCcore-14.2.0.eb"), Some("GCCcore"));
        assert_eq!(package_name("tbb-v2021.5.0-GCCcore-11.3.0.eb"), Some("tbb"));
        assert_eq!(package_name("notarecipe.eb"), None);
    }

    #[test]
    fn only_the_named_roots_are_written() {
        let options = JenkinsOptions {
            only: Some(vec!["GROMACS".into()]),
            ..JenkinsOptions::default()
        };
        let packages = [
            pkg("OpenMPI", "o/OpenMPI/OpenMPI-5.0.10-GCC-15.2.0.eb", None),
            pkg("GROMACS", "g/GROMACS/GROMACS-2026.3-foss-2026.1.eb", None),
        ];
        assert_eq!(
            format_build_list(&packages, &options).unwrap(),
            "GROMACS-2026.3-foss-2026.1.eb\n"
        );
    }

    const SECTIONED: &str = "#### Basic Compilers ####\n\
GCC-14.2.0.eb\n\
## Todo: not a header\n\
### MPI Libraries ###\n\
# OpenMPI-5.0.7-GCC-14.2.0.eb --hooks=/sw/hooks/mpi_hook.py\n\
#### Chemistry ####\n\
GROMACS-2025.2-foss-2025a.eb\n\
CP2K-2025.1-foss-2025a.eb\n";

    #[test]
    fn sections_keep_commented_entries_and_skip_remarks() {
        let sections = parse_sections(SECTIONED);
        let titles: Vec<&str> = sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, ["Basic Compilers", "MPI Libraries", "Chemistry"]);
        assert_eq!(sections[0].packages, ["GCC"]);
        assert_eq!(sections[1].packages, ["OpenMPI"]);
        assert_eq!(sections[2].packages, ["GROMACS", "CP2K"]);
    }

    #[test]
    fn a_list_regroups_under_the_previous_sections() {
        let sections = parse_sections(SECTIONED);
        let list = "# Site-2026 header\n\
#\n\
#### 2. Closure ####\n\
# CP2K-2026.1-foss-2026.1.eb\n\
# GROMACS-2026.3-foss-2026.1.eb --hooks=/sw/hooks/x.py\n\
#### 3. Carried ####\n\
# OpenMPI-5.0.10-GCC-15.2.0.eb\n\
# SeisSol-1.3.1-foss-2026.1.eb\n";
        assert_eq!(
            group_by_sections(list, &sections, "New in this generation"),
            "# Site-2026 header\n\
#\n\
\n\
#### MPI Libraries ####\n\
# OpenMPI-5.0.10-GCC-15.2.0.eb\n\
\n\
#### Chemistry ####\n\
# CP2K-2026.1-foss-2026.1.eb\n\
# GROMACS-2026.3-foss-2026.1.eb --hooks=/sw/hooks/x.py\n\
\n\
#### New in this generation ####\n\
# SeisSol-1.3.1-foss-2026.1.eb\n"
        );
    }

    #[test]
    fn group_by_sections_preserves_directives_above_entries() {
        let sections = parse_sections(SECTIONED);
        let list = "# keep: SITE-1234 site-tuned MPI hook\n\
OpenMPI-5.0.10-GCC-15.2.0.eb --hooks=/sw/hooks/mpi_hook.py\n\
# route: cvmfs\n\
# blocker: PR-99 waiting on upstream merge\n\
GROMACS-2026.3-foss-2026.1.eb\n";
        assert_eq!(
            group_by_sections(list, &sections, "New in this generation"),
            "#### MPI Libraries ####\n\
# keep: SITE-1234 site-tuned MPI hook\n\
OpenMPI-5.0.10-GCC-15.2.0.eb --hooks=/sw/hooks/mpi_hook.py\n\
\n\
#### Chemistry ####\n\
# route: cvmfs\n\
# blocker: PR-99 waiting on upstream merge\n\
GROMACS-2026.3-foss-2026.1.eb\n"
        );
    }

    #[test]
    fn parse_annotated_build_list_parses_keep_route_blocker_and_moved() {
        let rid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let text = format!(
            "#### Chemistry ####\n\
# keep: SITE-100 custom site MPI tuning\n\
# route: gpfs\n\
OpenMPI-5.0.8-GCC-14.3.0.eb --hooks=/opt/site/hooks/mpi.py\n\
# route: cvmfs\n\
# blocker: PR-42 waiting on Stratum 0 merge\n\
GROMACS-2025.2-foss-2025a.eb --from-commit=953321cef7def8a07ac690c9c528ce859f3e9702 --include-systems=x86_64\n\
# moved: {rid} software.example.org\n\
# CP2K-2025.1-foss-2025a.eb --include-systems=x86_64\n\
# moved: {rid} software.eessi.io hwloc-2.11.2-GCCcore-14.2.0.eb\n"
        );
        let (entries, problems) = parse_annotated_build_list(&text);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].file, "OpenMPI-5.0.8-GCC-14.3.0.eb");
        assert!(!entries[0].commented);
        assert_eq!(
            entries[0].keep.as_ref().map(|k| k.ticket.as_str()),
            Some("SITE-100")
        );
        assert_eq!(entries[0].route.as_deref(), Some("gpfs"));

        assert_eq!(entries[1].file, "GROMACS-2025.2-foss-2025a.eb");
        assert_eq!(entries[1].route.as_deref(), Some("cvmfs"));
        assert_eq!(
            entries[1].blocker.as_ref().map(|b| b.ticket.as_str()),
            Some("PR-42")
        );
        let opts = easystack_options_from_flags(&entries[1].flags);
        assert_eq!(
            opts.get("from-commit").map(String::as_str),
            Some("953321cef7def8a07ac690c9c528ce859f3e9702")
        );
        assert!(!opts.contains_key("include-systems"));

        assert_eq!(entries[2].file, "CP2K-2025.1-foss-2025a.eb");
        assert!(entries[2].commented);
        assert_eq!(
            entries[2].moved.as_ref().map(|m| m.record_id.as_str()),
            Some(rid)
        );
        assert_eq!(
            entries[2]
                .moved
                .as_ref()
                .and_then(|m| m.destination.as_deref()),
            Some("software.example.org")
        );

        assert_eq!(entries[3].file, "hwloc-2.11.2-GCCcore-14.2.0.eb");
        assert!(entries[3].commented);
        assert_eq!(
            entries[3]
                .moved
                .as_ref()
                .and_then(|m| m.destination.as_deref()),
            Some("software.eessi.io")
        );
    }

    /// Easyconfig file names that would add `eb` words or lines to a list.
    const HOSTILE_NAMES: &[&str] = &[
        "a b.eb",
        "x.eb\n--hooks=h.py.eb",
        "-x.eb",
        "a\tb.eb",
        "it's.eb",
        "a\"b.eb",
    ];

    #[test]
    fn a_hostile_file_name_is_refused_and_named() {
        for name in HOSTILE_NAMES {
            let path = format!("t/Tool/{name}");
            let packages = [
                pkg("OpenMPI", "o/OpenMPI/OpenMPI-5.0.10-GCC-15.2.0.eb", None),
                pkg("Tool", &path, None),
            ];
            let error = format_build_list(&packages, &JenkinsOptions::default()).unwrap_err();
            let text = error.to_string();
            assert!(text.contains(&format!("{path:?}")), "{text}");
            assert!(
                text.contains("cannot be written into a build list"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_file_name_that_does_not_end_in_eb_is_left_out() {
        let packages = [
            pkg("OpenMPI", "o/OpenMPI/OpenMPI-5.0.10-GCC-15.2.0.eb", None),
            pkg("Tool", "t/Tool/x.eb\n--hooks=h.py", None),
        ];
        assert_eq!(
            format_build_list(&packages, &JenkinsOptions::default()).unwrap(),
            "OpenMPI-5.0.10-GCC-15.2.0.eb\n"
        );
    }

    #[test]
    fn a_gpu_system_that_is_not_one_word_is_refused() {
        let packages = [pkg(
            "GROMACS",
            "g/GROMACS/GROMACS-2026.3-foss-2026.1-CUDA-13.0.2.eb",
            Some("-CUDA-13.0.2"),
        )];
        for system in ["gpu-a --hooks=/home/alice/h.py", "gpu-a\n-x.eb", "gpu'a"] {
            let options = JenkinsOptions {
                gpu_systems: vec![system.into()],
                ..JenkinsOptions::default()
            };
            let error = format_build_list(&packages, &options).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("cannot be written into a build list"),
                "{error}"
            );
        }
    }
}
