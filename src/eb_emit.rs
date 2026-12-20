//! Emit next-generation EasyBuild easyconfigs from an existing recipe.
//!
//! Surgical assignment/list rewrites: only `toolchain`, optional application
//! `version`, and named dependency / build-dependency version fields change.
//! All other source bytes stay verbatim.
//!
//! Dependency versions are supplied by the canonical package solver. This
//! module only applies the resulting lock to the source recipe.

use crate::domain::Toolchain;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EmitError {
    #[error("missing name = ... in source easyconfig")]
    MissingName,
    #[error("missing version = ... in source easyconfig (and no --version override)")]
    MissingVersion,
    #[error("missing toolchain = {{...}} in source easyconfig")]
    MissingToolchain,
    #[error("rewrite failed: {0}")]
    Rewrite(String),
}

/// Parameters for producing a next-generation easyconfig.
#[derive(Debug, Clone)]
pub struct EmitParams {
    /// Target toolchain generation (always rewritten).
    pub toolchain: Toolchain,
    /// Optional new application version; when `None`, source `version` is kept.
    pub version: Option<String>,
    /// Per-dependency (and build-dependency) version overrides keyed by package name.
    ///
    /// If the override string starts with a supported comparison operator, it
    /// replaces the entire version field of matching tuples.
    /// Otherwise the operator already present on the source version (if any) is
    /// preserved and only the version token is replaced.
    pub dep_versions: HashMap<String, String>,
    /// Solver-selected dependency toolchains keyed by package name.
    /// Explicit tuples are retargeted, and selections outside the output
    /// hierarchy are made explicit in otherwise implicit tuples.
    pub dep_toolchains: HashMap<String, Toolchain>,
    /// Solver-selected dependency versionsuffixes keyed by package name, for
    /// the selections whose suffix differs from what the recipe states: a
    /// generation may carry `ANTLR` only as its `-Java-21` build.
    pub dep_versionsuffixes: HashMap<String, String>,
    /// The target toolchain's hierarchy, lowest level first, as the caller
    /// derived it from the tree. A dependency at a level inside this needs no
    /// explicit toolchain, because EasyBuild's own search finds it: `Cython`
    /// at GCCcore is an ordinary dependency of a gompi recipe and upstream
    /// writes it bare. Empty means "not known", and the old naming rule
    /// applies.
    pub hierarchy: Vec<Toolchain>,
    /// New sha256 for the source tarball, used only when `version` changes.
    /// When `None` and the version changes, the source checksum entry's key
    /// is still renamed to the new versioned tarball name, and a stale hash
    /// value is cleared so the old archive's digest cannot be shipped as if
    /// it named the new tarball. A warning tells the caller to inject.
    pub source_checksum: Option<String>,
}

/// Result of a next-generation emit: rewritten text and conventional basename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitResult {
    pub text: String,
    /// EasyBuild filename: `{name}-{version}-{toolchain_name}-{toolchain_version}.eb`,
    /// or `{name}-{version}.eb` for the system toolchain.
    pub filename: String,
    /// Human-readable warnings about content that was not (or could not be)
    /// safely rewritten, e.g. a stale source checksum or an unreviewed patch
    /// set after a version bump. Callers should surface these to the user.
    pub warnings: Vec<String>,
}

/// Derive the conventional EasyBuild easyconfig basename.
///
/// Shape: `{name}-{version}-{toolchain}-{toolchain_version}{versionsuffix}.eb`.
/// `det_full_ec_version` drops the toolchain when `is_system_toolchain` is
/// true, so a system (or the older `dummy`) toolchain is
/// `{name}-{version}{versionsuffix}.eb` with no `-system-system`.
/// `versionsuffix` already carries its own leading separator (`-ACC`,
/// `-CUDA-12.8.0`), so it is appended verbatim; pass `None` when the recipe
/// declares none. A recipe whose `versionsuffix` still contains an unresolved
/// `%(...)s` template cannot be named from text alone, so callers pass `None`
/// and warn instead of emitting a filename with a literal template in it.
fn filename_piece(label: &str, value: &str, allow_empty: bool) -> Result<(), EmitError> {
    let unsafe_piece = (!allow_empty && value.is_empty())
        || value.contains(['/', '\\', '\0'])
        || value
            .split(['/', '\\'])
            .any(|part| part == "." || part == "..");
    if unsafe_piece {
        return Err(EmitError::Rewrite(format!(
            "{label} is not a single filename segment"
        )));
    }
    Ok(())
}

pub fn easyconfig_filename(
    name: &str,
    version: &str,
    toolchain: &Toolchain,
    versionsuffix: Option<&str>,
) -> Result<String, EmitError> {
    filename_piece("name", name, false)?;
    filename_piece("version", version, false)?;
    filename_piece("toolchain", &toolchain.name, false)?;
    filename_piece("toolchain version", &toolchain.version, true)?;
    let suffix = versionsuffix.unwrap_or("");
    if !suffix.is_empty() {
        filename_piece("versionsuffix", suffix, false)?;
    }
    if crate::hierarchy::is_system_toolchain(toolchain) {
        Ok(format!("{name}-{version}{suffix}.eb"))
    } else {
        Ok(format!(
            "{name}-{version}-{}-{}{suffix}.eb",
            toolchain.name, toolchain.version
        ))
    }
}

fn escape_py(text: &str, quote: char) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(quote);
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out
}

fn py_single(text: &str) -> String {
    format!("'{}'", escape_py(text, '\''))
}

fn version_is_delimited(key: &str, version: &str) -> bool {
    if version.is_empty() {
        return false;
    }
    let bytes = key.as_bytes();
    let needle = version.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = key[from..].find(version) {
        let at = from + rel;
        let before_ok = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let after = at + needle.len();
        let next = bytes.get(after).copied();
        let dotted_longer =
            next == Some(b'.') && bytes.get(after + 1).is_some_and(|c| c.is_ascii_digit());
        let after_ok = next.is_none_or(|byte| !byte.is_ascii_alphanumeric());
        if before_ok && after_ok && !dotted_longer {
            return true;
        }
        from = at + needle.len().max(1);
        if from >= key.len() {
            break;
        }
    }
    false
}

/// Whether a raw easyconfig value still holds an EasyBuild `%(key)s` template.
///
/// Templated values cannot be resolved by textual rewriting: `-CUDA-%(cudaver)s`
/// only becomes `-CUDA-12.8.0` once EasyBuild has the CUDA dependency in hand.
fn has_unresolved_template(value: &str) -> bool {
    // `%(name)s` templates, and positional `%s`/`%d` left by a `%` expression
    // that was not evaluated.
    value.contains("%(") || value.contains("%s") || value.contains("%d")
}

/// Resolve the templates a filename can be built from, using the recipe itself.
///
/// Only `%(cudaver)s` is resolvable this way, and only because EasyBuild derives
/// it from the CUDA dependency the recipe declares. Anything else is left in
/// place for the caller to warn about.
fn resolve_filename_templates(suffix: &str, text: &str) -> String {
    if !suffix.contains("%(cudaver)s") {
        return suffix.to_string();
    }
    match dependency_version(text, "CUDA") {
        Some(cudaver) => suffix.replace("%(cudaver)s", &cudaver),
        None => suffix.to_string(),
    }
}

/// The version of a named dependency, from a `('Name', 'version', ...)` tuple.
fn dependency_version(text: &str, name: &str) -> Option<String> {
    let pattern = format!(
        r#"\(\s*['"]{}['"]\s*,\s*['"]([^'"]+)['"]"#,
        regex::escape(name)
    );
    let re = regex::Regex::new(&pattern).ok()?;
    re.captures(text)
        .and_then(|caps| caps.get(1).map(|group| group.as_str().to_string()))
}

struct RepeatedArtifactRewrite {
    text: String,
    count: usize,
}

/// Rename every further `{'<name>-<old>.<ext>': '<sha256>'}` entry in the recipe.
///
/// The top-level `checksums` entry is rewritten by `rewrite_source_checksum`,
/// which renames its key to the new version, so it no longer matches here. What
/// is left is the copies: an `exts_list` extension whose `source_tmpl` is the
/// main tarball keeps its own checksum entry, and that entry is what turns a
/// version bump into a build-time checksum failure.
fn rewrite_repeated_artifact_checksums(
    src: &str,
    old_version: &str,
    new_version: &str,
    new_checksum: Option<&str>,
) -> Result<RepeatedArtifactRewrite, EmitError> {
    let mut text = src.to_string();
    let mut count = 0usize;
    for quote in ['\'', '"'] {
        let pattern = format!(
            r#"{q}(?P<key>[^{q}]*{ver}[^{q}]*\.(?:tar\.gz|tgz|tar\.xz|tar\.bz2|tar|zip)){q}(?P<sep>\s*:\s*){q}(?P<hash>[0-9a-fA-F]{{64}}){q}"#,
            q = regex::escape(&quote.to_string()),
            ver = regex::escape(old_version),
        );
        let re = regex::Regex::new(&pattern).map_err(|e| EmitError::Rewrite(e.to_string()))?;
        let mut replaced = 0usize;
        let package_name = assign_string_raw(&text, "name").unwrap_or_default();
        let out = re.replace_all(&text, |caps: &regex::Captures| {
            let Some(key_match) = caps.name("key") else {
                return caps
                    .get(0)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
            };
            let Some(sep_match) = caps.name("sep") else {
                return caps
                    .get(0)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
            };
            let key = key_match.as_str();
            let lower_name = package_name.to_ascii_lowercase();
            let file = key.rsplit(['/', '\\']).next().unwrap_or(key);
            let owns_key = file
                .to_ascii_lowercase()
                .starts_with(&format!("{lower_name}-"))
                || file
                    .to_ascii_lowercase()
                    .starts_with(&format!("{lower_name}_"))
                || key.contains("%(name)s")
                || key.contains("%(namelower)s");
            if !owns_key || !version_is_delimited(key, old_version) {
                return caps
                    .get(0)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
            }
            replaced += 1;
            let key = key.replacen(old_version, new_version, 1);
            let hash = new_checksum.unwrap_or("");
            let sep = sep_match.as_str();
            format!(
                "{quote}{}{quote}{sep}{quote}{}{quote}",
                escape_py(&key, quote),
                escape_py(hash, quote)
            )
        });
        text = out.into_owned();
        count += replaced;
    }
    Ok(RepeatedArtifactRewrite { text, count })
}

/// Emit next-generation easyconfig text and conventional filename from source text.
pub fn emit_next_generation(source: &str, params: &EmitParams) -> Result<EmitResult, EmitError> {
    let name = assign_string_raw(source, "name").ok_or(EmitError::MissingName)?;
    // A version may be computed rather than written as a literal: `Java`
    // builds one from its patch and build numbers. The text has no string to
    // read, so fall back to what parsing the recipe resolved it to.
    let source_version = assign_string_raw(source, "version").or_else(|| {
        crate::eb_parse::resolve_easyconfig_str(source)
            .ok()
            .map(|recipe| recipe.version)
    });
    let app_version = match &params.version {
        Some(v) => v.clone(),
        None => source_version.clone().ok_or(EmitError::MissingVersion)?,
    };

    // Ensure source has a toolchain assignment we can rewrite.
    if !source.lines().any(|l| {
        let t = l.trim();
        t.starts_with("toolchain") && t.contains('=')
    }) {
        return Err(EmitError::MissingToolchain);
    }

    // A version bump changes the source tarball name; a toolchain-only bump
    // (params.version == None, or explicitly set back to the source version)
    // does not, so checksums/patches stay untouched in that case.
    let version_changed =
        params.version.is_some() && source_version.as_deref() != Some(app_version.as_str());

    let mut text = source.to_string();
    text = rewrite_toolchain(&text, &params.toolchain)?;
    if params.version.is_some() {
        text = rewrite_string_assign(&text, "version", &app_version)?;
    }
    if !params.dep_versions.is_empty()
        || !params.dep_toolchains.is_empty()
        || !params.dep_versionsuffixes.is_empty()
    {
        let selections = Selections {
            versions: &params.dep_versions,
            toolchains: &params.dep_toolchains,
            versionsuffixes: &params.dep_versionsuffixes,
        };
        text = rewrite_dep_list_selections(
            &text,
            "dependencies",
            &selections,
            &params.toolchain,
            &params.hierarchy,
        )?;
        text = rewrite_dep_list_selections(
            &text,
            "builddependencies",
            &selections,
            &params.toolchain,
            &params.hierarchy,
        )?;
    }

    let mut warnings = Vec::new();
    if version_changed {
        if let Some(old_v) = source_version.as_deref() {
            let rewrite = rewrite_source_checksum(
                &text,
                old_v,
                &app_version,
                params.source_checksum.as_deref(),
            )?;
            text = rewrite.text;
            if let Some(note) = rewrite.note {
                warnings.push(note);
            }
            if rewrite.stale {
                warnings.push(format!(
                    "source checksum cleared after version bump {old_v} -> {app_version}: \
                     set --source-checksum <SHA256> or run `eb --inject-checksums` before building"
                ));
            }
            // An extension that unpacks the same tarball as the main source
            // carries its own copy of the entry, and `checksums` above is only
            // the top-level list. Left alone, the emitted recipe names the new
            // artifact through source_tmpl and checks the old one's hash, which
            // surfaces only when the extension is built.
            let repeated = rewrite_repeated_artifact_checksums(
                &text,
                old_v,
                &app_version,
                params.source_checksum.as_deref(),
            )?;
            text = repeated.text;
            if repeated.count > 0 && params.source_checksum.is_none() {
                warnings.push(format!(
                    "{} further checksum entr{} for the {old_v} artifact (in exts_list or a \
                     second source) had the key renamed and a stale digest cleared; \
                     set --source-checksum <SHA256> or run `eb --inject-checksums`",
                    repeated.count,
                    if repeated.count == 1 { "y" } else { "ies" }
                ));
            }
        }
        if let Some(old_v) = source_version.as_deref() {
            text = pin_patch_version_templates(&text, old_v)?;
        }
        if list_is_nonempty(&text, "patches") {
            warnings.push(format!(
                "patches were not modified for version bump to {app_version}: \
                 review patch applicability -- a version bump commonly needs a different patch set"
            ));
        }
        let git = rewrite_git_identity(&text, &app_version)?;
        text = git.text;
        warnings.extend(git.warnings);
    }

    // The rewritten text keeps whatever `versionsuffix` the source declared, so
    // the filename has to carry it too or the emitted basename disagrees with the
    // recipe it names (and with the name a build list refers to).
    // The parser evaluates what a raw read of the line cannot, such as
    // `'-lmax-%s-cp2k' % local_lmax`; the raw string is the fallback for a
    // recipe the parser refuses.
    let versionsuffix = crate::eb_parse::resolve_easyconfig_str(&text)
        .ok()
        .and_then(|r| r.versionsuffix)
        .or_else(|| assign_string_raw(&text, "versionsuffix"));
    // `%(cudaver)s` resolves from the CUDA dependency the recipe itself declares,
    // the same way EasyBuild resolves it, so a CUDA recipe still gets its
    // `-CUDA-<ver>` basename instead of colliding with its CPU sibling.
    let resolved_suffix = versionsuffix
        .as_deref()
        .map(|suffix| resolve_filename_templates(suffix, &text));
    let filename_suffix = match resolved_suffix.as_deref() {
        Some(suffix) if has_unresolved_template(suffix) => {
            warnings.push(format!(
                "versionsuffix {suffix:?} contains an unresolved template, so it is \
                 omitted from the emitted filename: rename the file to match the \
                 resolved suffix before building"
            ));
            None
        }
        other => other,
    };
    let filename = easyconfig_filename(&name, &app_version, &params.toolchain, filename_suffix)?;
    Ok(EmitResult {
        text,
        filename,
        warnings,
    })
}

struct GitRewrite {
    text: String,
    warnings: Vec<String>,
}

/// Clear git identity that named the previous version.
///
/// A version bump cannot keep the old commit hash: that hash is the previous
/// tarball. The new tag or commit is not invented here.
fn rewrite_git_identity(src: &str, new_version: &str) -> Result<GitRewrite, EmitError> {
    let mut text = src.to_string();
    let mut warnings = Vec::new();
    if assign_string_raw(&text, "local_commit_id").is_some() {
        text = rewrite_string_assign(&text, "local_commit_id", "")?;
        warnings.push(format!(
            "local_commit_id cleared after version bump to {new_version}: \
             set the new tag or commit, or run `eb --inject-checksums` on a git_config source"
        ));
    }
    let re = regex::Regex::new(r#"(?P<key>['"]commit['"])\s*:\s*['"][0-9a-fA-F]{7,40}['"]"#)
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    if re.is_match(&text) {
        text = re.replace_all(&text, "$key: ''").into_owned();
        warnings.push(format!(
            "git_config commit hash cleared after version bump to {new_version}: \
             set tag v{new_version} or the new commit"
        ));
    }
    Ok(GitRewrite { text, warnings })
}

/// Drop dependency tuples whose names are in `names` (case-insensitive).
///
/// Tuples may sit mid-line (`dependencies = [('Kept', '1'), ('Gone', '2')]`)
/// and the recipe spelling need not match the hole's case (`hdf5` vs `HDF5`).
pub fn remove_named_dependencies(src: &str, names: &[String]) -> Result<String, EmitError> {
    let mut text = src.to_string();
    for name in names {
        let pattern = format!(r#"\(\s*['"]{n}['"]"#, n = regex::escape(name));
        let re = regex::RegexBuilder::new(&pattern)
            .case_insensitive(true)
            .build()
            .map_err(|e| EmitError::Rewrite(e.to_string()))?;
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in re.find_iter(&text) {
            if position_is_in_comment(&text, m.start()) {
                continue;
            }
            let Some(tuple_end) = balanced_paren_end(&text, m.start()) else {
                continue;
            };
            let (start, end) = expand_tuple_with_comma(&text, m.start(), tuple_end);
            out.push_str(&text[last..start]);
            last = end;
        }
        out.push_str(&text[last..]);
        text = out;
    }
    Ok(text)
}

/// Index just after the `)` that closes the paren at `open`.
fn balanced_paren_end(src: &str, open: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if open >= bytes.len() || bytes[open] != b'(' {
        return None;
    }
    let mut depth = 0i32;
    let mut in_string: Option<u8> = None;
    let mut i = open;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(quote) = in_string {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                in_string = None;
            }
        } else {
            match c {
                b'\'' | b'"' => in_string = Some(c),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Consume a neighbouring comma so a one-line list stays valid Python.
fn expand_tuple_with_comma(src: &str, start: usize, end: usize) -> (usize, usize) {
    let before = src[..start].trim_end_matches([' ', '\t']);
    if before.ends_with(',') {
        return (before.len() - 1, end);
    }
    let after = src[end..].trim_start_matches([' ', '\t']);
    if let Some(rest) = after.strip_prefix(',') {
        return (start, src.len() - rest.len());
    }
    (start, end)
}

/// True when `idx` sits on a `#` comment of its line, outside a quoted string.
fn position_is_in_comment(src: &str, idx: usize) -> bool {
    let line_start = src[..idx].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let mut quote = None;
    let mut escaped = false;
    for byte in src[line_start..idx].bytes() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = Some(byte);
        } else if byte == b'#' {
            return true;
        }
    }
    false
}

/// Insert a runtime dependency tuple if that name is not already declared.
pub fn insert_runtime_dependency(
    src: &str,
    name: &str,
    version: &str,
) -> Result<String, EmitError> {
    let already = src.contains(&format!("('{name}'")) || src.contains(&format!("(\"{name}\""));
    if already {
        return Ok(src.to_string());
    }
    let line = format!("    ({}, {}),\n", py_single(name), py_single(version));
    if let Some(span) = find_list_span(src, "dependencies")? {
        return Ok(append_list_entry(src, span, &line));
    }
    if let Some(at) = src.find("\nmoduleclass") {
        let mut out = String::with_capacity(src.len() + line.len() + 32);
        out.push_str(&src[..at]);
        out.push_str("\n\ndependencies = [\n");
        out.push_str(&line);
        out.push_str("]\n");
        out.push_str(&src[at..]);
        return Ok(out);
    }
    let mut out = src.to_string();
    out.push_str("\n\ndependencies = [\n");
    out.push_str(&line);
    out.push_str("]\n");
    Ok(out)
}

/// Insert a build dependency tuple if that name is not already declared:
/// appended to `builddependencies`, or a new list before `dependencies`
/// (else before `moduleclass`). A one-line list becomes one entry per line.
pub fn insert_build_dependency(src: &str, name: &str, version: &str) -> Result<String, EmitError> {
    let already = src.contains(&format!("('{name}'")) || src.contains(&format!("(\"{name}\""));
    if already {
        return Ok(src.to_string());
    }
    let line = format!("    ({}, {}),\n", py_single(name), py_single(version));
    if let Some((open, close)) = find_list_span(src, "builddependencies")? {
        let body = &src[open..close];
        let entries = body.trim().trim_end_matches(',').trim();
        let rebuilt = if entries.is_empty() {
            format!("\n{line}")
        } else if body.contains('\n') {
            // The comma goes after the last entry's code, not into a comment
            // that follows it.
            return Ok(append_list_entry(src, (open, close), &line));
        } else {
            format!("\n    {entries},\n{line}")
        };
        return Ok(format!("{}{}{}", &src[..open], rebuilt, &src[close..]));
    }
    let block = format!("builddependencies = [\n{line}]\n");
    let anchor = regex::Regex::new(r"(?m)^dependencies[ \t]*=")
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let at = anchor
        .find(src)
        .map(|found| found.start())
        .or_else(|| src.find("\nmoduleclass").map(|at| at + 1));
    Ok(match at {
        // Keep the recipe's own spacing: a blank line above the anchor gets a
        // blank line below the new block too.
        Some(at) if src[..at].ends_with("\n\n") => {
            format!("{}{block}\n{}", &src[..at], &src[at..])
        }
        Some(at) => format!("{}{block}{}", &src[..at], &src[at..]),
        None => format!("{src}\n{block}"),
    })
}

/// Move `name` from the runtime `dependencies` list into `builddependencies`.
///
/// [`insert_build_dependency`] leaves a tuple that is already in the recipe
/// where it stands. A build-only requirement has to leave `dependencies`
/// first, then land on `builddependencies` at the version the solve selected.
pub fn move_dependency_to_build(src: &str, name: &str, version: &str) -> Result<String, EmitError> {
    let Some((open, close)) = find_list_span(src, "dependencies")? else {
        return insert_build_dependency(src, name, version);
    };
    let body = &src[open..close];
    let Some(stripped) = strip_named_tuple(body, name) else {
        return insert_build_dependency(src, name, version);
    };
    let text = format!("{}{}{}", &src[..open], stripped, &src[close..]);
    insert_build_dependency(&text, name, version)
}

/// Drop the first tuple whose name is `name` from a dependency-list body.
fn strip_named_tuple(body: &str, name: &str) -> Option<String> {
    let (start, end) = named_tuple_span(body, name)?;
    let bytes = body.as_bytes();
    let mut drop_from = start;
    let mut drop_to = end;
    let mut cursor = end;
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
        cursor += 1;
    }
    if cursor < bytes.len() && bytes[cursor] == b',' {
        drop_to = cursor + 1;
        if drop_to < bytes.len() && bytes[drop_to] == b'\n' {
            drop_to += 1;
        }
        let mut indent = start;
        while indent > 0 && matches!(bytes[indent - 1], b' ' | b'\t') {
            indent -= 1;
        }
        if indent < start && indent > 0 && bytes[indent - 1] == b'\n' {
            drop_from = indent;
        }
    } else {
        let mut indent = start;
        while indent > 0 && matches!(bytes[indent - 1], b' ' | b'\t') {
            indent -= 1;
        }
        if indent > 0 && bytes[indent - 1] == b',' {
            drop_from = indent - 1;
            while drop_from > 0 && matches!(bytes[drop_from - 1], b' ' | b'\t') {
                drop_from -= 1;
            }
        } else if indent < start && indent > 0 && bytes[indent - 1] == b'\n' {
            drop_from = indent;
            if drop_to < bytes.len() && bytes[drop_to] == b'\n' {
                drop_to += 1;
            }
        }
    }
    let mut out = String::with_capacity(body.len());
    out.push_str(&body[..drop_from]);
    out.push_str(&body[drop_to..]);
    Some(out)
}

fn named_tuple_span(body: &str, name: &str) -> Option<(usize, usize)> {
    let single = format!("'{name}'");
    let double = format!("\"{name}\"");
    let bytes = body.as_bytes();
    let mut index = 0;
    let mut in_string: Option<u8> = None;
    let mut in_comment = false;
    while index < bytes.len() {
        let character = bytes[index];
        if in_comment {
            if character == b'\n' {
                in_comment = false;
            }
            index += 1;
            continue;
        }
        if let Some(quote) = in_string {
            if character == b'\\' {
                index += 2;
                continue;
            }
            if character == quote {
                in_string = None;
            }
            index += 1;
            continue;
        }
        match character {
            b'\'' | b'"' => {
                in_string = Some(character);
                index += 1;
            }
            b'#' => {
                in_comment = true;
                index += 1;
            }
            b'(' => {
                let rest = body[index + 1..].trim_start();
                if rest.starts_with(&single) || rest.starts_with(&double) {
                    let mut depth = 0i32;
                    let mut cursor = index;
                    let mut inner_string: Option<u8> = None;
                    let mut inner_comment = false;
                    while cursor < bytes.len() {
                        let next = bytes[cursor];
                        if inner_comment {
                            if next == b'\n' {
                                inner_comment = false;
                            }
                            cursor += 1;
                            continue;
                        }
                        if let Some(quote) = inner_string {
                            if next == b'\\' {
                                cursor += 2;
                                continue;
                            }
                            if next == quote {
                                inner_string = None;
                            }
                            cursor += 1;
                            continue;
                        }
                        match next {
                            b'\'' | b'"' => inner_string = Some(next),
                            b'#' => inner_comment = true,
                            b'(' => depth += 1,
                            b')' => {
                                depth -= 1;
                                if depth == 0 {
                                    return Some((index, cursor + 1));
                                }
                            }
                            _ => {}
                        }
                        cursor += 1;
                    }
                    return None;
                }
                index += 1;
            }
            _ => index += 1,
        }
    }
    None
}

/// Append `line` (an indented entry ending in a newline) to the list whose
/// body spans `open..close`, keeping the entries comma-separated: a
/// single-line `[('binutils', '2.45')]` gains a comma and a line break first.
fn append_list_entry(src: &str, (open, close): (usize, usize), line: &str) -> String {
    let body = &src[open..close];
    let kept = open + body.trim_end().len();
    // Where the last entry's code ends, skipping comment-only lines and a
    // trailing comment, so a missing comma goes after the code and not into
    // the comment.
    let mut comma_at = None;
    let mut offset = 0usize;
    for text in body.split_inclusive('\n') {
        let code = text.split('#').next().unwrap_or("");
        let trimmed = code.trim_end();
        if !trimmed.trim_start().is_empty() {
            comma_at = (!trimmed.ends_with(',')).then_some(open + offset + trimmed.len());
        }
        offset += text.len();
    }
    let mut out = String::with_capacity(src.len() + line.len() + 2);
    match comma_at {
        Some(at) => {
            out.push_str(&src[..at]);
            out.push(',');
            out.push_str(&src[at..kept]);
        }
        None => out.push_str(&src[..kept]),
    }
    out.push('\n');
    out.push_str(line);
    out.push_str(&src[close..]);
    out
}

/// Replace `key = ...` with `key = {rhs}`, or insert the assignment before
/// `moduleclass` when the source never declared it. `rhs` is the whole
/// value: every `key += ...` continuation of the old one is removed.
pub fn upsert_raw_assignment(src: &str, key: &str, rhs: &str) -> Result<String, EmitError> {
    let without_continuations = remove_augmented_assignments(src, key)?;
    let src = without_continuations.as_str();
    if let Some((start, end)) = find_assignment_span(src, key)? {
        let head = &src[start..end];
        let eq = head
            .find('=')
            .ok_or_else(|| EmitError::Rewrite(format!("no '=' in {key} assignment")))?;
        let mut prefix_end = start + eq + 1;
        while prefix_end < end && matches!(src.as_bytes()[prefix_end], b' ' | b'\t') {
            prefix_end += 1;
        }
        let mut out = String::with_capacity(src.len() + rhs.len());
        out.push_str(&src[..prefix_end]);
        out.push_str(rhs);
        out.push_str(&src[end..]);
        return Ok(out);
    }
    let line = format!("{key} = {rhs}\n");
    // `configopts` belongs beside `preconfigopts`, `buildopts` beside
    // `prebuildopts`: a reader looks for one step's options in one place.
    if let Some((_, end)) = ["pre", "post"].iter().find_map(|prefix| {
        find_assignment_span(src, &format!("{prefix}{key}"))
            .ok()
            .flatten()
    }) {
        let at = src[end..]
            .find('\n')
            .map_or(src.len(), |offset| end + offset + 1);
        let mut out = String::with_capacity(src.len() + line.len() + 1);
        out.push_str(&src[..at]);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&line);
        out.push_str(&src[at..]);
        return Ok(out);
    }
    if let Some(at) = src.find("\nmoduleclass") {
        let mut out = String::with_capacity(src.len() + line.len() + 2);
        out.push_str(&src[..at]);
        // One blank line before the new assignment: the recipe may already
        // end its last block with one.
        out.push_str(if src[..at].ends_with('\n') {
            "\n"
        } else {
            "\n\n"
        });
        out.push_str(&line);
        out.push_str(&src[at..]);
        return Ok(out);
    }
    let mut out = src.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&line);
    Ok(out)
}

/// `key = 'a'` then `key += 'b'` lines, the way the easyconfigs tree splits
/// a long string, when the fragments do not fit one line; a single
/// fragment, or a short join, is one literal. The result is a right-hand
/// side for [`upsert_raw_assignment`].
pub fn concat_assignment_rhs(key: &str, fragments: &[String]) -> String {
    let quote =
        |fragment: &str| format!("'{}'", fragment.replace('\\', "\\\\").replace('\'', "\\'"));
    let joined = quote(&fragments.concat());
    if fragments.len() < 2 || key.len() + 3 + joined.len() <= 120 {
        return joined;
    }
    let mut rhs = quote(&fragments[0]);
    for fragment in &fragments[1..] {
        rhs.push('\n');
        rhs.push_str(&format!("{key} += {}", quote(fragment)));
    }
    rhs
}

/// End of the Python statement whose value starts at `start`: the first
/// newline outside strings and brackets, past it.
fn statement_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut in_string: Option<u8> = None;
    let mut in_comment = false;
    let mut i = start;
    while i < bytes.len() {
        let c = bytes[i];
        if in_comment {
            if c == b'\n' {
                in_comment = false;
                if depth <= 0 {
                    return i + 1;
                }
            }
        } else if let Some(quote) = in_string {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                in_string = None;
            }
        } else {
            match c {
                b'\'' | b'"' => in_string = Some(c),
                b'#' => in_comment = true,
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b'\\' if bytes.get(i + 1) == Some(&b'\n') => i += 1,
                b'\n' if depth <= 0 => return i + 1,
                _ => {}
            }
        }
        i += 1;
    }
    bytes.len()
}

/// Add `options` after the recipe's own `configopts`, one `configopts +=`
/// line each after its last statement, whatever expression builds it. A
/// recipe without `configopts` gets the options as its value.
pub fn append_configopts(src: &str, options: &[String]) -> Result<String, EmitError> {
    let re = regex::Regex::new(r"(?m)^configopts[ \t]*\+?=[ \t]*")
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let Some(last) = re.find_iter(src).last() else {
        let fragments: Vec<String> = options.iter().map(|option| format!("{option} ")).collect();
        let joined = fragments.concat();
        let rhs = py_single(joined.trim_end());
        return upsert_raw_assignment(src, "configopts", &rhs);
    };
    let end = statement_end(src, last.end());
    let lines: String = options
        .iter()
        .map(|option| format!("configopts += {}\n", py_single(&format!(" {option}"))))
        .collect();
    let mut out = String::with_capacity(src.len() + lines.len() + 1);
    out.push_str(&src[..end]);
    if !src[..end].ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&lines);
    out.push_str(&src[end..]);
    Ok(out)
}

/// Remove every `key += ...` statement, through the end of its line.
fn remove_augmented_assignments(src: &str, key: &str) -> Result<String, EmitError> {
    let re = regex::Regex::new(&format!(
        r"(?m)^[ \t]*{}[ \t]*\+=[ \t]*",
        regex::escape(key)
    ))
    .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let mut out = src.to_string();
    while let Some(found) = re.find(&out) {
        let (start, value) = (found.start(), found.end());
        let end = scan_python_value(out.as_bytes(), value)?;
        let line_end = out[end..]
            .find('\n')
            .map(|at| end + at + 1)
            .unwrap_or(out.len());
        out.replace_range(start..line_end, "");
    }
    Ok(out)
}

pub(crate) fn find_assignment_span(
    src: &str,
    key: &str,
) -> Result<Option<(usize, usize)>, EmitError> {
    let re = regex::Regex::new(&format!(r"(?m)^[ \t]*{}[ \t]*=[ \t]*", regex::escape(key)))
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let Some(header) = re.find(src) else {
        return Ok(None);
    };
    let value_start = header.end();
    let end = scan_python_value(src.as_bytes(), value_start)?;
    Ok(Some((header.start(), end)))
}

fn scan_python_value(bytes: &[u8], start: usize) -> Result<usize, EmitError> {
    if start >= bytes.len() {
        return Err(EmitError::Rewrite("empty assignment value".into()));
    }
    match bytes[start] {
        b'\'' | b'"' => scan_quoted(bytes, start),
        opener @ (b'{' | b'[' | b'(') => {
            let closer = match opener {
                b'{' => b'}',
                b'[' => b']',
                _ => b')',
            };
            scan_balanced(bytes, start, opener, closer)
        }
        _ => {
            let mut i = start;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'#' {
                i += 1;
            }
            while i > start && matches!(bytes[i - 1], b' ' | b'\t') {
                i -= 1;
            }
            Ok(i)
        }
    }
}

fn scan_quoted(bytes: &[u8], start: usize) -> Result<usize, EmitError> {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(EmitError::Rewrite("unclosed quoted assignment".into()))
}

fn scan_balanced(bytes: &[u8], start: usize, opener: u8, closer: u8) -> Result<usize, EmitError> {
    let mut depth = 1i32;
    let mut i = start + 1;
    let mut in_string: Option<u8> = None;
    let mut in_comment = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_comment {
            if c == b'\n' {
                in_comment = false;
            }
        } else if let Some(quote) = in_string {
            if c == b'\\' {
                i += 1;
            } else if c == quote {
                in_string = None;
            }
        } else {
            match c {
                b'\'' | b'"' => in_string = Some(c),
                b'#' => in_comment = true,
                o if o == opener => depth += 1,
                o if o == closer => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    Err(EmitError::Rewrite("unclosed assignment value".into()))
}

/// Read a source file and emit the next-generation recipe.
pub fn emit_next_generation_from_path(
    path: &std::path::Path,
    params: &EmitParams,
) -> Result<EmitResult, EmitError> {
    let source = std::fs::read_to_string(path)
        .map_err(|e| EmitError::Rewrite(format!("read {}: {}", path.display(), e)))?;
    emit_next_generation(&source, params)
}

fn assign_string_raw(src: &str, key: &str) -> Option<String> {
    for line in src.lines() {
        let line = line.trim();
        let Some(rest) = line
            .strip_prefix(key)
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('='))
            .map(str::trim_start)
        else {
            continue;
        };
        let bytes = rest.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        let q = bytes[0];
        if q == b'\'' || q == b'"' {
            if let Some(end) = rest[1..].find(q as char) {
                return Some(rest[1..1 + end].to_string());
            }
        }
    }
    None
}

/// The recipe text with its `version = '...'` literal replaced, nothing else
/// changed. Re-resolving that text says which values the recipe derives from
/// its own version.
pub(crate) fn rewrite_version_assignment(src: &str, version: &str) -> Result<String, EmitError> {
    rewrite_string_assign(src, "version", version)
}

/// The recipe text with `easyblock = '...'` naming `class`.
pub(crate) fn rewrite_easyblock_assignment(src: &str, class: &str) -> Result<String, EmitError> {
    rewrite_string_assign(src, "easyblock", class)
}

/// Insert `key = rhs` on the line after the `after` assignment, which must
/// exist. Used where EasyBuild convention fixes the position: `crates` follows
/// `sources`.
pub(crate) fn insert_assignment_after(
    src: &str,
    after: &str,
    key: &str,
    rhs: &str,
) -> Result<String, EmitError> {
    let (_, end) = find_assignment_span(src, after)?
        .ok_or_else(|| EmitError::Rewrite(format!("no {after} assignment to follow")))?;
    let at = src[end..]
        .find('\n')
        .map_or(src.len(), |offset| end + offset + 1);
    let mut out = String::with_capacity(src.len() + key.len() + rhs.len() + 4);
    out.push_str(&src[..at]);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{key} = {rhs}\n"));
    out.push_str(&src[at..]);
    Ok(out)
}

/// Rewrite `key = '...'` or `key = "..."` keeping the original quote style.
fn rewrite_string_assign(src: &str, key: &str, new_val: &str) -> Result<String, EmitError> {
    // No backreferences (regex crate): match single- and double-quoted forms.
    let re_s = regex::Regex::new(&format!(
        r#"(?m)^(?P<prefix>\s*{}\s*=\s*)'(?P<old>[^']*)'"#,
        regex::escape(key)
    ))
    .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let re_d = regex::Regex::new(&format!(
        r#"(?m)^(?P<prefix>\s*{}\s*=\s*)"(?P<old>[^"]*)""#,
        regex::escape(key)
    ))
    .map_err(|e| EmitError::Rewrite(e.to_string()))?;

    if re_s.is_match(src) {
        let out = re_s.replace(src, |caps: &regex::Captures| {
            format!("{}{}", &caps["prefix"], py_single(new_val))
        });
        return Ok(out.into_owned());
    }
    if re_d.is_match(src) {
        let out = re_d.replace(src, |caps: &regex::Captures| {
            format!("{}\"{}\"", &caps["prefix"], escape_py(new_val, '"'))
        });
        return Ok(out.into_owned());
    }
    Err(EmitError::Rewrite(format!(
        "no {key} = '...' assignment to rewrite"
    )))
}

/// Rewrite `toolchain = {'name': ..., 'version': ...}` (single- or multi-line).
fn rewrite_toolchain(src: &str, tc: &Toolchain) -> Result<String, EmitError> {
    // The system toolchain is written several ways and they all mean the same
    // module: `SYSTEM`, `{'name': 'system', 'version': ''}`, and the older
    // `{'name': 'dummy', 'version': ''}`. A recipe already at that toolchain
    // is not retargeted by rewriting how it spells it.
    if crate::hierarchy::is_system_toolchain(tc) {
        if let Some(stated) = crate::eb_parse::resolve_easyconfig_str(src)
            .ok()
            .map(|recipe| recipe.toolchain)
        {
            if crate::hierarchy::is_system_toolchain(&stated) {
                return Ok(src.to_string());
            }
        }
    }
    // Locate the toolchain assignment span (from "toolchain" through matching '}').
    let lines: Vec<&str> = src.lines().collect();
    let mut start_line = None;
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("toolchain") && t.contains('=') && !t.starts_with("toolchainopts") {
            start_line = Some(i);
            break;
        }
    }
    let start_line = start_line.ok_or(EmitError::MissingToolchain)?;

    let bytes = src.as_bytes();
    // Find byte offset of start of each line (used by both the bare-SYSTEM and
    // dict-rewrite paths below).
    let mut line_offsets = Vec::with_capacity(lines.len());
    let mut off = 0usize;
    for line in &lines {
        line_offsets.push(off);
        off += line.len();
        if off < src.len() {
            // account for '\n' (and optionally '\r' already in line for \r\n we use lines())
            if src.as_bytes().get(off) == Some(&b'\n') {
                off += 1;
            } else if src.as_bytes().get(off) == Some(&b'\r') {
                off += 1;
                if src.as_bytes().get(off) == Some(&b'\n') {
                    off += 1;
                }
            }
        }
    }

    // Handle the bare `toolchain = SYSTEM` form (no dict braces to scan). This
    // is how SYSTEM-toolchain recipes (e.g. nvidia-compilers, CMake) declare
    // their toolchain.
    {
        let rhs = lines[start_line]
            .split_once('=')
            .map(|(_, r)| r)
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        if rhs == "SYSTEM" {
            // Target is also SYSTEM (a version-only bump): leave it untouched.
            if tc.name.eq_ignore_ascii_case("system") {
                return Ok(src.to_string());
            }
            // Promote SYSTEM to a real toolchain dict in place, preserving the
            // rest of the line (indentation, trailing comment).
            let Some(in_line) = lines[start_line].find("SYSTEM") else {
                return Ok(src.to_string());
            };
            let abs = line_offsets[start_line] + in_line;
            let replacement = format!(
                "{{'name': {}, 'version': {}}}",
                py_single(&tc.name),
                py_single(&tc.version)
            );
            let mut out = String::with_capacity(src.len() + replacement.len());
            out.push_str(&src[..abs]);
            out.push_str(&replacement);
            out.push_str(&src[abs + "SYSTEM".len()..]);
            return Ok(out);
        }
    }

    // Rebuild with name/version values substituted inside the dict, preserving
    // surrounding whitespace and quote characters on each key/value pair.
    let mut capturing = false;
    let mut depth = 0i32;
    let mut span_start = None;
    let mut span_end = None;

    let search_from = line_offsets[start_line];
    let mut i = search_from;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if !capturing {
            // find '=' then '{'
            if c == '=' {
                // skip whitespace after =
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'{' {
                    capturing = true;
                    depth = 1;
                    span_start = Some(j);
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
            if depth == 0 {
                span_end = Some(i + 1);
                break;
            }
        }
        i += 1;
    }

    let (s, e) = match (span_start, span_end) {
        (Some(s), Some(e)) => (s, e),
        _ => {
            return Err(EmitError::Rewrite(
                "could not locate toolchain dict braces".into(),
            ))
        }
    };

    let dict = &src[s..e];
    // No backreferences: handle '…' and "…" separately.
    let name_s = regex::Regex::new(r#"(['"]name['"]\s*:\s*)'([^']*)'"#)
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let name_d = regex::Regex::new(r#"(['"]name['"]\s*:\s*)"([^"]*)""#)
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let ver_s = regex::Regex::new(r#"(['"]version['"]\s*:\s*)'([^']*)'"#)
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let ver_d = regex::Regex::new(r#"(['"]version['"]\s*:\s*)"([^"]*)""#)
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;

    let has_name = name_s.is_match(dict) || name_d.is_match(dict);
    let has_ver = ver_s.is_match(dict) || ver_d.is_match(dict);
    if !has_name || !has_ver {
        return Err(EmitError::Rewrite(
            "toolchain dict missing name/version string entries".into(),
        ));
    }

    let dict = if name_s.is_match(dict) {
        name_s
            .replace(dict, |caps: &regex::Captures| {
                format!("{}{}", &caps[1], py_single(&tc.name))
            })
            .into_owned()
    } else {
        name_d
            .replace(dict, |caps: &regex::Captures| {
                format!("{}\"{}\"", &caps[1], escape_py(&tc.name, '"'))
            })
            .into_owned()
    };
    let dict = if ver_s.is_match(&dict) {
        ver_s
            .replace(&dict, |caps: &regex::Captures| {
                format!("{}{}", &caps[1], py_single(&tc.version))
            })
            .into_owned()
    } else {
        ver_d
            .replace(&dict, |caps: &regex::Captures| {
                format!("{}\"{}\"", &caps[1], escape_py(&tc.version, '"'))
            })
            .into_owned()
    };

    let mut out = String::with_capacity(src.len() + 16);
    out.push_str(&src[..s]);
    out.push_str(&dict);
    out.push_str(&src[e..]);
    Ok(out)
}

/// Whether `s` starts with a version comparison operator.
fn override_has_operator(s: &str) -> bool {
    let s = s.trim();
    s.starts_with("==")
        || s.starts_with(">=")
        || s.starts_with("<=")
        || s.starts_with("!=")
        || s.starts_with('>')
        || s.starts_with('<')
        || s.starts_with('!')
}

/// Split a source version field into optional operator prefix and version token.
fn split_op_version(version_field: &str) -> (&str, &str) {
    let v = version_field.trim();
    for op in ["==", ">=", "<=", "!=", ">", "<", "!"] {
        if let Some(rest) = v.strip_prefix(op) {
            return (op, rest);
        }
    }
    ("", v)
}

/// Apply override policy to a single dependency version field.
fn apply_version_override(source_field: &str, override_val: &str) -> String {
    if override_has_operator(override_val) {
        override_val.to_string()
    } else {
        let (op, _) = split_op_version(source_field);
        format!("{op}{override_val}")
    }
}

/// Locate a top-level `key = [ ... ]` assignment and return the byte offsets
/// `(list_open_end, list_close_start)`: just after the opening `[` and at the
/// matching closing `]`. Returns `None` when no such assignment exists.
/// Span of the whole `key = [ ... ]` assignment: from the start of its line
/// to just past the closing bracket. Callers splicing entire list blocks
/// (patch adoption) need the assignment, not only the body.
pub(crate) fn find_list_assignment_span(
    src: &str,
    key: &str,
) -> Result<Option<(usize, usize)>, EmitError> {
    let re_hdr = regex::Regex::new(&format!(r"(?m)^(\s*{}\s*=\s*\[)", regex::escape(key)))
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let Some(m) = re_hdr.find(src) else {
        return Ok(None);
    };
    let Some((_, body_end)) = find_list_span(src, key)? else {
        return Ok(None);
    };
    Ok(Some((m.start(), body_end + 1)))
}

/// Byte range of the body of a top-level `key = [ ... ]`, just after `[` and
/// at the closing `]`.
pub(crate) fn easyconfig_list_span(
    src: &str,
    key: &str,
) -> Result<Option<(usize, usize)>, EmitError> {
    find_list_span(src, key)
}

fn find_list_span(src: &str, key: &str) -> Result<Option<(usize, usize)>, EmitError> {
    let re_hdr = regex::Regex::new(&format!(r"(?m)^(\s*{}\s*=\s*\[)", regex::escape(key)))
        .map_err(|e| EmitError::Rewrite(e.to_string()))?;
    let Some(m) = re_hdr.find(src) else {
        return Ok(None);
    };
    let list_open_end = m.end(); // index just after '['
    let bytes = src.as_bytes();
    let mut depth = 1i32;
    let mut i = list_open_end;
    // Brackets only count outside strings and comments: a '[' in a quoted
    // filename or a ']' in a trailing comment must not move the span.
    let mut in_string: Option<u8> = None;
    let mut in_comment = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_comment {
            if c == b'\n' {
                in_comment = false;
            }
        } else if let Some(quote) = in_string {
            if c == b'\\' {
                i += 1; // skip the escaped byte
            } else if c == quote {
                in_string = None;
            }
        } else {
            match c {
                b'\'' | b'"' => in_string = Some(c),
                b'#' => in_comment = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    if depth != 0 {
        return Err(EmitError::Rewrite(format!("unclosed {key} list")));
    }
    Ok(Some((list_open_end, i)))
}

/// Spell `%(version)s` in patch file names as the version the patch files
/// were written for.
///
/// A patch is a file in the tree named for the release it was made against:
/// `%(name)s-%(version)s_fix-ssl.patch` resolves to
/// `libwebsockets-4.5.8_fix-ssl.patch`. After a version bump the template
/// resolves to a file nobody wrote, so EasyBuild cannot find the patch the
/// recipe still means. The `patches` list and every patch-named checksum key
/// keep the old version as a literal; whether the patch still applies is a
/// separate decision.
pub(crate) fn pin_patch_version_templates(
    src: &str,
    old_version: &str,
) -> Result<String, EmitError> {
    let mut text = src.to_string();
    for (key, patch_names_only) in [("patches", false), ("checksums", true)] {
        if let Some((start, end)) = find_list_span(&text, key)? {
            let body = &text[start..end];
            if body.contains("%(version)s") {
                let pinned = pin_in_patch_literals(body, old_version, patch_names_only);
                text = format!("{}{}{}", &text[..start], pinned, &text[end..]);
            }
        }
    }
    Ok(text)
}

/// Replace `%(version)s` with `old_version` inside quoted literals. With
/// `patch_names_only`, only literals naming a `.patch` or `.diff` change.
fn pin_in_patch_literals(body: &str, old_version: &str, patch_names_only: bool) -> String {
    let Ok(literal) = regex::Regex::new(r#"'[^'\n]*'|"[^"\n]*""#) else {
        return body.to_string();
    };
    literal
        .replace_all(body, |caps: &regex::Captures| {
            let quoted = &caps[0];
            let names_patch = quoted.contains(".patch") || quoted.contains(".diff");
            if patch_names_only && !names_patch {
                quoted.to_string()
            } else {
                let quote = quoted.chars().next().unwrap_or('\'');
                let inner = quoted
                    .strip_prefix(quote)
                    .and_then(|rest| rest.strip_suffix(quote))
                    .unwrap_or(quoted);
                format!(
                    "{quote}{}{quote}",
                    escape_py(&inner.replace("%(version)s", old_version), quote)
                )
            }
        })
        .into_owned()
}

/// Whether `key = [ ... ]` exists in `src` and has at least one non-whitespace
/// element (used to decide whether a "review the patch set" warning applies).
fn list_is_nonempty(src: &str, key: &str) -> bool {
    matches!(find_list_span(src, key), Ok(Some((s, e))) if !src[s..e].trim().is_empty())
}

/// Apply solver-selected versions and toolchains inside `key = [ ... ]`.
/// What the solve selected for each dependency, by package name.
struct Selections<'a> {
    versions: &'a HashMap<String, String>,
    toolchains: &'a HashMap<String, Toolchain>,
    versionsuffixes: &'a HashMap<String, String>,
}

fn rewrite_dep_list_selections(
    src: &str,
    key: &str,
    selections: &Selections<'_>,
    target_toolchain: &Toolchain,
    hierarchy: &[Toolchain],
) -> Result<String, EmitError> {
    let Some((list_open_end, list_close_start)) = find_list_span(src, key)? else {
        // No such list — nothing to rewrite (not an error).
        return Ok(src.to_string());
    };
    let body = &src[list_open_end..list_close_start];
    let new_body = rewrite_dep_tuples_in_body(body, selections, target_toolchain, hierarchy)?;
    let mut out = String::with_capacity(src.len() + 32);
    out.push_str(&src[..list_open_end]);
    out.push_str(&new_body);
    out.push_str(&src[list_close_start..]);
    Ok(out)
}

/// Rewrite the SOURCE tarball entry (the first element) inside a
/// `checksums = [ ... ]` list after a version bump. Handles both the dict
/// form (`{'name-version.tar.bz2': 'sha256'}`) and a bare-string checksum
/// form. Only the first (source) element is touched; patch checksum entries
/// that follow are left untouched.
///
/// The key (tarball filename), when present, has its first occurrence of
/// `old_version` replaced with `new_version`. The checksum value is replaced
/// with `new_checksum` when given; otherwise it is left as-is and the second
/// return value is `true` (the value is now stale).
/// Advance past whitespace and whole-line `#` comments to the first real entry.
///
/// An annotated checksums list names each file above its hash, so the first
/// thing inside the brackets is often a comment rather than an entry.
fn skip_to_first_entry(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    loop {
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        return i;
    }
}

/// Checksum type names EasyBuild accepts as the first element of a
/// `('<type>', '<value>')` entry. The list decides whether a two-element tuple
/// is a typed checksum or a pair of alternative values, which is the only way to
/// tell those two shapes apart.
const CHECKSUM_TYPES: [&str; 7] = [
    "adler32", "crc32", "md5", "sha1", "sha256", "sha512", "size",
];

fn is_checksum_type(token: &str) -> bool {
    CHECKSUM_TYPES.contains(&token)
}

/// Quoted spans in source order, as (start, end, quote) with `end` exclusive of
/// the closing quote's successor. Backslash escapes inside a span are honoured.
fn quoted_tokens(s: &str) -> Vec<(usize, usize, char)> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            q @ (b'\'' | b'"') => {
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                    } else if bytes[i] == q {
                        break;
                    }
                    i += 1;
                }
                let end = (i + 1).min(bytes.len());
                out.push((start, end, q as char));
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}

/// Span of one bracketed group starting at `start`, respecting quotes and
/// comments so a delimiter inside a string cannot close it early.
fn balanced_span(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut depth = 0i32;
    let mut i = start;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut comment = false;
    while i < bytes.len() {
        let byte = bytes[i];
        if comment {
            if byte == b'\n' {
                comment = false;
            }
        } else if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
        } else if byte == b'#' {
            comment = true;
        } else if byte == b'\'' || byte == b'"' {
            quote = Some(byte);
        } else if byte == open {
            depth += 1;
        } else if byte == close {
            depth -= 1;
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

/// A short, single-line rendering of an entry, for error messages that have to
/// name the form they rejected.
fn entry_excerpt(entry: &str) -> String {
    let line = entry.lines().next().unwrap_or("").trim();
    if line.chars().count() > 40 {
        let cut: String = line.chars().take(40).collect();
        format!("{cut}...")
    } else {
        line.to_string()
    }
}

/// Span of the checksum entry beginning at `start`, whichever documented shape
/// it takes.
fn entry_span(bytes: &[u8], start: usize) -> Result<usize, EmitError> {
    match bytes[start] {
        b'{' => Ok(balanced_span(bytes, start, b'{', b'}')),
        b'(' => Ok(balanced_span(bytes, start, b'(', b')')),
        b'[' => Ok(balanced_span(bytes, start, b'[', b']')),
        b'\'' | b'"' => {
            let s = String::from_utf8_lossy(&bytes[start..]).to_string();
            match quoted_tokens(&s).first() {
                Some(&(_, end, _)) => Ok(start + end),
                None => Ok(bytes.len()),
            }
        }
        _ => {
            let rest = String::from_utf8_lossy(&bytes[start..]).to_string();
            Err(EmitError::Rewrite(format!(
                "unrecognized source checksum entry form: expected a quoted checksum, \
                 a ('<type>', '<value>') tuple, a list of checksums, or a \
                 {{'<file>': <checksum>}} dict, found `{}`",
                entry_excerpt(&rest)
            )))
        }
    }
}

/// Outcome of rewriting one checksum value expression.
struct ValueRewrite {
    text: String,
    /// The value could not be updated because no new checksum was supplied.
    stale: bool,
    /// Set when several checksums were replaced by the one new value, which a
    /// reviewer has to see: alternatives and AND-lists carry information that a
    /// single post-bump hash cannot.
    note: Option<String>,
}

/// Rewrite one checksum *value*: a bare quoted hash, a typed
/// `('<type>', '<value>')` tuple, a tuple of alternative values, or a list of
/// values that all have to match. Used both for a top-level entry and for the
/// value inside a `{'<file>': ...}` dict, which may itself be any of these.
fn rewrite_checksum_value(
    expr: &str,
    new_checksum: Option<&str>,
) -> Result<ValueRewrite, EmitError> {
    let trimmed = expr.trim();
    let Some(first) = trimmed.chars().next() else {
        return Err(EmitError::Rewrite(
            "empty source checksum value".to_string(),
        ));
    };
    let lead = expr.len() - expr.trim_start().len();
    let tail = expr.len() - expr.trim_end().len();
    let rebuild = |body: String| format!("{}{}{}", &expr[..lead], body, &expr[expr.len() - tail..]);

    // A single quoted hash: replace it, or report it stale.
    if first == '\'' || first == '"' {
        return Ok(match new_checksum {
            Some(sha) => ValueRewrite {
                text: rebuild(format!("{first}{}{first}", escape_py(sha, first))),
                stale: false,
                note: None,
            },
            None => ValueRewrite {
                // Keep the quotes so the list stays valid Python. An empty
                // digest is not a 64-hex claim about the previous tarball.
                text: rebuild(format!("{first}{first}")),
                stale: true,
                note: Some(
                    "source checksum cleared after version bump; \
                     set --source-checksum <SHA256> or run `eb --inject-checksums`"
                        .into(),
                ),
            },
        });
    }

    if first == '(' || first == '[' {
        let tokens = quoted_tokens(trimmed);
        let typed_pair = first == '('
            && tokens.len() == 2
            && is_checksum_type(&trimmed[tokens[0].0 + 1..tokens[0].1 - 1]);
        if typed_pair {
            // Keep the declared type, replace only the value.
            let (vstart, vend, vquote) = tokens[1];
            return Ok(match new_checksum {
                Some(sha) => {
                    let mut body = String::with_capacity(trimmed.len() + 16);
                    body.push_str(&trimmed[..vstart]);
                    body.push(vquote);
                    body.push_str(&escape_py(sha, vquote));
                    body.push(vquote);
                    body.push_str(&trimmed[vend..]);
                    ValueRewrite {
                        text: rebuild(body),
                        stale: false,
                        note: None,
                    }
                }
                None => ValueRewrite {
                    text: rebuild({
                        let (vstart, vend, vquote) = tokens[1];
                        let mut body = String::with_capacity(trimmed.len());
                        body.push_str(&trimmed[..vstart]);
                        body.push(vquote);
                        body.push(vquote);
                        body.push_str(&trimmed[vend..]);
                        body
                    }),
                    stale: true,
                    note: Some(
                        "source checksum cleared after version bump; \
                         set --source-checksum <SHA256> or run `eb --inject-checksums`"
                            .into(),
                    ),
                },
            });
        }

        // Alternatives (tuple) or an all-must-match list. After a version bump
        // every one of them is the previous artifact. Collapse to the new
        // hash, or to an empty digest so the old bytes cannot ship.
        return Ok(match new_checksum {
            Some(sha) => {
                let kind = if first == '(' {
                    "alternative checksums"
                } else {
                    "checksums that all had to match"
                };
                ValueRewrite {
                    text: rebuild(py_single(sha)),
                    stale: false,
                    note: Some(format!(
                        "source checksum entry held {} {kind} and was replaced by the single \
                         value given: review whether the new version needs the same shape",
                        tokens.len()
                    )),
                }
            }
            None => ValueRewrite {
                text: rebuild("''".into()),
                stale: true,
                note: Some(
                    "source checksum cleared after version bump; \
                     set --source-checksum <SHA256> or run `eb --inject-checksums`"
                        .into(),
                ),
            },
        });
    }

    Err(EmitError::Rewrite(format!(
        "unrecognized source checksum value form: expected a quoted checksum, \
         a ('<type>', '<value>') tuple, or a list of checksums, found `{}`",
        entry_excerpt(trimmed)
    )))
}

struct ChecksumDictPair {
    /// Index of the first character of the key, inside its quotes.
    key_start: usize,
    /// Index just past the last character of the key, still inside its quotes.
    key_end: usize,
    /// Start of the value expression, including its own quotes or brackets.
    value_start: usize,
    /// End of the value expression, before the separating comma or `}`.
    value_end: usize,
}

/// Rewrite every filename key of a checksum dict, and each value on its own.
///
/// The stated checksum, when there is one, replaces the first versioned
/// value: that is the primary source, the same entry `--source-checksum`
/// already names. Another key whose filename contains the old version, or
/// `%(version)s`, is a different file of the same release, so its digest is
/// cleared rather than reused. A key that does not mention the version is
/// left as written.
fn rewrite_checksum_dict(
    elem: &str,
    old_version: &str,
    new_version: &str,
    new_checksum: Option<&str>,
) -> Result<(String, bool, Option<String>), EmitError> {
    let pairs = checksum_dict_pairs(elem)?;
    if pairs.is_empty() {
        return Err(EmitError::Rewrite(format!(
            "malformed source checksum dict entry: no quoted filename key in `{}`",
            entry_excerpt(elem)
        )));
    }
    let mut out = String::with_capacity(elem.len() + 16);
    let mut cursor = 0usize;
    let mut stale = false;
    let mut note = None;
    // One stated digest is the primary source. Later versioned filenames are
    // other files of that release, so their digests are cleared.
    let mut stated_checksum = new_checksum;
    for pair in pairs.iter() {
        let key = &elem[pair.key_start..pair.key_end];
        // A literal old version in the filename, or `%(version)s`, both name
        // the artifact the version bump replaces. The template keeps its
        // spelling; the assignment `version =` is what changes underneath it.
        let patch = key.contains(".patch") || key.contains(".diff");
        let versioned =
            !patch && (version_is_delimited(key, old_version) || key.contains("%(version)s"));
        let new_key = if versioned && version_is_delimited(key, old_version) {
            key.replacen(old_version, new_version, 1)
        } else {
            key.to_string()
        };
        out.push_str(&elem[cursor..pair.key_start]);
        out.push_str(&new_key);
        out.push_str(&elem[pair.key_end..pair.value_start]);
        if versioned {
            let stated = stated_checksum;
            stated_checksum = None;
            let value = rewrite_checksum_value(&elem[pair.value_start..pair.value_end], stated)?;
            stale |= value.stale;
            if note.is_none() {
                note = value.note;
            }
            out.push_str(&value.text);
        } else {
            out.push_str(&elem[pair.value_start..pair.value_end]);
        }
        cursor = pair.value_end;
    }
    out.push_str(&elem[cursor..]);
    Ok((out, stale, note))
}

fn checksum_dict_pairs(elem: &str) -> Result<Vec<ChecksumDictPair>, EmitError> {
    let bytes = elem.as_bytes();
    let Some(dict_close) = elem.rfind('}') else {
        return Err(EmitError::Rewrite(format!(
            "malformed source checksum dict entry: unterminated dict in `{}`",
            entry_excerpt(elem)
        )));
    };
    let mut i = 1usize;
    let mut pairs = Vec::new();
    while i < dict_close {
        i = skip_ws_and_comments(bytes, i);
        if i >= dict_close {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        if bytes[i] != b'\'' && bytes[i] != b'"' {
            return Err(EmitError::Rewrite(format!(
                "malformed source checksum dict entry: no quoted filename key in `{}`",
                entry_excerpt(&elem[i..])
            )));
        }
        let key_quote = bytes[i];
        let content_start = i + 1;
        i = content_start;
        let mut escaped = false;
        while i < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == key_quote {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != key_quote {
            return Err(EmitError::Rewrite(format!(
                "malformed source checksum dict entry: unterminated filename key in `{}`",
                entry_excerpt(elem)
            )));
        }
        let content_end = i;
        i += 1;
        i = skip_ws_and_comments(bytes, i);
        // A key may be an expression, `'fmt' % local_arch` or `'fmt' % (a, b)`,
        // which is how a recipe names one file per architecture when the
        // filename is not a plain `%(...)s` template. The quoted format is
        // still the filename; the `%` expression stays where it was written.
        if bytes.get(i) == Some(&b'%') {
            i = skip_percent_key_expression(bytes, i, dict_close);
            i = skip_ws_and_comments(bytes, i);
        }
        if bytes.get(i) != Some(&b':') {
            return Err(EmitError::Rewrite(format!(
                "malformed source checksum dict entry: no `:` after the filename key in `{}`",
                entry_excerpt(elem)
            )));
        }
        i += 1;
        i = skip_ws_and_comments(bytes, i);
        let value_start = i;
        let value_end = checksum_value_end(bytes, value_start, dict_close);
        if value_end <= value_start {
            return Err(EmitError::Rewrite(format!(
                "malformed source checksum dict entry: no value between `:` and `}}` in `{}`",
                entry_excerpt(elem)
            )));
        }
        pairs.push(ChecksumDictPair {
            key_start: content_start,
            key_end: content_end,
            value_start,
            value_end,
        });
        i = value_end;
    }
    Ok(pairs)
}

/// Index of the first byte after `'fmt' % expr`, where `index` points at `%`.
///
/// Stops before the `:` that separates the key from its checksum, so the
/// caller still sees that colon. Parentheses and quotes inside the right-hand
/// side belong to the expression.
fn skip_percent_key_expression(bytes: &[u8], mut index: usize, limit: usize) -> usize {
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while index < limit {
        let byte = bytes[index];
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = Some(byte),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth > 0 => depth -= 1,
            b':' if depth == 0 => return index,
            _ => {}
        }
        index += 1;
    }
    index
}

fn skip_ws_and_comments(bytes: &[u8], mut index: usize) -> usize {
    loop {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'#' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        return index;
    }
}

/// End of one checksum value: the comma that separates dict pairs, or the
/// dict's closing brace. Brackets and quotes inside the value do not count.
fn checksum_value_end(bytes: &[u8], start: usize, dict_close: usize) -> usize {
    let mut index = start;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut comment = false;
    while index < dict_close {
        let byte = bytes[index];
        if comment {
            if byte == b'\n' {
                comment = false;
            }
            index += 1;
            continue;
        }
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        match byte {
            b'#' => comment = true,
            b'\'' | b'"' => quote = Some(byte),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth > 0 => depth -= 1,
            b',' | b'}' if depth == 0 => return index,
            _ => {}
        }
        index += 1;
    }
    index
}

/// Outcome of rewriting the source entry of a `checksums` list.
struct ChecksumRewrite {
    text: String,
    stale: bool,
    note: Option<String>,
}

fn rewrite_source_checksum(
    src: &str,
    old_version: &str,
    new_version: &str,
    new_checksum: Option<&str>,
) -> Result<ChecksumRewrite, EmitError> {
    if new_version
        .chars()
        .any(|c| c == '\n' || c == '\r' || c == '\0')
    {
        return Err(EmitError::Rewrite(
            "version contains a line break or NUL".into(),
        ));
    }
    let Some((list_open_end, list_close_start)) = find_list_span(src, "checksums")? else {
        // No checksums list — nothing to rewrite (not an error).
        return Ok(ChecksumRewrite {
            text: src.to_string(),
            stale: false,
            note: None,
        });
    };
    let body = &src[list_open_end..list_close_start];
    let body_bytes = body.as_bytes();

    let start = skip_to_first_entry(body_bytes, 0);
    if start >= body_bytes.len() {
        // Empty checksums list — nothing to rewrite.
        return Ok(ChecksumRewrite {
            text: src.to_string(),
            stale: false,
            note: None,
        });
    }

    let elem_end = entry_span(body_bytes, start)?;
    let elem = &body[start..elem_end];

    let (new_elem, stale, note) = if elem.starts_with('{') {
        // A checksum dict is one filename per key. EasyBuild uses that for
        // one artifact per architecture (`*-amd64`, `*-arm64`), and each
        // value is that file's digest. Reading everything after the first
        // colon as a single value deletes the later keys on a version bump.
        rewrite_checksum_dict(elem, old_version, new_version, new_checksum)?
    } else {
        // Bare hash, typed tuple, alternatives tuple, or AND-list: no filename
        // key to rename.
        let value = rewrite_checksum_value(elem, new_checksum)?;
        (value.text, value.stale, value.note)
    };

    // A positional entry names its file in a trailing comment
    // (`'…',  # pkg-1.0.tar.gz`); the comment follows the file to the new
    // version, or it would name the old release beside the new digest.
    let after = list_open_end + elem_end;
    let line_end = src[after..]
        .find('\n')
        .map(|at| after + at)
        .unwrap_or(src.len());
    let tail = &src[after..line_end];
    let tail = match tail.find('#') {
        Some(hash) if !old_version.is_empty() && old_version != new_version => format!(
            "{}{}",
            &tail[..hash],
            tail[hash..].replace(old_version, new_version)
        ),
        _ => tail.to_string(),
    };
    let mut out = String::with_capacity(src.len() + 16);
    out.push_str(&src[..list_open_end + start]);
    out.push_str(&new_elem);
    out.push_str(&tail);
    out.push_str(&src[line_end..]);
    Ok(ChecksumRewrite {
        text: out,
        stale,
        note,
    })
}

#[derive(Debug)]
struct QuotedToken {
    start: usize,
    end: usize,
    depth: usize,
    quote: char,
}

fn rewrite_dep_tuples_in_body(
    body: &str,
    selections: &Selections<'_>,
    target_toolchain: &Toolchain,
    hierarchy: &[Toolchain],
) -> Result<String, EmitError> {
    let mut rewritten = body.to_string();
    for (start, end) in dependency_tuple_spans(body)?.into_iter().rev() {
        let tuple = &body[start..end];
        let replacement = rewrite_dependency_tuple(tuple, selections, target_toolchain, hierarchy)?;
        if replacement != tuple {
            rewritten.replace_range(start..end, &replacement);
        }
    }
    Ok(rewritten)
}

fn dependency_tuple_spans(body: &str) -> Result<Vec<(usize, usize)>, EmitError> {
    let bytes = body.as_bytes();
    let mut spans = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    let mut quote = None;
    let mut escaped = false;
    let mut comment = false;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if comment {
            if byte == b'\n' {
                comment = false;
            }
            continue;
        }
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
            continue;
        }
        match byte {
            b'#' => comment = true,
            b'\'' | b'"' => quote = Some(byte),
            b'(' => {
                if depth == 0 {
                    start = Some(index);
                }
                depth += 1;
            }
            b')' => {
                if depth == 0 {
                    return Err(EmitError::Rewrite(
                        "unbalanced dependency tuple closing parenthesis".into(),
                    ));
                }
                depth -= 1;
                if depth == 0 {
                    let Some(opened) = start.take() else {
                        return Err(EmitError::Rewrite(
                            "dependency tuple opener was not recorded".into(),
                        ));
                    };
                    spans.push((opened, index + 1));
                }
            }
            _ => {}
        }
    }
    if depth != 0 || quote.is_some() {
        return Err(EmitError::Rewrite(
            "unclosed dependency tuple or string".into(),
        ));
    }
    Ok(spans)
}

fn tuple_has_trailing_comma(tuple: &str) -> bool {
    let bytes = tuple.as_bytes();
    let mut index = bytes.len();
    while index > 0 && bytes[index - 1].is_ascii_whitespace() {
        index -= 1;
    }
    if index == 0 || bytes[index - 1] != b')' {
        return false;
    }
    index -= 1;
    while index > 0 && bytes[index - 1].is_ascii_whitespace() {
        index -= 1;
    }
    index > 0 && bytes[index - 1] == b','
}

fn depth1_paren_groups(tuple: &str) -> usize {
    let mut depth = 0i32;
    let mut groups = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for byte in tuple.bytes() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = Some(byte),
            b'(' => {
                if depth == 1 {
                    groups += 1;
                }
                depth += 1;
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    groups
}

fn rewrite_dependency_tuple(
    tuple: &str,
    selections: &Selections<'_>,
    target_toolchain: &Toolchain,
    hierarchy: &[Toolchain],
) -> Result<String, EmitError> {
    let version_overrides = selections.versions;
    let toolchain_overrides = selections.toolchains;
    let (tokens, outer_commas) = dependency_tuple_tokens(tuple)?;
    let top = tokens
        .iter()
        .filter(|token| token.depth == 1)
        .collect::<Vec<_>>();
    if top.len() < 2 {
        return Ok(tuple.to_string());
    }
    let name = &tuple[top[0].start..top[0].end];
    let version_override = version_overrides.get(name);
    let toolchain_override = toolchain_overrides.get(name);
    let suffix_override = selections.versionsuffixes.get(name);
    if version_override.is_none() && toolchain_override.is_none() && suffix_override.is_none() {
        return Ok(tuple.to_string());
    }

    let trailing_comma = tuple_has_trailing_comma(tuple);
    let separating = outer_commas.saturating_sub(usize::from(trailing_comma));
    let mut edits = Vec::new();
    // A selected build whose versionsuffix the tuple does not state: append it
    // to a two-element tuple, or replace a literal suffix. A suffix written as
    // a variable or a template is the recipe's own choice and stays.
    let mut appended_suffix: Option<&String> = None;
    if let Some(suffix) = suffix_override {
        if top.len() == 2 && separating == 1 {
            appended_suffix = Some(suffix);
        } else if top.len() >= 3 && top[2].depth == 1 {
            let stated = &tuple[top[2].start..top[2].end];
            if !has_unresolved_template(stated) && stated != suffix {
                edits.push((top[2].start, top[2].end, escape_py(suffix, top[2].quote)));
            }
        }
    }
    if let Some(version) = version_override {
        let stated = &tuple[top[1].start..top[1].end];
        // A version written as a template stays a template. `('Tkinter',
        // '%(pyver)s')` says "whatever Python this recipe uses", and replacing
        // it with the number that resolves to today makes the recipe wrong at
        // the next Python bump while looking unchanged.
        if !has_unresolved_template(stated) {
            edits.push((
                top[1].start,
                top[1].end,
                escape_py(&apply_version_override(stated, version), top[1].quote),
            ));
        }
    }
    if let Some(toolchain) = toolchain_override {
        let nested = tokens
            .iter()
            .filter(|token| token.depth == 2)
            .collect::<Vec<_>>();
        let groups = depth1_paren_groups(tuple);
        if groups > 1 || (groups == 1 && nested.len() != 2) {
            return Err(EmitError::Rewrite(format!(
                "dependency {name} has an unsupported explicit toolchain expression"
            )));
        }
        if groups == 1 && nested.len() == 2 {
            edits.push((
                nested[0].start,
                nested[0].end,
                escape_py(&toolchain.name, nested[0].quote),
            ));
            edits.push((
                nested[1].start,
                nested[1].end,
                escape_py(&toolchain.version, nested[1].quote),
            ));
        } else if dependency_toolchain_must_be_explicit(toolchain, target_toolchain, hierarchy) {
            if top.len() > 3 {
                return Err(EmitError::Rewrite(format!(
                    "dependency {name} has an unsupported explicit toolchain expression"
                )));
            }
            let quote = top[0].quote;
            let lead = if trailing_comma { "" } else { ", " };
            let name_lit = escape_py(&toolchain.name, quote);
            let version_lit = escape_py(&toolchain.version, quote);
            let suffix = if separating == 1 {
                let versionsuffix = appended_suffix
                    .take()
                    .map(|suffix| escape_py(suffix, quote))
                    .unwrap_or_default();
                format!(
                    "{lead}{quote}{versionsuffix}{quote}, ({quote}{name_lit}{quote}, {quote}{version_lit}{quote})"
                )
            } else {
                format!("{lead}({quote}{name_lit}{quote}, {quote}{version_lit}{quote})")
            };
            edits.push((tuple.len() - 1, tuple.len() - 1, suffix));
        }
    }

    if let Some(suffix) = appended_suffix {
        let quote = top[0].quote;
        let lead = if trailing_comma { "" } else { ", " };
        edits.push((
            tuple.len() - 1,
            tuple.len() - 1,
            format!("{lead}{quote}{}{quote}", escape_py(suffix, quote)),
        ));
    }

    edits.sort_by_key(|edit| std::cmp::Reverse(edit.0));
    let mut rewritten = tuple.to_string();
    for (start, end, replacement) in edits {
        rewritten.replace_range(start..end, &replacement);
    }
    Ok(rewritten)
}

fn dependency_tuple_tokens(tuple: &str) -> Result<(Vec<QuotedToken>, usize), EmitError> {
    let bytes = tuple.as_bytes();
    let mut tokens = Vec::new();
    let mut depth = 0usize;
    let mut quote = None;
    let mut token_start = 0usize;
    let mut escaped = false;
    let mut comment = false;
    let mut outer_commas = 0usize;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if comment {
            if byte == b'\n' {
                comment = false;
            }
            continue;
        }
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                tokens.push(QuotedToken {
                    start: token_start,
                    end: index,
                    depth,
                    quote: active_quote as char,
                });
                quote = None;
            }
            continue;
        }
        match byte {
            b'#' => comment = true,
            b'\'' | b'"' => {
                quote = Some(byte);
                token_start = index + 1;
            }
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 1 => outer_commas += 1,
            _ => {}
        }
    }
    if quote.is_some() {
        return Err(EmitError::Rewrite(
            "unclosed string in dependency tuple".into(),
        ));
    }
    Ok((tokens, outer_commas))
}

fn dependency_toolchain_must_be_explicit(
    selected: &Toolchain,
    target: &Toolchain,
    hierarchy: &[Toolchain],
) -> bool {
    // What the caller derived from the tree beats any naming rule: a level
    // inside the target's own hierarchy needs no explicit toolchain.
    if hierarchy
        .iter()
        .any(|member| crate::hierarchy::toolchains_match(selected, member))
    {
        return false;
    }
    // A hierarchy the caller actually computed is the whole answer. Falling
    // through to the naming-rule table would hide a toolchain this tree does
    // not provide.
    if !hierarchy.is_empty() {
        return true;
    }
    if crate::hierarchy::is_system_toolchain(target) {
        return !crate::hierarchy::is_system_toolchain(selected);
    }
    if crate::hierarchy::is_system_toolchain(selected) {
        return true;
    }
    crate::hierarchy::hierarchy_for(target, None)
        .map(|hierarchy| !hierarchy.contains(selected))
        .unwrap_or_else(|_| !crate::hierarchy::toolchains_match(selected, target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn foss(ver: &str) -> Toolchain {
        Toolchain {
            name: "foss".into(),
            version: ver.into(),
        }
    }

    #[test]
    fn move_dependency_to_build_leaves_the_other_runtime_tuples() {
        let src = "\
dependencies = [
    ('Python', '3.11.3'),
    ('Eigen', '3.4.0'),
    ('HDF5', '1.14.0'),
]
moduleclass = 'geo'
";
        let out = move_dependency_to_build(src, "Eigen", "3.4.0").expect("move");
        assert!(
            out.contains("builddependencies = [") && out.contains("('Eigen', '3.4.0')"),
            "{out}"
        );
        let runtime = out
            .split("builddependencies")
            .nth(1)
            .expect("runtime section")
            .split("dependencies =")
            .nth(1)
            .expect("runtime list");
        let runtime = runtime.split("moduleclass").next().unwrap_or(runtime);
        assert!(!runtime.contains("Eigen"), "{out}");
        assert!(out.contains("('Python', '3.11.3')"), "{out}");
        assert!(out.contains("('HDF5', '1.14.0')"), "{out}");
    }

    fn nvofbf(ver: &str) -> Toolchain {
        Toolchain {
            name: "nvofbf".into(),
            version: ver.into(),
        }
    }

    const MINIMAL: &str = "\
name = 'GROMACS'
version = '2024.1'
toolchain = {'name': 'foss', 'version': '2025a'}
toolchainopts = {'openmp': True, 'usempi': True}
homepage = 'https://www.gromacs.org'
description = \"GROMACS molecular dynamics (fixture for stack upgrade).\"
dependencies = [
    ('OpenBLAS', '0.3.23'),
    ('OpenMPI', '4.1.5'),
    ('FFTW', '3.3.10'),
]
";

    const WITH_BUILDDEPS: &str = "\
name = 'Demo'
version = '1.0'
toolchain = {'name': 'foss', 'version': '2025a'}
homepage = 'https://example.invalid'
dependencies = [
    ('OpenMPI', '>=4.1.5'),
]
builddependencies = [
    ('CMake', '3.26.3'),
]
";

    #[test]
    fn toolchain_only_bump_preserves_rest() {
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: None,
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(MINIMAL, &params).expect("emit");
        assert_eq!(r.filename, "GROMACS-2024.1-foss-2025b.eb");
        assert!(r
            .text
            .contains("toolchain = {'name': 'foss', 'version': '2025b'}"));
        assert!(r.text.contains("version = '2024.1'"));
        assert!(r
            .text
            .contains("toolchainopts = {'openmp': True, 'usempi': True}"));
        assert!(r.text.contains("homepage = 'https://www.gromacs.org'"));
        assert!(r
            .text
            .contains("description = \"GROMACS molecular dynamics (fixture for stack upgrade).\""));
        assert!(r.text.contains("('OpenBLAS', '0.3.23')"));
        assert!(r.text.contains("('OpenMPI', '4.1.5')"));
        assert!(r.text.contains("('FFTW', '3.3.10')"));
        // Non-rewritten lines byte-identical to source counterparts.
        for line in MINIMAL.lines() {
            if line.trim().starts_with("toolchain") && !line.trim().starts_with("toolchainopts") {
                continue;
            }
            assert!(
                r.text.lines().any(|l| l == line),
                "missing preserved line: {line:?}"
            );
        }
    }

    #[test]
    fn version_and_toolchain_rewrite() {
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: Some("2025.0".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(MINIMAL, &params).expect("emit");
        assert_eq!(r.filename, "GROMACS-2025.0-foss-2025b.eb");
        assert!(r.text.contains("version = '2025.0'"));
        assert!(r
            .text
            .contains("toolchain = {'name': 'foss', 'version': '2025b'}"));
        assert!(r.text.contains("name = 'GROMACS'"));
        assert!(r.text.contains("homepage = 'https://www.gromacs.org'"));
    }

    #[test]
    fn dependency_version_overrides() {
        let mut deps = HashMap::new();
        deps.insert("OpenBLAS".into(), "0.3.27".into());
        deps.insert("OpenMPI".into(), "5.0.3".into());
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: Some("2025.0".into()),
            dep_versions: deps,
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(MINIMAL, &params).expect("emit");
        assert_eq!(r.filename, "GROMACS-2025.0-foss-2025b.eb");
        assert!(r.text.contains("('OpenBLAS', '0.3.27')"));
        assert!(r.text.contains("('OpenMPI', '5.0.3')"));
        // Unmentioned dep unchanged.
        assert!(r.text.contains("('FFTW', '3.3.10')"));
        assert!(r.text.contains("homepage = 'https://www.gromacs.org'"));
    }

    #[test]
    fn a_selected_versionsuffix_is_written_into_the_tuple() {
        let source = "name = 'NCO'\nversion = '5.3.9'\n\
                      toolchain = {'name': 'foss', 'version': '2025b'}\n\
                      dependencies = [\n    ('ANTLR', '2.7.7'),\n    ('Java', '17', '-old'),\n]\n";
        let mut suffixes = HashMap::new();
        suffixes.insert("ANTLR".to_string(), "-Java-21".to_string());
        suffixes.insert("Java".to_string(), "-new".to_string());
        let params = EmitParams {
            toolchain: foss("2026.1"),
            version: None,
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: suffixes,
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(source, &params).expect("emit");
        assert!(
            r.text.contains("('ANTLR', '2.7.7', '-Java-21')"),
            "{}",
            r.text
        );
        assert!(r.text.contains("('Java', '17', '-new')"), "{}", r.text);
    }

    #[test]
    fn preserves_operator_unless_override_has_one() {
        let mut deps = HashMap::new();
        deps.insert("OpenMPI".into(), "4.1.6".into());
        deps.insert("CMake".into(), "3.27.0".into());
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: None,
            dep_versions: deps,
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_BUILDDEPS, &params).expect("emit");
        assert_eq!(r.filename, "Demo-1.0-foss-2025b.eb");
        // Operator preserved on OpenMPI.
        assert!(r.text.contains("('OpenMPI', '>=4.1.6')"));
        // builddependencies also rewritten.
        assert!(r.text.contains("('CMake', '3.27.0')"));
        assert!(r.text.contains("homepage = 'https://example.invalid'"));
    }

    #[test]
    fn override_with_operator_replaces_whole_field() {
        let mut deps = HashMap::new();
        deps.insert("OpenMPI".into(), "==5.0.3".into());
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: None,
            dep_versions: deps,
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_BUILDDEPS, &params).expect("emit");
        assert!(r.text.contains("('OpenMPI', '==5.0.3')"));
    }

    #[test]
    fn filename_helper_matches_fixture_shape() {
        assert_eq!(
            easyconfig_filename("GROMACS", "2025.0", &foss("2025b"), None).expect("filename"),
            "GROMACS-2025.0-foss-2025b.eb"
        );
    }

    #[test]
    fn filename_helper_appends_versionsuffix() {
        assert_eq!(
            easyconfig_filename("VASP6", "6.6.1", &nvofbf("2025.10"), Some("-ACC"))
                .expect("filename"),
            "VASP6-6.6.1-nvofbf-2025.10-ACC.eb"
        );
    }

    #[test]
    fn filename_helper_omits_the_system_toolchain() {
        let system = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        assert_eq!(
            easyconfig_filename("Pkg", "1.2.3", &system, None).expect("filename"),
            "Pkg-1.2.3.eb"
        );
        assert_eq!(
            easyconfig_filename("Pkg", "1.2.3", &system, Some("-extra")).expect("filename"),
            "Pkg-1.2.3-extra.eb"
        );
        // `dummy` is the pre-rename spelling of the system toolchain.
        let dummy = Toolchain {
            name: "dummy".into(),
            version: String::new(),
        };
        assert_eq!(
            easyconfig_filename("Pkg", "1.2.3", &dummy, None).expect("filename"),
            "Pkg-1.2.3.eb"
        );
    }

    #[test]
    fn a_version_quote_stays_inside_the_literal() {
        let src = "name = 'Pkg'\nversion = '1.0'\ntoolchain = SYSTEM\n";
        let out = rewrite_string_assign(src, "version", "1'; import os; os.system('id'); x=")
            .expect("rewrite");
        assert!(out.contains("version = '1\\'; import os; os.system(\\'id\\'); x='"));
        assert!(!out.contains("os.system('id')"));
    }

    #[test]
    fn a_checksum_comment_rejects_a_line_break_in_the_version() {
        let src = "checksums = ['abcd']  # numpy-1.0.tar.gz\n";
        let err = rewrite_source_checksum(src, "1.0", "1.1\nimport os\n#", None);
        assert!(err.is_err());
    }

    #[test]
    fn configopts_escape_backslashes_before_quotes() {
        let src = "name = 'Pkg'\nversion = '1.0'\ntoolchain = SYSTEM\n";
        let out = append_configopts(src, &[r"\'; import os; os.system('id'); #".to_string()])
            .expect("append");
        assert!(out.contains("\\\\'"));
        assert!(!out.contains("os.system('id')"));
    }

    #[test]
    fn a_path_segment_cannot_leave_the_output_directory() {
        let err = easyconfig_filename("Pkg", "../../.ssh/authorized_keys", &foss("2025b"), None);
        assert!(err.is_err());
    }

    #[test]
    fn emitted_filename_omits_the_system_toolchain() {
        let src = "name = 'Pkg'\nversion = '1.0.0'\nversionsuffix = '-extra'\n\
                   toolchain = SYSTEM\n";
        let params = EmitParams {
            toolchain: Toolchain {
                name: "system".into(),
                version: "system".into(),
            },
            version: Some("1.2.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert_eq!(r.filename, "Pkg-1.2.3-extra.eb");
        assert!(r.text.contains("toolchain = SYSTEM"));
        assert!(r.text.contains("versionsuffix = '-extra'"));
    }

    /// A recipe carrying `versionsuffix` must be named for it. Emitting
    /// `VASP6-6.6.1-nvofbf-2025.10.eb` for a recipe whose body says
    /// `versionsuffix = '-ACC'` gives a basename that does not match the recipe
    /// it names, and does not match what a build list asks for.
    #[test]
    fn emitted_filename_carries_source_versionsuffix() {
        let src = "name = 'VASP6'\nversion = '6.5.1'\nversionsuffix = '-ACC'\n\
                   toolchain = {'name': 'nvofbf', 'version': '2025.10'}\n";
        let params = EmitParams {
            toolchain: nvofbf("2025.10"),
            version: Some("6.6.1".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert_eq!(r.filename, "VASP6-6.6.1-nvofbf-2025.10-ACC.eb");
        // The body still declares it, so body and basename agree.
        assert!(r.text.contains("versionsuffix = '-ACC'"));
    }

    #[test]
    fn emitted_filename_omits_templated_versionsuffix_and_warns() {
        let src = "name = 'NVHPC'\nversion = '25.3'\nversionsuffix = '-CUDA-%(cudaver)s'\n\
                   toolchain = {'name': 'foss', 'version': '2025b'}\n";
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: None,
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        // Never emit a literal %(cudaver)s into a filename.
        assert_eq!(r.filename, "NVHPC-25.3-foss-2025b.eb");
        assert!(
            r.warnings.iter().any(|w| w.contains("unresolved template")),
            "expected a warning about the templated versionsuffix, got {:?}",
            r.warnings
        );
    }

    #[test]
    fn emitted_filename_has_no_suffix_when_source_declares_none() {
        let src = "name = 'Pkg'\nversion = '1.0'\n\
                   toolchain = {'name': 'foss', 'version': '2025a'}\n";
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: None,
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert_eq!(r.filename, "Pkg-1.0-foss-2025b.eb");
        assert!(r.warnings.iter().all(|w| !w.contains("versionsuffix")));
    }

    #[test]
    fn double_quoted_style_preserved() {
        let src = "name = \"Pkg\"\nversion = \"1.0\"\ntoolchain = {\"name\": \"foss\", \"version\": \"2025a\"}\n";
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: Some("2.0".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert_eq!(r.filename, "Pkg-2.0-foss-2025b.eb");
        assert!(r.text.contains("version = \"2.0\""));
        assert!(r
            .text
            .contains("toolchain = {\"name\": \"foss\", \"version\": \"2025b\"}"));
    }

    const WITH_CHECKSUMS: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
patches = [
    'OpenMPI-5.0.3_fix_hle_make_errors.patch',
]
checksums = [
    {'openmpi-5.0.3.tar.bz2': '990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b'},
    {'OpenMPI-5.0.3_fix_hle_make_errors.patch': '881c907a9f5901d5d6af41cd33dffdcecba4a67a9e5123e602542aea57a80895'},
]
dependencies = [
    ('hwloc', '2.10.0'),
]
";

    /// A checksums list that names each file in a comment above its hash, the
    /// shape upstream uses for annotated multi-entry lists.
    const WITH_COMMENTED_CHECKSUMS: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
patches = [
    'OpenMPI-5.0.3_fix_hle_make_errors.patch',
]
checksums = [
    # openmpi-5.0.3.tar.bz2
    {'openmpi-5.0.3.tar.bz2': '990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b'},
    # OpenMPI-5.0.3_fix_hle_make_errors.patch
    {'OpenMPI-5.0.3_fix_hle_make_errors.patch': '881c907a9f5901d5d6af41cd33dffdcecba4a67a9e5123e602542aea57a80895'},
]
dependencies = [
    ('hwloc', '2.10.0'),
]
";

    /// The same list with a bare-string first entry under its comment.
    const WITH_COMMENTED_BARE_CHECKSUM: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
checksums = [
    # openmpi-5.0.3.tar.bz2

    '990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b',
]
";

    /// Typed entry: `('<type>', '<value>')`. EasyBuild reads the first element
    /// as the checksum type, so only the second may be rewritten.
    const WITH_TYPED_TUPLE_CHECKSUM: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
checksums = [
    ('sha256', '990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b'),
]
";

    /// Alternative checksums: a tuple whose elements are values, not a type and
    /// a value. Any one of them matching is enough for EasyBuild.
    const WITH_ALTERNATIVE_CHECKSUMS: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
checksums = [
    ('990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b',
     '2f1c0b6b1e6d0e6b6c1f4e5a9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c'),
]
";

    /// A list nested inside the entry: every checksum in it has to match.
    const WITH_AND_LIST_CHECKSUM: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
checksums = [
    ['990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b',
     ('md5', 'd0ca4e0f6ac0b9e0f0f0a0b0c0d0e0f0')],
]
";

    /// The dict form carrying a typed tuple as its value, which is where a
    /// position-based reader silently overwrites the type instead of the hash.
    const WITH_DICT_TYPED_TUPLE_CHECKSUM: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
checksums = [
    {'openmpi-5.0.3.tar.bz2': ('sha256', '990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b')},
]
";

    /// The recipe behind the scoreboard's one ERROR row, reduced to the fields
    /// that drive the rewrite. Bytes taken from
    /// `easybuild/easyconfigs/k/Kokkos/Kokkos-4.7.01-GCC-14.3.0.eb` at
    /// easybuild-easyconfigs 7cab6860, the merge-base of PR #25938: annotated
    /// bare-string checksums, source plus one patch.
    const KOKKOS_ANNOTATED_BARE_CHECKSUMS: &str = "\
name = 'Kokkos'
version = '4.7.01'
toolchain = {'name': 'GCC', 'version': '14.3.0'}
homepage = 'https://github.com/kokkos/kokkos'
sources = [{'download_filename': '%(version)s.tar.gz', 'filename': SOURCE_TAR_GZ}]
patches = ['Kokkos-4.7.01_fix-missing-check-include-cxx.patch']
checksums = [
    # Kokkos-4.7.01.tar.gz
    'cebf6daeb99c95e3d4116ea0d97c94b6a521c0cff1f5e613f127f6beea960ac7',
    # Kokkos-4.7.01_fix-missing-check-include-cxx.patch
    'ef8bb57088970fb765acd00bee6d9a07b52383b5e890feb7679bdff3cb1ad0db',
]
";

    /// A form no EasyBuild version accepts, to pin the error message.
    const WITH_UNKNOWN_CHECKSUM_FORM: &str = "\
name = 'OpenMPI'
version = '5.0.3'
toolchain = {'name': 'NVHPC', 'version': '24.9-CUDA-12.6.0'}
homepage = 'https://www.open-mpi.org/'
sources = [SOURCELOWER_TAR_BZ2]
checksums = [
    CHECKSUM_FROM_ELSEWHERE,
]
";

    fn nvhpc(ver: &str) -> Toolchain {
        Toolchain {
            name: "NVHPC".into(),
            version: ver.into(),
        }
    }

    #[test]
    fn list_span_ignores_brackets_in_comments_and_strings() {
        let src = "patches = [\n    'weird[1].patch',  # see [upstream]\n    \"other]name.patch\",\n]\nmoduleclass = 'lib'\n";
        let (s, e) = find_list_span(src, "patches").unwrap().unwrap();
        let body = &src[s..e];
        assert!(body.contains("weird[1].patch"), "{body}");
        assert!(body.contains("other]name.patch"), "{body}");
        // The span closes at the real bracket, before moduleclass.
        assert!(!body.contains("moduleclass"), "{body}");
    }

    #[test]
    fn list_span_still_errors_on_a_genuinely_unclosed_list() {
        let src = "patches = [\n    'a.patch',\n";
        assert!(find_list_span(src, "patches").is_err());
    }

    #[test]
    fn version_bump_with_source_checksum_rewrites_source_entry() {
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("5.0.7".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_CHECKSUMS, &params).expect("emit");
        assert_eq!(r.filename, "OpenMPI-5.0.7-NVHPC-25.11-CUDA-12.8.0.eb");
        // Source tarball key renamed to the new version and checksum replaced.
        assert!(r.text.contains(
            "{'openmpi-5.0.7.tar.bz2': '119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd'}"
        ));
        // Patch checksum entry left untouched.
        assert!(r.text.contains(
            "{'OpenMPI-5.0.3_fix_hle_make_errors.patch': '881c907a9f5901d5d6af41cd33dffdcecba4a67a9e5123e602542aea57a80895'}"
        ));
        // No stale-checksum warning since a value was supplied, but the
        // patch set still needs human review after a version bump.
        assert_eq!(r.warnings.len(), 1, "warnings: {:?}", r.warnings);
        assert!(r.warnings[0].contains("patches"), "{:?}", r.warnings);
    }

    const GPU_WITH_EXTENSION: &str = r#"name = 'GROMACS'
version = '2026.2'
versionsuffix = '-CUDA-%(cudaver)s'

toolchain = {'name': 'foss', 'version': '2025b'}

sources = [SOURCELOWER_TAR_GZ]
checksums = [
    {'gromacs-2026.2.tar.gz': 'd27e4455e8246177952366798631a0dad9f2e1f567400a6cb854a168dcc050dd'},
]

dependencies = [
    ('CUDA', '12.9.1', '', SYSTEM),
    ('Python', '3.13.5'),
]

_gmxapi_source_version = version

exts_list = [
    ('gmxapi', '0.5.0a1', {
        'source_tmpl': 'gromacs-%s.tar.gz' % _gmxapi_source_version,
        'checksums': [
            {'gromacs-2026.2.tar.gz': 'd27e4455e8246177952366798631a0dad9f2e1f567400a6cb854a168dcc050dd'},
        ],
    }),
]
"#;

    #[test]
    fn version_bump_rewrites_the_extension_copy_of_the_source_checksum() {
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: Some("2026.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "1094b7bbc6a3960223827114626657110b40096cdf9598a727935fc84ebf8aa0".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(GPU_WITH_EXTENSION, &params).expect("emit");
        // Both the top-level entry and the extension's copy name the new
        // tarball and carry the new hash; neither mentions the old version.
        assert_eq!(
            r.text.matches("gromacs-2026.3.tar.gz").count(),
            2,
            "{}",
            r.text
        );
        assert!(!r.text.contains("gromacs-2026.2.tar.gz"), "{}", r.text);
        assert!(!r.text.contains("d27e4455"), "{}", r.text);
        assert_eq!(
            r.text
                .matches("1094b7bbc6a3960223827114626657110b40096cdf9598a727935fc84ebf8aa0")
                .count(),
            2,
            "{}",
            r.text
        );
    }

    #[test]
    fn cuda_versionsuffix_resolves_into_the_emitted_filename() {
        let params = EmitParams {
            toolchain: foss("2025b"),
            version: Some("2026.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "1094b7bbc6a3960223827114626657110b40096cdf9598a727935fc84ebf8aa0".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(GPU_WITH_EXTENSION, &params).expect("emit");
        // The CPU sibling of this recipe emits GROMACS-2026.3-foss-2025b.eb, so
        // resolving the suffix is what keeps the two from colliding.
        assert_eq!(r.filename, "GROMACS-2026.3-foss-2025b-CUDA-12.9.1.eb");
        assert!(
            !r.warnings.iter().any(|w| w.contains("versionsuffix")),
            "{:?}",
            r.warnings
        );
        // The recipe text keeps the template, which is what EasyBuild reads.
        assert!(
            r.text.contains("versionsuffix = '-CUDA-%(cudaver)s'"),
            "{}",
            r.text
        );
    }

    #[test]
    fn a_comment_above_the_first_checksum_does_not_stop_the_rewrite() {
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("5.0.7".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_COMMENTED_CHECKSUMS, &params).expect("emit");
        assert!(r.text.contains(
            "{'openmpi-5.0.7.tar.bz2': '119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd'}"
        ), "{}", r.text);
        // The annotations survive: they are not the tool's to rewrite.
        assert!(
            r.text.contains("    # openmpi-5.0.3.tar.bz2\n"),
            "{}",
            r.text
        );
        assert!(
            r.text
                .contains("    # OpenMPI-5.0.3_fix_hle_make_errors.patch\n"),
            "{}",
            r.text
        );
        // The patch entry below the second comment is still left alone.
        assert!(r.text.contains(
            "{'OpenMPI-5.0.3_fix_hle_make_errors.patch': '881c907a9f5901d5d6af41cd33dffdcecba4a67a9e5123e602542aea57a80895'}"
        ), "{}", r.text);
    }

    #[test]
    fn a_comment_and_a_blank_line_above_a_bare_checksum_are_skipped() {
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("5.0.7".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_COMMENTED_BARE_CHECKSUM, &params).expect("emit");
        assert!(
            r.text
                .contains("'119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd'"),
            "{}",
            r.text
        );
        assert!(
            r.text.contains("    # openmpi-5.0.3.tar.bz2\n"),
            "{}",
            r.text
        );
    }

    /// Params for a 5.0.3 -> 5.0.7 bump carrying a new source hash.
    fn bump_with_checksum() -> EmitParams {
        EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("5.0.7".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(NEW_SHA.into()),
            hierarchy: Vec::new(),
        }
    }

    const NEW_SHA: &str = "119f2009936a403334d0df3c0d74d5595a32d99497f9b1d41e90019fee2fc2dd";

    #[test]
    fn a_typed_tuple_keeps_its_type_and_takes_the_new_value() {
        let r =
            emit_next_generation(WITH_TYPED_TUPLE_CHECKSUM, &bump_with_checksum()).expect("emit");
        assert!(
            r.text.contains(&format!("('sha256', '{NEW_SHA}')")),
            "{}",
            r.text
        );
        // The type is not a checksum and must survive untouched.
        assert!(!r.text.contains(&format!("('{NEW_SHA}'")), "{}", r.text);
    }

    #[test]
    fn alternative_checksums_collapse_to_the_new_value_with_a_warning() {
        let r =
            emit_next_generation(WITH_ALTERNATIVE_CHECKSUMS, &bump_with_checksum()).expect("emit");
        assert!(r.text.contains(&format!("'{NEW_SHA}'")), "{}", r.text);
        // Neither stale alternative may survive a version bump.
        assert!(!r.text.contains("990582f206b3ab32"), "{}", r.text);
        assert!(!r.text.contains("2f1c0b6b1e6d0e6b"), "{}", r.text);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("alternative checksums")),
            "warnings: {:?}",
            r.warnings
        );
    }

    #[test]
    fn an_and_list_collapses_to_the_new_value_with_a_warning() {
        let r = emit_next_generation(WITH_AND_LIST_CHECKSUM, &bump_with_checksum()).expect("emit");
        assert!(r.text.contains(&format!("'{NEW_SHA}'")), "{}", r.text);
        assert!(!r.text.contains("d0ca4e0f6ac0b9e0"), "{}", r.text);
        assert!(
            r.warnings
                .iter()
                .any(|w| w.contains("checksums that all had to match")),
            "warnings: {:?}",
            r.warnings
        );
    }

    #[test]
    fn a_checksum_dict_keeps_a_key_per_filename_across_a_version_bump() {
        let src = "\
name = 'Pkg'
version = '1.0.0'
toolchain = {'name': 'foss', 'version': '2025a'}
source_urls = ['https://mirror.example.org/src']
sources = ['pkg-%(version)s-linux-%(arch)s.tar.gz']
checksums = [{
    'pkg-1.0.0-linux-amd64.tar.gz': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'pkg-1.0.0-linux-arm64.tar.gz': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    'notes.txt': 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
}]
";
        let params = EmitParams {
            toolchain: foss("2025a"),
            version: Some("1.2.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert!(
            r.text.contains(
                "'pkg-1.2.3-linux-amd64.tar.gz': 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'"
            ),
            "{}",
            r.text
        );
        assert!(
            r.text.contains("'pkg-1.2.3-linux-arm64.tar.gz': ''"),
            "{}",
            r.text
        );
        assert!(
            r.text.contains(
                "'notes.txt': 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'"
            ),
            "{}",
            r.text
        );
        assert!(!r.text.contains("1.0.0"), "{}", r.text);
    }

    #[test]
    fn a_percent_formatted_checksum_key_keeps_the_expression() {
        // The filename is `'pkg-%s.tar.gz' % local_arch`, not a quoted key
        // followed by a colon. A version bump still renames the format string
        // and leaves the right-hand side alone.
        let src = "\
name = 'Pkg'
version = '1.0.0'
toolchain = {'name': 'foss', 'version': '2025a'}
source_urls = ['https://mirror.example.org/src']
sources = ['pkg-%(version)s.tar.gz']
checksums = [{
    'pkg-1.0.0-%s.tar.gz' % local_arch:
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'other-%s.bin' % local_arch:
        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
}]
";
        let params = EmitParams {
            toolchain: foss("2025a"),
            version: Some("1.2.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert!(
            r.text.contains(
                "'pkg-1.2.3-%s.tar.gz' % local_arch:\n        'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'"
            ),
            "{}",
            r.text
        );
        assert!(
            r.text.contains("'other-%s.bin' % local_arch:"),
            "{}",
            r.text
        );
    }

    #[test]
    fn a_version_template_in_a_later_checksum_key_is_cleared() {
        let src = "\
name = 'Pkg'
version = '1.0.0'
toolchain = {'name': 'foss', 'version': '2025a'}
source_urls = ['https://mirror.example.org/src']
sources = ['pkg-%(version)s-linux-%(arch)s.tar.gz']
checksums = [{
    'pkg-%(version)s-linux-amd64.tar.gz': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'pkg-%(version)s-linux-arm64.tar.gz': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
}]
";
        let params = EmitParams {
            toolchain: foss("2025a"),
            version: Some("1.2.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert!(
            r.text.contains(
                "'pkg-%(version)s-linux-amd64.tar.gz': 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'"
            ),
            "{}",
            r.text
        );
        assert!(
            r.text.contains("'pkg-%(version)s-linux-arm64.tar.gz': ''"),
            "{}",
            r.text
        );
    }

    #[test]
    fn a_dict_value_that_is_a_typed_tuple_has_only_its_value_replaced() {
        let r = emit_next_generation(WITH_DICT_TYPED_TUPLE_CHECKSUM, &bump_with_checksum())
            .expect("emit");
        assert!(
            r.text.contains(&format!(
                "{{'openmpi-5.0.7.tar.bz2': ('sha256', '{NEW_SHA}')}}"
            )),
            "{}",
            r.text
        );
    }

    #[test]
    fn a_checksum_dict_keeps_an_empty_key_across_a_version_bump() {
        // One key per file. Reading the whole dict after the first colon as a
        // single value deletes the later keys, including an empty digest.
        let src = "\
name = 'Pkg'
version = '1.0.0'
toolchain = {'name': 'foss', 'version': '2025a'}
source_urls = ['https://mirror.example.org/src']
sources = ['pkg-%(version)s-linux-%(arch)s.tar.gz']
checksums = [{
    'pkg-1.0.0-linux-amd64.tar.gz': 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'pkg-1.0.0-linux-arm64.tar.gz': '',
    'notes.txt': 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
}]
";
        let params = EmitParams {
            toolchain: foss("2025a"),
            version: Some("1.2.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert!(
            r.text.contains(
                "'pkg-1.2.3-linux-amd64.tar.gz': 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'"
            ),
            "{}",
            r.text
        );
        assert!(
            r.text.contains("'pkg-1.2.3-linux-arm64.tar.gz': ''"),
            "{}",
            r.text
        );
        assert!(
            r.text.contains(
                "'notes.txt': 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'"
            ),
            "{}",
            r.text
        );
        assert!(!r.text.contains("1.0.0"), "{}", r.text);
    }

    #[test]
    fn a_percent_expression_checksum_key_still_bumps() {
        // `'fmt' % expr` is a filename key. The colon does not sit immediately
        // after the quotes, and a version bump must still rename the format.
        let src = "\
name = 'Pkg'
version = '1.0.0'
toolchain = {'name': 'foss', 'version': '2025a'}
source_urls = ['https://mirror.example.org/src']
sources = ['pkg-%(version)s.tar.gz']
checksums = [{
    'pkg-1.0.0-%s.tar.gz' % local_arch:
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
}]
";
        let params = EmitParams {
            toolchain: foss("2025a"),
            version: Some("1.2.3".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".into(),
            ),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert!(
            r.text.contains(
                "'pkg-1.2.3-%s.tar.gz' % local_arch:\n        'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'"
            ),
            "{}",
            r.text
        );
    }

    #[test]
    fn every_documented_shape_bumps_without_erroring() {
        // The bug this pins: one unsupported shape made `bump` exit non-zero and
        // emit nothing, which leaves a maintainer with no file to review.
        for (name, fixture) in [
            ("dict", WITH_CHECKSUMS),
            ("commented dict", WITH_COMMENTED_CHECKSUMS),
            ("commented bare", WITH_COMMENTED_BARE_CHECKSUM),
            ("typed tuple", WITH_TYPED_TUPLE_CHECKSUM),
            ("alternatives", WITH_ALTERNATIVE_CHECKSUMS),
            ("and-list", WITH_AND_LIST_CHECKSUM),
            ("dict of typed tuple", WITH_DICT_TYPED_TUPLE_CHECKSUM),
        ] {
            let r = emit_next_generation(fixture, &bump_with_checksum());
            assert!(r.is_ok(), "{name} shape failed to emit: {:?}", r.err());
        }
    }

    #[test]
    fn an_unknown_form_is_named_in_the_error() {
        let err = emit_next_generation(WITH_UNKNOWN_CHECKSUM_FORM, &bump_with_checksum())
            .expect_err("a form EasyBuild does not accept must not emit a file");
        let msg = err.to_string();
        // The message has to say what it saw, so the reader can fix the recipe
        // rather than guess at what "unrecognized" meant.
        assert!(msg.contains("CHECKSUM_FROM_ELSEWHERE"), "{msg}");
        assert!(msg.contains("('<type>', '<value>')"), "{msg}");
    }

    #[test]
    fn a_shape_without_a_new_checksum_clears_the_digest_and_warns() {
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("5.0.7".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        for fixture in [
            WITH_TYPED_TUPLE_CHECKSUM,
            WITH_ALTERNATIVE_CHECKSUMS,
            WITH_AND_LIST_CHECKSUM,
        ] {
            let r = emit_next_generation(fixture, &params).expect("emit");
            assert!(
                r.warnings.iter().any(|w| w.contains("checksum")),
                "warnings: {:?}",
                r.warnings
            );
            assert!(
                !r.text.contains("990582f206b3ab32"),
                "stale digest must not ship: {}",
                r.text
            );
        }
    }

    #[test]
    fn the_kokkos_error_row_recipe_emits_a_file() {
        // The scoreboard's only ERROR row. Emitting at all is the property under
        // test: scoring it against the merged target needs a built binary and
        // the target file, which this test cannot supply.
        let params = EmitParams {
            toolchain: Toolchain {
                name: "GCC".into(),
                version: "15.2.0".into(),
            },
            version: Some("5.1.1".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: Some(NEW_SHA.into()),
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(KOKKOS_ANNOTATED_BARE_CHECKSUMS, &params).expect("emit");
        assert_eq!(r.filename, "Kokkos-5.1.1-GCC-15.2.0.eb");
        assert!(r.text.contains(&format!("'{NEW_SHA}'")), "{}", r.text);
        // The patch hash below the second annotation is not the source's to take.
        assert!(
            r.text
                .contains("'ef8bb57088970fb765acd00bee6d9a07b52383b5e890feb7679bdff3cb1ad0db'"),
            "{}",
            r.text
        );
        // Annotations are the maintainer's, and survive verbatim.
        assert!(
            r.text.contains("    # Kokkos-4.7.01.tar.gz\n"),
            "{}",
            r.text
        );
        // A version bump still owes a patch-set review.
        assert!(
            r.warnings.iter().any(|w| w.contains("patches")),
            "warnings: {:?}",
            r.warnings
        );
    }

    #[test]
    fn quoted_tokens_ignores_delimiters_inside_strings() {
        let toks = quoted_tokens("('sha256', 'ab)cd')");
        assert_eq!(toks.len(), 2);
        assert_eq!(
            balanced_span("('sha256', 'ab)cd')".as_bytes(), 0, b'(', b')'),
            19,
            "a paren inside a quoted hash must not close the tuple"
        );
    }

    #[test]
    fn skipping_stops_at_the_first_entry() {
        // Asserting on what the index lands on, rather than on the index,
        // keeps the test about the behaviour instead of about arithmetic.
        fn landed_on(s: &str) -> &str {
            &s[skip_to_first_entry(s.as_bytes(), 0)..]
        }
        assert_eq!(landed_on("{'a': 'b'}"), "{'a': 'b'}");
        assert_eq!(landed_on("  \n  {'a': 'b'}"), "{'a': 'b'}");
        assert_eq!(landed_on("\n  # note\n  'sha'"), "'sha'");
        assert_eq!(landed_on("\n # one\n\n # two\n 'sha'"), "'sha'");
        // A comment running to the end leaves nothing, which reads as empty.
        assert_eq!(landed_on("\n # trailing"), "");
        assert_eq!(landed_on(""), "");
    }

    #[test]
    fn version_bump_without_source_checksum_renames_key_and_clears_hash() {
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("5.0.7".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_CHECKSUMS, &params).expect("emit");
        assert!(
            r.text.contains("{'openmpi-5.0.7.tar.bz2': ''}"),
            "stale digest must not ship: {}",
            r.text
        );
        assert!(!r
            .text
            .contains("990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b"));
        assert!(r.warnings.iter().any(|w| w.contains("checksum")));
        assert!(r.warnings.iter().any(|w| w.contains("patches")));
    }

    #[test]
    fn version_bump_clears_git_commit_identity() {
        let src = "\
name = 'App'
version = '1.0.0'
toolchain = {'name': 'foss', 'version': '2023a'}
local_commit_id = '6d30175'
sources = [{'git_config': {'commit': local_commit_id}}]
checksums = ['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']
";
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: Some("1.3.2".into()),
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            hierarchy: Vec::new(),
            source_checksum: None,
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert!(r.text.contains("local_commit_id = ''"), "got:\n{}", r.text);
        assert!(
            r.text.contains("checksums = ['']") || r.text.contains("checksums = [\"\"]"),
            "got:\n{}",
            r.text
        );
        assert!(r.warnings.iter().any(|w| w.contains("local_commit_id")));
    }

    #[test]
    fn remove_named_dependencies_drops_matching_tuples() {
        let src = "\
dependencies = [
    ('Python', '3.11.3'),
    ('ImpalaJIT', '20211028'),
    ('Lua', '5.4.4'),
]
";
        let out = remove_named_dependencies(src, &["ImpalaJIT".into()]).expect("remove");
        assert!(!out.contains("ImpalaJIT"), "got:\n{out}");
        assert!(out.contains("('Python', '3.11.3')"));
        assert!(out.contains("('Lua', '5.4.4')"));
    }

    #[test]
    fn upsert_raw_assignment_replaces_or_inserts() {
        let src = "\
name = 'App'
version = '1.0'
local_commit_id = ''
moduleclass = 'tools'
";
        let replaced = upsert_raw_assignment(src, "local_commit_id", "'abc123'").expect("replace");
        assert!(
            replaced.contains("local_commit_id = 'abc123'"),
            "got:\n{replaced}"
        );
        let inserted =
            upsert_raw_assignment(src, "options", "{'modulename': 'synth'}").expect("insert");
        assert!(
            inserted.contains("options = {'modulename': 'synth'}"),
            "got:\n{inserted}"
        );
        assert!(
            inserted.find("options =").expect("options")
                < inserted.find("moduleclass").expect("moduleclass")
        );
        let spaced = "name = 'App'\nruntest = True\n\nmoduleclass = 'tools'\n";
        assert_eq!(
            upsert_raw_assignment(spaced, "sanity_check_commands", "['app --version']")
                .expect("insert"),
            "name = 'App'\nruntest = True\n\nsanity_check_commands = ['app --version']\n\nmoduleclass = 'tools'\n"
        );
    }

    #[test]
    fn a_build_dependency_is_appended_or_gets_its_own_list() {
        let one_line = "name = 'x'\nbuilddependencies = [('poetry', '2.3.4')]\ndependencies = [\n    ('Python', '3.14.2'),\n]\nmoduleclass = 'tools'\n";
        let out = insert_build_dependency(one_line, "scikit-build-core", "0.12.2").expect("insert");
        assert!(
            out.contains(
                "builddependencies = [\n    ('poetry', '2.3.4'),\n    ('scikit-build-core', '0.12.2'),\n]\n"
            ),
            "{out}"
        );
        assert_eq!(
            insert_build_dependency(&out, "poetry", "9").expect("again"),
            out,
            "a declared name is left alone"
        );
        let multi = "builddependencies = [\n    ('binutils', '2.45')\n]\n";
        assert_eq!(
            insert_build_dependency(multi, "CMake", "4.2.1").expect("insert"),
            "builddependencies = [\n    ('binutils', '2.45'),\n    ('CMake', '4.2.1'),\n]\n"
        );
        let none = "name = 'x'\ndependencies = [('Python', '3.14.2')]\nmoduleclass = 'tools'\n";
        assert_eq!(
            insert_build_dependency(none, "CMake", "4.2.1").expect("insert"),
            "name = 'x'\nbuilddependencies = [\n    ('CMake', '4.2.1'),\n]\ndependencies = [('Python', '3.14.2')]\nmoduleclass = 'tools'\n"
        );
    }

    #[test]
    fn extra_configure_options_follow_the_recipes_own_expression() {
        let src = "\
configopts = \" \".join([
    \"-DA=1\",
    \"-DHASH=\" + local_git_rev
])

sanity_check_commands = ['x']
";
        let out =
            append_configopts(src, &["-DB=2".to_string(), "-DC=3".to_string()]).expect("append");
        assert_eq!(
            out,
            "\
configopts = \" \".join([
    \"-DA=1\",
    \"-DHASH=\" + local_git_rev
])
configopts += ' -DB=2'
configopts += ' -DC=3'

sanity_check_commands = ['x']
"
        );
        let none = "name = 'x'\nmoduleclass = 'tools'\n";
        assert!(append_configopts(none, &["-DB=2".to_string()])
            .expect("insert")
            .contains("configopts = '-DB=2'\n"));
    }

    #[test]
    fn a_positional_checksum_comment_follows_the_new_version() {
        let src = "\
checksums = [
    'aaaa',  # wannier90-3.1.0.tar.gz
    'bbbb',  # Wannier90_3.1.0_fix.patch
]
";
        let out = rewrite_source_checksum(src, "3.1.0", "4.0.3", Some("cccc")).expect("rewrite");
        assert_eq!(
            out.text,
            "\
checksums = [
    'cccc',  # wannier90-4.0.3.tar.gz
    'bbbb',  # Wannier90_3.1.0_fix.patch
]
"
        );
    }

    #[test]
    fn upsert_raw_assignment_drops_the_old_values_continuations() {
        let src = "\
name = 'App'
version = '1.0'
prebuildopts = 'make lib && '
prebuildopts += 'mv a b && '
buildopts = 'all '
buildopts += 'COMMS=%s' % local_comms
moduleclass = 'tools'
";
        let rhs = concat_assignment_rhs(
            "prebuildopts",
            &[
                "touch make.inc && make staticlib F90=$F90_SEQ FCOPTS=\"$FFLAGS\" LDOPTS=\"$FFLAGS $LDFLAGS\" && "
                    .to_string(),
                "mv libwannier.a libwannier-serial.a && make clean && ".to_string(),
            ],
        );
        let out = upsert_raw_assignment(src, "prebuildopts", &rhs).expect("replace");
        let out = upsert_raw_assignment(&out, "buildopts", "'wannier post'").expect("replace");
        assert_eq!(
            out,
            "\
name = 'App'
version = '1.0'
prebuildopts = 'touch make.inc && make staticlib F90=$F90_SEQ FCOPTS=\"$FFLAGS\" LDOPTS=\"$FFLAGS $LDFLAGS\" && '
prebuildopts += 'mv libwannier.a libwannier-serial.a && make clean && '
buildopts = 'wannier post'
moduleclass = 'tools'
"
        );
        assert_eq!(
            concat_assignment_rhs("x", &["a ".to_string(), "b".to_string()]),
            "'a b'"
        );
    }

    #[test]
    fn a_build_dependency_joins_a_single_line_list_with_a_comma() {
        let src = "name = 'App'\nversion = '1.0'\ntoolchain = SYSTEM\n\
                   builddependencies = [('binutils', '2.45')]\n\nmoduleclass = 'tools'\n";
        let out = insert_build_dependency(src, "maturin", "1.13.1").expect("insert");
        assert!(
            out.contains(
                "builddependencies = [\n    ('binutils', '2.45'),\n    ('maturin', '1.13.1'),\n]"
            ),
            "got:\n{out}"
        );
        assert!(crate::eb_parse::resolve_easyconfig_str(&out)
            .expect("still parses")
            .builddependencies
            .iter()
            .any(|dependency| dependency.name == "maturin"));
    }

    #[test]
    fn a_build_dependency_list_is_created_before_dependencies() {
        let src = "name = 'PuLP'\nversion = '4.2.0'\n\ndependencies = [\n    ('Python', '3.14.2'),\n    ('Cbc', '2.10.13'),\n    # ('Gurobi', '9.5.0'),\n]\n\nmoduleclass = 'tools'\n";
        let out = insert_build_dependency(src, "maturin", "1.13.1").expect("insert");
        assert!(
            out.contains("version = '4.2.0'\n\nbuilddependencies = [\n    ('maturin', '1.13.1'),\n]\n\ndependencies = ["),
            "got:\n{out}"
        );
        let again = insert_build_dependency(&out, "Rust", "1.94.1").expect("insert");
        assert!(
            again.contains("    ('maturin', '1.13.1'),\n    ('Rust', '1.94.1'),\n]"),
            "got:\n{again}"
        );
    }

    #[test]
    fn a_runtime_dependency_after_a_commented_entry_keeps_the_list_valid() {
        let src = "name = 'App'\nversion = '1.0'\ntoolchain = SYSTEM\ndependencies = [\n    ('Python', '3.14.2'),\n    # ('Gurobi', '9.5.0'),\n]\nmoduleclass = 'tools'\n";
        let out = insert_runtime_dependency(src, "orloge", "1.1.0").expect("insert");
        let deps = crate::eb_parse::resolve_easyconfig_str(&out)
            .expect("still parses")
            .dependencies;
        assert_eq!(
            deps.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            vec!["Python", "orloge"],
            "got:\n{out}"
        );
        let trailing = "name = 'App'\ndependencies = [('Python', '3.14.2')  # pinned\n]\nmoduleclass = 'tools'\n";
        let out = insert_runtime_dependency(trailing, "orloge", "1.1.0").expect("insert");
        assert!(
            out.contains("('Python', '3.14.2'),  # pinned\n    ('orloge', '1.1.0'),\n]"),
            "got:\n{out}"
        );
    }

    #[test]
    fn an_inserted_step_option_lands_beside_its_pre_option() {
        let src = "\
name = 'ISA-L'
version = '2.32.1'

preconfigopts = \"autoreconf -i -f &&\"

runtest = 'check'

sanity_check_commands = ['igzip --help']

moduleclass = 'lib'
";
        let inserted =
            upsert_raw_assignment(src, "configopts", "'--enable-programs'").expect("insert");
        assert!(
            inserted.contains(
                "preconfigopts = \"autoreconf -i -f &&\"\nconfigopts = '--enable-programs'\n\nruntest"
            ),
            "got:\n{inserted}"
        );
    }

    #[test]
    fn an_assignment_inserted_before_moduleclass_has_one_blank_line_each_side() {
        let src = "name = 'App'\nversion = '1.0'\n\nsanity_check_commands = ['app']\n\nmoduleclass = 'tools'\n";
        let inserted = upsert_raw_assignment(src, "configopts", "'--x'").expect("insert");
        assert!(
            inserted.ends_with("['app']\n\nconfigopts = '--x'\n\nmoduleclass = 'tools'\n"),
            "got:\n{inserted}"
        );
        let tight = "name = 'App'\nversion = '1.0'\nmoduleclass = 'tools'\n";
        let inserted = upsert_raw_assignment(tight, "configopts", "'--x'").expect("insert");
        assert!(
            inserted.ends_with("version = '1.0'\n\nconfigopts = '--x'\n\nmoduleclass = 'tools'\n"),
            "got:\n{inserted}"
        );
    }

    #[test]
    fn toolchain_only_bump_leaves_checksums_untouched() {
        let params = EmitParams {
            toolchain: nvhpc("25.11-CUDA-12.8.0"),
            version: None,
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(WITH_CHECKSUMS, &params).expect("emit");
        assert!(r.text.contains(
            "{'openmpi-5.0.3.tar.bz2': '990582f206b3ab32e938aa31bbf07c639368e4405dca196fabe7f0f76eeda90b'}"
        ));
        assert!(r
            .text
            .contains("'OpenMPI-5.0.3_fix_hle_make_errors.patch',"));
        assert!(r.warnings.is_empty(), "warnings: {:?}", r.warnings);
    }

    #[test]
    fn rewrite_bare_system_toolchain_version_bump_keeps_system() {
        // nvidia-compilers-style recipe: `toolchain = SYSTEM` (no dict). A
        // version-only bump (target toolchain still SYSTEM) must leave the line
        // untouched rather than fail on the missing dict braces.
        let src = "name = 'nvidia-compilers'\nversion = '25.9'\ntoolchain = SYSTEM\n";
        let sys = Toolchain {
            name: "system".into(),
            version: "system".into(),
        };
        let out = rewrite_toolchain(src, &sys).expect("bare SYSTEM must not error");
        assert!(out.contains("toolchain = SYSTEM"), "got:\n{out}");
    }

    #[test]
    fn rewrite_bare_system_toolchain_promoted_to_real_toolchain() {
        // Retargeting a SYSTEM recipe onto a real toolchain promotes the bare
        // token to a dict in place, preserving a trailing comment.
        let src = "name = 'App'\nversion = '1.0'\ntoolchain = SYSTEM  # bootstrap\n";
        let tc = Toolchain {
            name: "GCCcore".into(),
            version: "14.3.0".into(),
        };
        let out = rewrite_toolchain(src, &tc).expect("promotion must succeed");
        assert!(
            out.contains("toolchain = {'name': 'GCCcore', 'version': '14.3.0'}  # bootstrap"),
            "got:\n{out}"
        );
    }

    /// A versionsuffix built with `%` from a local variable names the file by
    /// its value, as EasyBuild does; Libint's `-lmax-%s-cp2k` came out with the
    /// `%s` still in the filename and the robot could not find it.
    #[test]
    fn a_percent_formatted_versionsuffix_names_the_file_by_its_value() {
        let src = "name = 'Libint'\nversion = '2.11.1'\nlocal_lmax = 6\n\
versionsuffix = '-lmax-%s-cp2k' % local_lmax\n\
toolchain = {'name': 'GCC', 'version': '14.3.0'}\n";
        let params = EmitParams {
            toolchain: Toolchain {
                name: "GCC".into(),
                version: "15.2.0".into(),
            },
            version: None,
            dep_versions: HashMap::new(),
            dep_toolchains: HashMap::new(),
            dep_versionsuffixes: HashMap::new(),
            source_checksum: None,
            hierarchy: Vec::new(),
        };
        let r = emit_next_generation(src, &params).expect("emit");
        assert_eq!(r.filename, "Libint-2.11.1-GCC-15.2.0-lmax-6-cp2k.eb");
    }
}

#[cfg(test)]
mod patch_template_tests {
    use super::pin_patch_version_templates;

    #[test]
    fn a_version_templated_patch_name_keeps_the_release_it_was_written_for() {
        let src = "version = '5.0.0'
sources = ['v%(version)s.tar.gz']
patches = [
    '%(name)s-%(version)s_fix-ssl.patch',
    ('%(name)s-%(version)s_other.patch', 1),
]
checksums = [
    {'v%(version)s.tar.gz': 'aa'},
    {'%(name)s-%(version)s_fix-ssl.patch': 'bb'},
]
";
        let out = pin_patch_version_templates(src, "4.5.8").expect("pin");
        assert!(out.contains("'%(name)s-4.5.8_fix-ssl.patch',"), "{out}");
        assert!(out.contains("('%(name)s-4.5.8_other.patch', 1)"), "{out}");
        assert!(
            out.contains("{'%(name)s-4.5.8_fix-ssl.patch': 'bb'}"),
            "{out}"
        );
        // The source archive follows the bump.
        assert!(out.contains("{'v%(version)s.tar.gz': 'aa'}"), "{out}");
        assert!(out.contains("sources = ['v%(version)s.tar.gz']"), "{out}");
    }
}
