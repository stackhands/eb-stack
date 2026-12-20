//! Syntax-aware conda-forge and Spack package recipe adapters.
//!
//! # Conda-forge
//!
//! Supports classic `meta.yaml` (conda-build) and v1 `recipe.yaml` (rattler-build):
//! - expands a **restricted** Jinja subset: `{% set x = "..." %}`, `context:` scalars,
//!   `${{ var }}` / `{{ var }}` / `{{ var|lower }}` (no filters beyond lower, no
//!   `compiler()` evaluation — those lines are dropped as build-tool noise,
//!   except `compiler('rust')`, which becomes a build requirement on `Rust`);
//! - parses multi-entry `source:` lists and single mapping sources;
//! - walks `requirements.{build,host,run}` list items, including selector-wrapped
//!   maps (`- if: ... then: ...`) by taking the first string leaf.
//!
//! # Spack
//!
//! Static Python-AST evaluation of `package.py` (no Python exec), following
//! Spack's package DSL as written in real packages:
//! - `class Name(Base)` and multi-base `class Name(Base1, Base2)`;
//! - `homepage` / `url` / `git` string attributes;
//! - literal assignments, collections, bounded loops, static conditionals,
//!   formatting, and `with when(...)` scopes;
//! - `version("X", sha256=..., tag=..., commit=..., url=...)` kwargs;
//! - preferred version = explicit `preferred=True`, then the first
//!   non-`develop`/`main`/`master`/`head` entry;
//! - `depends_on("spec", type=..., when=...)` including `type=("build", "run")`
//!   tuples and multi-type lists; language virtuals `c`/`cxx`/`fortran` skipped.
//!
//! The adapters preserve source provenance and conditional dependency intent.
//! Canonical package planning, Resolvo selection, and EasyBuild emission live
//! in their dedicated stages.

use crate::package::{
    ConditionExpr, ConditionPredicate, Confidence, Provenance, ResidualSeverity, SourceSpan,
};
use crate::spack_syntax::{parse_spack_syntax, StaticCall, StaticScopedCondition, StaticValue};
use chrono::NaiveDate;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_yaml::Value as YamlValue;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use thiserror::Error;

/// A regex compiled once, on first use.
///
/// Every pattern here is a literal in this file, so a compile failure would be
/// a defect in this source rather than anything a recipe can cause: no input a
/// caller supplies can reach it. Compiling once also stops a parse rebuilding
/// the same automaton for every line it scans.
macro_rules! static_regex {
    ($pattern:expr) => {{
        static COMPILED: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
        COMPILED.get_or_init(|| match Regex::new($pattern) {
            Ok(regex) => regex,
            Err(error) => panic!("regex literal failed to compile: {error}"),
        })
    }};
}

/// Origin of a foreign recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForeignFormat {
    /// A conda-forge recipe: `meta.yaml` or `recipe.yaml`.
    CondaForge,
    /// A Spack `package.py`.
    Spack,
    /// Offline PyPI metadata or a requirements.txt.
    Pypi,
    /// A CRAN DESCRIPTION file or package list.
    Cran,
    /// A Cargo.toml or crates.io JSON document.
    Cargo,
    /// A LuaRocks `*.rockspec`.
    Luarocks,
    /// A Raku `META6.json`.
    Raku,
}

impl ForeignFormat {
    /// The stable kebab-case name used in output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CondaForge => "conda-forge",
            Self::Spack => "spack",
            Self::Pypi => "pypi",
            Self::Cran => "cran",
            Self::Cargo => "cargo",
            Self::Luarocks => "luarocks",
            Self::Raku => "raku",
        }
    }
}

/// One dependency name (and optional pin) drawn from a foreign recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignDep {
    /// Dependency name as the foreign recipe spells it.
    pub name: String,
    /// Pin / constraint as written in the foreign recipe when present.
    pub pin: Option<String>,
    /// Role: `build`, `host`, `run`, or Spack type string when known.
    pub role: String,
    /// Complete upstream dependency spec before EasyBuild name mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_spec: Option<String>,
    /// Selector / `when=` expression represented structurally.
    #[serde(default)]
    pub condition: ConditionExpr,
    #[serde(default)]
    /// Where this dependency was read from.
    pub provenance: Vec<Provenance>,
}

/// One source artifact (URL/git + optional checksum).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ForeignSource {
    /// Download URL, for a fetched artifact.
    pub url: Option<String>,
    /// Local filename, when the recipe names one.
    pub filename: Option<String>,
    /// Hash of the downloaded bytes. Valid only for the artifact this URL
    /// serves; a hash from a different artifact class describes other bytes.
    pub sha256: Option<String>,
    /// Remote to clone, for a checkout rather than a download.
    pub git: Option<String>,
    /// Tag to check out.
    pub tag: Option<String>,
    /// Commit to check out.
    pub commit: Option<String>,
    /// Conda `target_directory` or Spack resource destination folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_directory: Option<String>,
    /// Selector / `when=` expression controlling profile inclusion.
    #[serde(default)]
    pub condition: ConditionExpr,
}

/// A patch directive preserved from a foreign recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignPatch {
    /// Local path or exact remote URL as declared by the source recipe.
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Hash of the patch bytes, when the recipe gives one.
    pub sha256: Option<String>,
    #[serde(default)]
    /// When the patch applies.
    pub condition: ConditionExpr,
    #[serde(default)]
    /// Where the patch was declared.
    pub provenance: Vec<Provenance>,
}

/// Parser work that cannot be represented mechanically in the canonical plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignResidual {
    /// Short machine-readable category.
    pub category: String,
    /// How much attention it needs.
    pub severity: ResidualSeverity,
    /// One line a reviewer can triage from.
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// The source text that was not understood.
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Where in the recipe it arose.
    pub provenance: Option<Provenance>,
}

/// Variant / feature flag from Spack `variant()` or residual conda feature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ForeignVariant {
    /// Variant name.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Default value, when the recipe states one.
    pub default: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// What the variant does.
    pub description: Option<String>,
    #[serde(default)]
    /// When the variant is available.
    pub condition: ConditionExpr,
    #[serde(default)]
    /// Where it was declared.
    pub provenance: Vec<Provenance>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Whether a rule forbids a combination or demands one.
pub enum ForeignRuleKind {
    /// The combination must not occur.
    Conflict,
    /// The combination is required.
    Requirement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// A constraint the foreign recipe states beyond its dependencies.
pub struct ForeignRule {
    /// Whether this forbids or requires.
    pub kind: ForeignRuleKind,
    /// The combination, in the recipe's own spelling.
    pub spec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Original `when=` text, kept beside the lowered condition.
    pub when: Option<String>,
    #[serde(default)]
    /// When the rule applies, lowered from the selector.
    pub condition: ConditionExpr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Message the recipe attaches to it.
    pub message: Option<String>,
    /// Where the rule was read from.
    pub provenance: Provenance,
}

/// Syntax-normalized fields shared by all foreign recipe formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignRecipe {
    /// Which ecosystem this came from.
    pub format: ForeignFormat,
    /// Package name as the recipe declares it.
    pub name: String,
    /// Version the recipe declares.
    pub version: String,
    /// Project homepage.
    pub homepage: Option<String>,
    /// Preferred / primary source (first expanded URL or preferred Spack version).
    pub source_url: Option<String>,
    /// Filename of the primary source.
    pub source_filename: Option<String>,
    /// Hash of the primary source.
    pub sha256: Option<String>,
    /// All sources when the foreign recipe lists multiple (conda multi-source, etc.).
    #[serde(default)]
    pub sources: Vec<ForeignSource>,
    /// One-line summary.
    pub summary: Option<String>,
    /// Longer description when available (conda about.description, Spack docstring).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// License string as the recipe declares it.
    pub license: Option<String>,
    /// Dependencies as declared, before any mapping to EasyBuild names.
    pub dependencies: Vec<ForeignDep>,
    /// Build-system / base-class hints (e.g. Spack `MesonPackage`, `CMakePackage`).
    #[serde(default)]
    pub build_system_hints: Vec<String>,
    /// Mechanically extracted configure flags (e.g. Spack meson_args / cmake_args literals).
    #[serde(default)]
    pub configopts: Option<String>,
    /// Patch artifacts recorded from the foreign recipe for canonical planning
    /// and bundle materialization.
    #[serde(default)]
    pub patches: Vec<ForeignPatch>,
    /// Spack variants (and residual conda features when recorded).
    #[serde(default)]
    pub variants: Vec<ForeignVariant>,
    /// Spack `conflicts()` and `requires()` directives.
    #[serde(default)]
    pub rules: Vec<ForeignRule>,
    /// Human notes from the parser.
    pub notes: Vec<String>,
    /// Typed work that remains after syntax normalization.
    #[serde(default)]
    pub residuals: Vec<ForeignResidual>,
    /// What the upstream ecosystem says the package is for: PyPI Trove
    /// classifiers today. This is what a moduleclass is derived from.
    #[serde(default)]
    pub classifiers: Vec<String>,
    /// Install paths the recipe's own tests check for, as EasyBuild
    /// `sanity_check_paths`. `None` when the recipe states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanity_paths: Option<ForeignSanityPaths>,
    /// A conda recipe's own `build: script:` lines for Linux, or the one
    /// script file it names. Empty when the recipe leaves the build to
    /// `build.sh` beside it, or states no script.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_script: Vec<String>,
}

/// Files and directories a foreign recipe's tests expect under the prefix,
/// relative to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ForeignSanityPaths {
    /// Paths that must exist (`test -f`, `test -e`, `package_contents`).
    pub files: Vec<String>,
    /// Directories that must exist and be non-empty (`test -d`).
    pub dirs: Vec<String>,
}

impl ForeignSanityPaths {
    fn push_file(&mut self, path: String) {
        if !self.files.contains(&path) {
            self.files.push(path);
        }
    }

    fn push_dir(&mut self, path: String) {
        if !self.dirs.contains(&path) {
            self.dirs.push(path);
        }
    }

    fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
/// Why a foreign recipe could not be read.
pub enum ForeignError {
    #[error("foreign recipe parse: {0}")]
    /// The recipe could not be parsed.
    Parse(String),
    #[error("unsupported or undetected foreign recipe format for {0}")]
    /// The recipe uses a construct this extractor does not handle.
    Unsupported(String),
    #[error("IO: {0}")]
    /// The recipe file could not be read.
    Io(String),
}

/// Detect format from path basename / extension.
pub fn detect_foreign_format(path: &Path) -> Option<ForeignFormat> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "meta.yaml" || name == "meta.yml" || name == "recipe.yaml" || name == "recipe.yml" {
        return Some(ForeignFormat::CondaForge);
    }
    if name == "package.py" {
        return Some(ForeignFormat::Spack);
    }
    if name == "requirements.txt"
        || name.ends_with(".pypi.json")
        || name == "pypi.json"
        || name.ends_with(".pypi")
    {
        return Some(ForeignFormat::Pypi);
    }
    if name == "description"
        || name == "packages"
        || name.ends_with(".cran.json")
        || name.ends_with(".cran.txt")
        || name == "cran.json"
    {
        return Some(ForeignFormat::Cran);
    }
    if name == "cargo.toml"
        || name.ends_with(".cargo.json")
        || name == "crates.json"
        || name.ends_with(".crates.json")
    {
        return Some(ForeignFormat::Cargo);
    }
    if name.ends_with(".rockspec") {
        return Some(ForeignFormat::Luarocks);
    }
    if name == "meta6.json" {
        return Some(ForeignFormat::Raku);
    }
    None
}

/// Parse foreign recipe text for the given format.
pub fn parse_foreign_str(format: ForeignFormat, text: &str) -> Result<ForeignRecipe, ForeignError> {
    match format {
        ForeignFormat::CondaForge => parse_conda_forge(text),
        ForeignFormat::Spack => parse_spack_package(text),
        ForeignFormat::Pypi => crate::pypi::parse_pypi_str(text),
        ForeignFormat::Cran => crate::cran::parse_cran_str(text),
        ForeignFormat::Cargo => crate::cargo::parse_cargo_str(text),
        ForeignFormat::Luarocks => crate::luarocks::parse_luarocks_str(text),
        ForeignFormat::Raku => crate::raku::parse_raku_str(text),
    }
}

/// Parse from path; format auto-detected unless `format` is Some.
pub fn parse_foreign_path(
    path: &Path,
    format: Option<ForeignFormat>,
) -> Result<ForeignRecipe, ForeignError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ForeignError::Io(format!("read {}: {e}", path.display())))?;
    let fmt = format
        .or_else(|| detect_foreign_format(path))
        .ok_or_else(|| ForeignError::Unsupported(path.display().to_string()))?;
    let mut recipe = parse_foreign_str(fmt, &text)?;
    set_recipe_source_path(&mut recipe, &path.display().to_string());
    Ok(recipe)
}

fn set_recipe_source_path(recipe: &mut ForeignRecipe, path: &str) {
    for dependency in &mut recipe.dependencies {
        for provenance in &mut dependency.provenance {
            provenance.span.path = path.to_string();
        }
    }
    for variant in &mut recipe.variants {
        for provenance in &mut variant.provenance {
            provenance.span.path = path.to_string();
        }
    }
    for rule in &mut recipe.rules {
        rule.provenance.span.path = path.to_string();
    }
    for patch in &mut recipe.patches {
        for provenance in &mut patch.provenance {
            provenance.span.path = path.to_string();
        }
    }
    for residual in &mut recipe.residuals {
        if let Some(provenance) = &mut residual.provenance {
            provenance.span.path = path.to_string();
        }
    }
}

fn source_span(text: &str, start: usize, end: usize) -> SourceSpan {
    fn line_column(text: &str, offset: usize) -> (u32, u32) {
        let prefix = &text[..offset.min(text.len())];
        let line = prefix.bytes().filter(|byte| *byte == b'\n').count() as u32 + 1;
        let column = prefix
            .rsplit_once('\n')
            .map(|(_, tail)| tail.chars().count() as u32 + 1)
            .unwrap_or_else(|| prefix.chars().count() as u32 + 1);
        (line, column)
    }

    let (start_line, start_column) = line_column(text, start);
    let (end_line, end_column) = line_column(text, end);
    SourceSpan {
        path: "<memory>".into(),
        start_line,
        start_column,
        end_line,
        end_column,
    }
}

fn provenance_for_range(
    text: &str,
    start: usize,
    end: usize,
    extractor: &str,
    confidence: Confidence,
) -> Provenance {
    Provenance {
        span: source_span(text, start, end),
        extractor: extractor.into(),
        original: text[start..end].trim().to_string(),
        confidence,
    }
}

fn provenance_for_text(text: &str, needle: &str, extractor: &str) -> Provenance {
    let start = text.find(needle).unwrap_or(0);
    let end = start.saturating_add(needle.len()).min(text.len());
    provenance_for_range(text, start, end, extractor, Confidence::Derived)
}

fn foreign_residual(category: &str, summary: impl Into<String>) -> ForeignResidual {
    ForeignResidual {
        category: category.into(),
        severity: ResidualSeverity::Judgment,
        summary: summary.into(),
        evidence: None,
        provenance: None,
    }
}

fn extract_spack_config_flags(text: &str) -> Option<String> {
    // Line must start with whitespace then a quote (not f") so f-strings are skipped.
    let lit = Regex::new(r#"(?m)^[ \t]+[\"'](-D[A-Za-z0-9_./+=-]+)[\"']"#).ok()?;
    let mut flags: Vec<String> = lit
        .captures_iter(text)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .collect();
    if flags.is_empty() {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    flags.retain(|f| seen.insert(f.clone()));
    Some(flags.join(" "))
}

/// The EasyBuild moduleclass an upstream classifier implies.
///
/// A moduleclass says what a module is for, and upstream reserves `lang` for
/// language runtimes: of 588 sampled PythonPackage recipes, 145 are `tools`,
/// 118 `lib`, 106 `bio`, and only 16 `lang`. PyPI states the same thing in its
/// Trove classifiers, so the recipe can say what the package says about
/// itself rather than carrying one blanket answer.
pub(crate) fn moduleclass_from_classifiers(classifiers: &[String]) -> Option<String> {
    // Most specific first: a bioinformatics library is `bio`, not `lib`.
    const BY_TOPIC: &[(&str, &str)] = &[
        ("scientific/engineering :: bio-informatics", "bio"),
        ("scientific/engineering :: medical science apps", "bio"),
        ("scientific/engineering :: chemistry", "chem"),
        ("scientific/engineering :: physics", "phys"),
        ("scientific/engineering :: astronomy", "phys"),
        ("scientific/engineering :: mathematics", "math"),
        ("scientific/engineering :: visualization", "vis"),
        ("scientific/engineering :: image", "vis"),
        ("scientific/engineering :: artificial intelligence", "ai"),
        ("scientific/engineering :: information analysis", "data"),
        ("scientific/engineering :: gis", "geo"),
        ("scientific/engineering :: atmospheric science", "geo"),
        ("database", "data"),
        ("software development :: compilers", "lang"),
        ("software development :: interpreters", "lang"),
        ("software development :: code generators", "lang"),
        ("software development :: libraries", "lib"),
        // Upstream classes a test or coverage tool as `tools`: it is
        // something a user runs, not something a program links against.
        ("software development :: testing", "tools"),
        ("software development :: quality assurance", "tools"),
        ("software development :: build tools", "devel"),
        ("software development :: version control", "devel"),
        ("software development", "devel"),
        ("system :: distributed computing", "tools"),
        ("system", "tools"),
        ("utilities", "tools"),
        ("text processing", "tools"),
        ("terminals", "tools"),
        ("internet", "tools"),
    ];
    let lowered: Vec<String> = classifiers
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.starts_with("topic ::"))
        .collect();
    for (needle, class) in BY_TOPIC {
        if lowered.iter().any(|c| c.contains(needle)) {
            return Some((*class).to_string());
        }
    }
    None
}

pub(crate) fn guess_easyblock(recipe: &ForeignRecipe, warnings: &mut Vec<String>) -> String {
    let hint = |needles: &[&str]| {
        recipe.build_system_hints.iter().find(|hint| {
            let lower = hint.to_ascii_lowercase();
            needles.iter().any(|needle| lower.contains(needle))
        })
    };
    if let Some(hint) = hint(&["crate"]) {
        warnings.push(format!("build-system hint {hint} → easyblock Crate"));
        return "Crate".into();
    }
    if let Some(hint) = hint(&["luarocks"]) {
        warnings.push(format!("build-system hint {hint} → easyblock LuaRocks"));
        return "LuaRocks".into();
    }
    if let Some(hint) = hint(&["python-bundle"]) {
        warnings.push(format!("build-system hint {hint} → easyblock PythonBundle"));
        return "PythonBundle".into();
    }
    if let Some(hint) = hint(&["r-bundle", "cran"]) {
        warnings.push(format!("build-system hint {hint} → easyblock RPackage"));
        return "RPackage".into();
    }
    if let Some(hint) = hint(&["meson"]) {
        warnings.push(format!("build-system hint {hint} → easyblock MesonNinja"));
        return "MesonNinja".into();
    }
    if let Some(hint) = hint(&["cmake"]) {
        warnings.push(format!("build-system hint {hint} → easyblock CMakeNinja"));
        return "CMakeNinja".into();
    }
    if let Some(hint) = hint(&["python", "pip"]) {
        warnings.push(format!(
            "build-system hint {hint} → easyblock PythonPackage"
        ));
        return "PythonPackage".into();
    }
    if hint(&["autotools", "autoreconf"]).is_some() {
        return "ConfigureMake".into();
    }
    // Dep names as weak signal
    let dep_names: Vec<&str> = recipe
        .dependencies
        .iter()
        .map(|d| d.name.as_str())
        .collect();
    if dep_names
        .iter()
        .any(|n| *n == "meson" || n.ends_with("-meson"))
    {
        warnings.push("meson in foreign deps → easyblock MesonNinja".into());
        return "MesonNinja".into();
    }
    if dep_names.iter().any(|n| *n == "cmake" || *n == "ninja") {
        warnings.push("cmake/ninja in foreign deps → easyblock CMakeNinja".into());
        return "CMakeNinja".into();
    }
    "ConfigureMake".into()
}

// ===========================================================================
// Conda-forge / rattler-build
// ===========================================================================

fn parse_conda_forge(text: &str) -> Result<ForeignRecipe, ForeignError> {
    let mut notes = Vec::new();
    let (expanded, ctx_notes, mut residuals) = expand_conda_templates(text)?;
    notes.extend(ctx_notes);
    let expanded =
        quote_unquoted_version_scalars(&structure_conda_requirement_selectors(&expanded));

    let yaml: YamlValue = serde_yaml::from_str(&expanded).map_err(|e| {
        ForeignError::Parse(format!(
            "conda YAML parse after template expand: {e}; first 200 chars: {:?}",
            expanded.chars().take(200).collect::<String>()
        ))
    })?;

    let map = yaml
        .as_mapping()
        .ok_or_else(|| ForeignError::Parse("conda: top-level must be a mapping".into()))?;

    let package = map
        .get(YamlValue::from("package"))
        .and_then(|v| v.as_mapping());
    let name = package
        .and_then(|p| p.get(YamlValue::from("name")))
        .and_then(yaml_as_string)
        .ok_or_else(|| ForeignError::Parse("conda: missing package.name".into()))?;
    let version = match package.and_then(|p| p.get(YamlValue::from("version"))) {
        Some(YamlValue::String(version)) => version.clone(),
        Some(YamlValue::Number(_) | YamlValue::Bool(_)) => {
            return Err(ForeignError::Parse(
                "conda: package.version must be a quoted string".into(),
            ));
        }
        _ => return Err(ForeignError::Parse("conda: missing package.version".into())),
    };

    if version.contains("{{") || version.contains("${{") {
        return Err(ForeignError::Parse(format!(
            "conda: package.version still has unexpanded template: {version}"
        )));
    }

    let sources = parse_conda_sources(map.get(YamlValue::from("source")));
    if sources.is_empty() {
        notes.push("conda: no source entries extracted".into());
    } else if sources.len() > 1 {
        notes.push(format!(
            "conda: {} source entries (multi-source recipe)",
            sources.len()
        ));
    }

    let about = map
        .get(YamlValue::from("about"))
        .and_then(|v| v.as_mapping());
    let homepage = about
        .and_then(|a| {
            a.get(YamlValue::from("homepage"))
                .or_else(|| a.get(YamlValue::from("home")))
        })
        .and_then(yaml_as_string);
    let summary = about
        .and_then(|a| a.get(YamlValue::from("summary")))
        .and_then(yaml_as_string);
    let description = about
        .and_then(|a| a.get(YamlValue::from("description")))
        .and_then(yaml_as_string);
    let license = about
        .and_then(|a| {
            a.get(YamlValue::from("license"))
                .or_else(|| a.get(YamlValue::from("license_file")))
        })
        .and_then(yaml_as_string);

    let mut dependencies = Vec::new();
    if let Some(req) = map
        .get(YamlValue::from("requirements"))
        .and_then(|v| v.as_mapping())
    {
        for (section, role) in [("build", "build"), ("host", "host"), ("run", "run")] {
            if let Some(list) = req
                .get(YamlValue::from(section))
                .and_then(|v| v.as_sequence())
            {
                for item in list {
                    for selected in flatten_conda_req_item(item, &ConditionExpr::Always) {
                        if let Some(dep) = parse_conda_dep_line(
                            &selected.raw,
                            role,
                            selected.condition,
                            provenance_for_text(text, &selected.raw, "conda-selector"),
                        ) {
                            if is_conda_compiler_macro(&dep.name) {
                                notes.push(format!(
                                    "skipped conda compiler/stdlib macro: {}",
                                    dep.name
                                ));
                                continue;
                            }
                            if dep.name.starts_with("if:")
                                || dep.name == "then"
                                || dep.name == "else"
                            {
                                continue;
                            }
                            dependencies.push(dep);
                        }
                    }
                }
            }
        }
    }

    // patches: list of filenames / urls (classic + rattler)
    let mut patches = Vec::new();
    if let Some(p) = map.get(YamlValue::from("patches")) {
        match p {
            YamlValue::Sequence(seq) => {
                for item in seq {
                    if let Some(s) = yaml_as_string(item) {
                        patches.push(s);
                    } else if let Some(m) = item.as_mapping() {
                        if let Some(s) = m
                            .get(YamlValue::from("path"))
                            .or_else(|| m.get(YamlValue::from("file")))
                            .and_then(yaml_as_string)
                        {
                            patches.push(s);
                        }
                    }
                }
            }
            YamlValue::String(s) => patches.push(s.clone()),
            _ => {}
        }
    }
    if let Some(source) = map.get(YamlValue::from("source")) {
        collect_conda_source_patches(source, &mut patches);
    }
    let mut seen_patches = HashSet::new();
    patches.retain(|patch| seen_patches.insert(patch.clone()));
    if !patches.is_empty() {
        notes.push(format!("conda: {} patch path(s) recorded", patches.len()));
    }
    let patches = patches
        .into_iter()
        .map(|location| ForeignPatch {
            provenance: vec![provenance_for_text(text, &location, "conda-static")],
            location,
            sha256: None,
            condition: ConditionExpr::Always,
        })
        .collect();

    // build.number controls conda package revisions and has no EasyBuild field.
    let mut build_script = Vec::new();
    if let Some(b) = map
        .get(YamlValue::from("build"))
        .and_then(|v| v.as_mapping())
    {
        if b.get(YamlValue::from("number")).is_some() {
            let summary = "conda: build.number present (not an EasyBuild field)";
            notes.push(summary.into());
        }
        if let Some(script) = b.get(YamlValue::from("script")) {
            build_script = conda_build_script(script, &expanded);
            notes.push(format!(
                "conda: build.script holds {} line(s) for Linux",
                build_script.len()
            ));
        }
    }
    if map.get(YamlValue::from("test")).is_some() {
        let summary = "conda: test section requires EasyBuild sanity translation";
        notes.push(summary.into());
        residuals.push(foreign_residual("test-metadata", summary));
    }
    let sanity_paths = conda_sanity_paths(map, &expanded);
    if let Some(paths) = &sanity_paths {
        notes.push(format!(
            "conda: tests check {} file(s) and {} dir(s) under the prefix; written as sanity_check_paths",
            paths.files.len(),
            paths.dirs.len()
        ));
    }

    // Build system hints from build deps
    let mut build_system_hints = Vec::new();
    for d in &dependencies {
        let n = d.name.to_ascii_lowercase();
        if n == "meson" {
            build_system_hints.push("Meson".into());
        }
        if n == "cmake" {
            build_system_hints.push("CMake".into());
        }
        if n == "ninja" {
            build_system_hints.push("Ninja".into());
        }
    }

    let primary = sources.first().cloned().unwrap_or_default();
    Ok(ForeignRecipe {
        format: ForeignFormat::CondaForge,
        name: sanitize_pkg_name(&name),
        version: version.trim().to_string(),
        homepage,
        source_url: primary.url.clone(),
        source_filename: primary.filename.clone(),
        sha256: primary.sha256.clone(),
        sources,
        summary,
        description,
        license,
        dependencies,
        build_system_hints,
        configopts: None,
        patches,
        variants: Vec::new(),
        rules: Vec::new(),
        notes,
        residuals,
        classifiers: Vec::new(),
        sanity_paths,
        build_script,
    })
}

/// A conda `build: script:` value as the lines that run on Linux.
///
/// The value is a string, a list (with classic `# [sel]` or rattler-build
/// `if:`/`then:` selectors), or a rattler-build mapping holding `content:`
/// or `file:`. A named file comes back as its one line, the file name, for
/// the caller to read next to the recipe.
fn conda_build_script(script: &YamlValue, expanded: &str) -> Vec<String> {
    if let Some(file) = script
        .as_mapping()
        .and_then(|entry| entry.get(YamlValue::from("file")))
        .and_then(yaml_as_string)
    {
        return vec![file];
    }
    let mut lines = Vec::new();
    collect_conda_script(script, &mut lines);
    lines
        .into_iter()
        .filter(|line| conda_command_applies_to_linux(line, expanded))
        .collect()
}

/// Sanity paths from a conda recipe's tests.
///
/// Classic `test: commands:` and rattler-build `tests: - script:` lines of
/// the form `test -f ${PREFIX}/P`, `test -d $PREFIX/P` or `test -e ...` give
/// files and directories; rattler-build `package_contents` gives `files`,
/// `include` (under `include/`), `lib` (`lib/lib<name>.so`) and `bin`
/// entries. A command whose selector is Windows- or macOS-only is skipped.
/// Globs and paths that still hold a shell variable are not paths EasyBuild
/// can check, and are skipped.
fn conda_sanity_paths(map: &serde_yaml::Mapping, expanded: &str) -> Option<ForeignSanityPaths> {
    let mut paths = ForeignSanityPaths::default();
    let mut commands = Vec::new();
    if let Some(test) = map
        .get(YamlValue::from("test"))
        .and_then(|v| v.as_mapping())
    {
        if let Some(list) = test.get(YamlValue::from("commands")) {
            collect_conda_script(list, &mut commands);
        }
    }
    if let Some(tests) = map
        .get(YamlValue::from("tests"))
        .and_then(|v| v.as_sequence())
    {
        for test in tests.iter().filter_map(|test| test.as_mapping()) {
            if let Some(script) = test.get(YamlValue::from("script")) {
                collect_conda_script(script, &mut commands);
            }
            if let Some(contents) = test
                .get(YamlValue::from("package_contents"))
                .and_then(|v| v.as_mapping())
            {
                collect_package_contents(contents, &mut paths);
            }
        }
    }
    for command in commands {
        if !conda_command_applies_to_linux(&command, expanded) {
            continue;
        }
        for part in command.split("&&") {
            if let Some((kind, path)) = prefix_test_path(part) {
                match kind {
                    'd' => paths.push_dir(path),
                    _ => paths.push_file(path),
                }
            }
        }
    }
    (!paths.is_empty()).then_some(paths)
}

fn collect_conda_script(value: &YamlValue, out: &mut Vec<String>) {
    match value {
        YamlValue::String(text) => out.extend(text.lines().map(str::to_string)),
        YamlValue::Sequence(items) => {
            for item in items {
                collect_conda_script(item, out);
            }
        }
        YamlValue::Mapping(entry) => {
            // rattler-build `- if: unix then: ...`; the `else` branch is the
            // other platforms.
            let condition = entry.get(YamlValue::from("if")).and_then(yaml_as_string);
            if condition.as_deref().is_some_and(selector_applies_to_linux) {
                if let Some(then) = entry.get(YamlValue::from("then")) {
                    collect_conda_script(then, out);
                }
            } else if let Some(other) = entry.get(YamlValue::from("else")) {
                collect_conda_script(other, out);
            }
            if let Some(content) = entry.get(YamlValue::from("content")) {
                collect_conda_script(content, out);
            }
        }
        _ => {}
    }
}

fn collect_package_contents(contents: &serde_yaml::Mapping, paths: &mut ForeignSanityPaths) {
    let entries = |key: &str| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(value) = contents.get(YamlValue::from(key)) {
            collect_conda_script(value, &mut out);
        }
        out.into_iter()
            .map(|entry| entry.trim().trim_start_matches("./").to_string())
            .filter(|entry| checkable_path(entry))
            .collect()
    };
    for file in entries("files") {
        paths.push_file(file);
    }
    for header in entries("include") {
        paths.push_file(format!("include/{header}"));
    }
    for library in entries("lib") {
        paths.push_file(format!("lib/lib{library}.so"));
    }
    for binary in entries("bin") {
        paths.push_file(format!("bin/{binary}"));
    }
}

/// `test -f ${PREFIX}/include/x.h` as `('f', "include/x.h")`.
fn prefix_test_path(command: &str) -> Option<(char, String)> {
    let re = static_regex!(
        r#"^\s*(?:\[\s*-(?P<k1>[fde])|test\s+-(?P<k2>[fde]))\s+["']?\$(?:\{PREFIX\}|PREFIX\b)/(?P<path>[^\s"';|&\]]+)["']?\s*(?:\])?\s*$"#
    );
    let caps = re.captures(command)?;
    let kind = caps
        .name("k1")
        .or_else(|| caps.name("k2"))?
        .as_str()
        .chars()
        .next()?;
    let path = caps["path"].trim_end_matches('/').to_string();
    checkable_path(&path).then_some((kind, path))
}

fn checkable_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['$', '%', '*', '?', '{', '\\'])
        && !path.split('/').any(|segment| segment == "..")
}

/// Whether a conda command runs on Linux, read from the `# [selector]` the
/// raw line carries. No selector means every platform.
fn conda_command_applies_to_linux(command: &str, expanded: &str) -> bool {
    let command = command.trim();
    if command.is_empty() {
        return false;
    }
    let selector_re = static_regex!(r"#\s*\[(?P<selector>[^\]]+)\]\s*$");
    expanded
        .lines()
        .find(|line| line.contains(command))
        .and_then(|line| selector_re.captures(line))
        .is_none_or(|caps| selector_applies_to_linux(&caps["selector"]))
}

fn selector_applies_to_linux(selector: &str) -> bool {
    let folded = selector.to_ascii_lowercase();
    let folded = folded.trim();
    if folded.contains("unix") || folded.contains("linux") {
        return !folded.starts_with("not ");
    }
    if folded.contains("win") || folded.contains("osx") {
        return folded.starts_with("not ");
    }
    // A comparison this ingest cannot prove is not a linux value. Two
    // conditional mapping keys would otherwise both look unconditional.
    if selector.contains("==") || selector.contains("!=") {
        return jinja_comparison(selector.trim(), &HashMap::new()).unwrap_or(false);
    }
    true
}

fn structure_conda_requirement_selectors(text: &str) -> String {
    let selector = static_regex!(r#"^(\s*)-\s+(.+?)\s+#\s*\[([^]]+)\]\s*$"#);
    let mut output = Vec::new();
    let mut requirements_indent = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed == "requirements:" {
            requirements_indent = Some(indent);
            output.push(line.to_string());
            continue;
        }
        if requirements_indent
            .is_some_and(|base| !trimmed.is_empty() && !trimmed.starts_with('#') && indent <= base)
        {
            requirements_indent = None;
        }
        if requirements_indent.is_some() {
            if let Some(captures) = selector.captures(line) {
                let indentation = captures.get(1).map_or("", |value| value.as_str());
                let value = captures.get(2).map_or("", |value| value.as_str());
                let condition = captures.get(3).map_or("", |value| value.as_str());
                let quoted =
                    serde_json::to_string(condition).unwrap_or_else(|_| format!("\"{condition}\""));
                output.push(format!("{indentation}- if: {quoted}"));
                output.push(format!("{indentation}  then: {value}"));
                continue;
            }
        }
        output.push(line.to_string());
    }

    let mut structured = output.join("\n");
    if text.ends_with('\n') {
        structured.push('\n');
    }
    structured
}

fn collect_conda_source_patches(source: &YamlValue, patches: &mut Vec<String>) {
    match source {
        YamlValue::Sequence(sources) => {
            for source in sources {
                collect_conda_source_patches(source, patches);
            }
        }
        YamlValue::Mapping(source) => {
            let Some(value) = source.get(YamlValue::from("patches")) else {
                return;
            };
            match value {
                YamlValue::Sequence(items) => {
                    for item in items {
                        if let Some(patch) = yaml_as_string(item) {
                            patches.push(patch);
                        } else if let Some(mapping) = item.as_mapping() {
                            if let Some(patch) = mapping
                                .get(YamlValue::from("path"))
                                .or_else(|| mapping.get(YamlValue::from("file")))
                                .and_then(yaml_as_string)
                            {
                                patches.push(patch);
                            }
                        }
                    }
                }
                YamlValue::String(patch) => patches.push(patch.clone()),
                _ => {}
            }
        }
        _ => {}
    }
}

/// Expand deterministic `{% set %}` expressions, `context:` scalars, and
/// supported variable-filter expressions in `${{ ... }}` / `{{ ... }}`.
fn jinja_condition_holds(
    condition: &str,
    vars: &HashMap<String, String>,
) -> Result<bool, ForeignError> {
    let condition = condition.trim();
    match condition.to_ascii_lowercase().as_str() {
        "linux" | "unix" | "true" => return Ok(true),
        "osx" | "win" | "false" => return Ok(false),
        "not linux" | "not unix" => return Ok(false),
        "not osx" | "not win" => return Ok(true),
        _ => {}
    }
    if let Some(holds) = jinja_comparison(condition, vars) {
        return Ok(holds);
    }
    Err(ForeignError::Parse(format!(
        "unevaluated Jinja condition: {}",
        condition.to_ascii_lowercase()
    )))
}

/// `mpi` is conda-forge's variant for the MPI implementation. A recipe that
/// never sets it still writes `mpi != 'nompi'`; `nompi` is that variant's
/// off value, so the MPI arm is not kept.
fn conda_selector_default(name: &str) -> Option<&'static str> {
    match name {
        "mpi" => Some("nompi"),
        _ => None,
    }
}

fn jinja_ident(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn jinja_int_token(token: &str) -> bool {
    let token = token.strip_prefix('-').unwrap_or(token);
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit())
}

fn jinja_literal(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.len() >= 2 {
        let quote = bytes[0];
        if (quote == b'\'' || quote == b'"') && bytes[bytes.len() - 1] == quote {
            return Some(token[1..token.len() - 1].to_string());
        }
    }
    jinja_int_token(token).then(|| token.to_string())
}

fn jinja_values_equal(left: &str, right: &str) -> bool {
    if jinja_int_token(left) && jinja_int_token(right) {
        if let (Ok(left), Ok(right)) = (left.parse::<i64>(), right.parse::<i64>()) {
            return left == right;
        }
    }
    left == right
}

/// `name == literal` / `name != literal` when `name` was set or has a
/// conda selector default. Anything else stays unevaluated.
fn jinja_comparison(condition: &str, vars: &HashMap<String, String>) -> Option<bool> {
    let (op, at) = if let Some(at) = condition.find("!=") {
        ("!=", at)
    } else {
        let at = condition.find("==")?;
        ("==", at)
    };
    let lhs = condition[..at].trim();
    let rhs = condition[at + op.len()..].trim();
    if !jinja_ident(lhs) {
        return None;
    }
    let left = vars
        .get(lhs)
        .map(String::as_str)
        .or_else(|| conda_selector_default(lhs))?;
    let right = jinja_literal(rhs)?;
    let equal = jinja_values_equal(left, &right);
    Some(if op == "==" { equal } else { !equal })
}

fn jinja_set_binding(line: &str) -> Option<(String, String)> {
    let set_re = static_regex!(
        r#"^[ \t]*\{%\s*set\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*%\}[ \t]*(?:#.*)?$"#
    );
    let caps = set_re.captures(line)?;
    Some((
        caps.get(1)?.as_str().to_string(),
        caps.get(2)?.as_str().to_string(),
    ))
}

struct JinjaFrame {
    parent_live: bool,
    arm_live: bool,
    taken: bool,
}

/// Keep the Linux arm of `{% if linux %}` / `{% else %}` and drop the rest,
/// including `{% set %}` in the inactive arm. Any other condition is an error
/// rather than a document that still contains both branches.
fn select_jinja_branches(text: &str) -> Result<String, ForeignError> {
    let control = static_regex!(r#"^[ \t]*\{%\s*(if|elif|else|endif)\b([^%]*)%\}[ \t]*(?:#.*)?$"#);
    let mut stack: Vec<JinjaFrame> = Vec::new();
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut dates: HashMap<String, NaiveDate> = HashMap::new();
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if let Some(caps) = control.captures(line) {
            let kind = &caps[1];
            let expr = caps.get(2).map(|value| value.as_str()).unwrap_or("");
            match kind {
                "if" => {
                    let parent_live = stack
                        .last()
                        .is_none_or(|frame| frame.parent_live && frame.arm_live);
                    let holds = jinja_condition_holds(expr, &vars)?;
                    stack.push(JinjaFrame {
                        parent_live,
                        arm_live: holds,
                        taken: holds,
                    });
                }
                "elif" => {
                    let Some(frame) = stack.last_mut() else {
                        return Err(ForeignError::Parse("Jinja elif without if".into()));
                    };
                    if frame.taken {
                        frame.arm_live = false;
                    } else {
                        let holds = jinja_condition_holds(expr, &vars)?;
                        frame.arm_live = holds;
                        frame.taken = holds;
                    }
                }
                "else" => {
                    let Some(frame) = stack.last_mut() else {
                        return Err(ForeignError::Parse("Jinja else without if".into()));
                    };
                    frame.arm_live = !frame.taken;
                    frame.taken = true;
                }
                "endif" if stack.pop().is_none() => {
                    return Err(ForeignError::Parse("Jinja endif without if".into()));
                }
                "endif" => {}
                _ => {}
            }
            continue;
        }
        let live = stack
            .last()
            .is_none_or(|frame| frame.parent_live && frame.arm_live);
        if live {
            if let Some((name, expression)) = jinja_set_binding(line) {
                if let Some(value) = eval_conda_set_expression(&expression, &vars, &dates) {
                    match value {
                        CondaTemplateValue::String(value) => {
                            vars.insert(name, value);
                        }
                        CondaTemplateValue::Date(value) => {
                            dates.insert(name, value);
                        }
                    }
                }
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    if !stack.is_empty() {
        return Err(ForeignError::Parse("unclosed Jinja if".into()));
    }
    Ok(out)
}

fn expand_conda_templates(
    text: &str,
) -> Result<(String, Vec<String>, Vec<ForeignResidual>), ForeignError> {
    let filtered = select_jinja_branches(text)?;
    let text = filtered.as_str();
    let mut notes = Vec::new();
    let mut residuals = Vec::new();
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut dates: HashMap<String, NaiveDate> = HashMap::new();

    let set_re = static_regex!(
        r#"(?m)^[ \t]*\{%\s*set\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\r\n]*?)\s*%\}[ \t]*(?:#.*)?(?:\r?\n|$)"#
    );
    let mut unresolved_sets = Vec::new();
    for c in set_re.captures_iter(text) {
        let name = c[1].to_string();
        let expression = c[2].trim();
        if let Some(value) = eval_conda_set_expression(expression, &vars, &dates) {
            match value {
                CondaTemplateValue::String(value) => {
                    vars.insert(name, value);
                }
                CondaTemplateValue::Date(value) => {
                    dates.insert(name, value);
                }
            }
        } else {
            unresolved_sets.push(name);
        }
    }

    // rattler context: block — simple scalar keys only
    let context_re = static_regex!(r"(?m)^context\s*:\s*$");
    let context_end_re = static_regex!(r"^[A-Za-z_]");
    let context_scalar_re = static_regex!(
        r#"^[ \t]+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[\"']?([^\"'#\n]+?)[\"']?\s*(?:#.*)?$"#
    );
    if let Some(ctx_start) = context_re.find(text) {
        let rest = &text[ctx_start.end()..];
        for line in rest.lines() {
            if context_end_re.is_match(line)
                && line.contains(':')
                && !line.starts_with(' ')
                && !line.starts_with('\t')
            {
                break;
            }
            if let Some(c) = context_scalar_re.captures(line) {
                let k = c[1].to_string();
                let v = c[2].trim().to_string();
                // skip nested structures
                if !v.is_empty() && v != "|" && v != ">" {
                    vars.insert(k, v);
                }
            }
        }
    }

    if !vars.is_empty() {
        notes.push(format!(
            "expanded {} template variable(s): {}",
            vars.len(),
            vars.keys().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !unresolved_sets.is_empty() {
        let summary = format!(
            "unevaluated template assignment(s): {}",
            unresolved_sets.join(", ")
        );
        notes.push(summary.clone());
        residuals.push(foreign_residual("template-evaluation", summary));
    }

    let mut out = text.to_string();
    // Assignment and control statements are not YAML. Deterministic values
    // are substituted below; unresolved statements remain represented in notes.
    out = set_re.replace_all(&out, "").to_string();
    let control_re =
        static_regex!(r#"(?m)^[ \t]*\{%\s*(?:if|elif|else|endif)\b[^\r\n]*%\}[ \t]*(?:\r?\n|$)"#);
    let control_count = control_re.find_iter(&out).count();
    out = control_re.replace_all(&out, "").to_string();
    if control_count > 0 {
        notes.push(format!(
            "removed {control_count} unevaluated Jinja control statement(s); branch contents preserved"
        ));
    }

    // The C, C++ and Fortran compilers come with the EasyBuild toolchain, so
    // their macros are build-tool noise. Rust does not: `compiler('rust')` is
    // a real build requirement (metatensor's Rust core behind CMake), and it
    // becomes the EasyBuild `Rust` package instead of disappearing.
    let rust_compiler_re =
        static_regex!(r#"(?:\$\{\{|\{\{)\s*compiler\(\s*['"]rust['"]\s*\)\s*\}\}"#);
    let rust_compiler_count = rust_compiler_re.find_iter(&out).count();
    if rust_compiler_count > 0 {
        out = rust_compiler_re.replace_all(&out, "Rust").to_string();
        notes.push("mapped conda compiler('rust') to the build requirement Rust".into());
    }

    out = expand_conda_variable_expressions(&out, &vars);
    let toolchain_macro_re = static_regex!(
        r#"(?m)^[ \t]*-[ \t]*(?:\$\{\{|\{\{)\s*(?:compiler|stdlib|cdt)\([^)\r\n]*\)\s*\}\}[ \t]*(?:#.*)?(?:\r?\n|$)"#
    );
    let macro_requirement_count = toolchain_macro_re.find_iter(&out).count();
    out = toolchain_macro_re.replace_all(&out, "").to_string();
    let cross_python_requirement_re = static_regex!(
        r#"(?m)^[ \t]*-[ \t]*cross-python_(?:\$\{\{|\{\{)[^\r\n]*\}\}[ \t]*(?:#.*)?(?:\r?\n|$)"#
    );
    let cross_python_requirement_count = cross_python_requirement_re.find_iter(&out).count();
    out = cross_python_requirement_re
        .replace_all(&out, "")
        .to_string();
    let toolchain_requirement_count = macro_requirement_count + cross_python_requirement_count;
    if toolchain_requirement_count > 0 {
        notes.push(format!(
            "skipped {toolchain_requirement_count} toolchain or cross-build template requirement(s)"
        ));
    }
    out = remove_duplicate_selector_keys(&out, &mut notes)?;

    if out.contains("{{") || out.contains("${{") {
        let summary =
            "Jinja/template constructs remain after expansion (compiler macros or selectors)";
        notes.push(summary.into());
        residuals.push(foreign_residual("template-evaluation", summary));
    }

    Ok((out, notes, residuals))
}

fn expand_conda_variable_expressions(text: &str, vars: &HashMap<String, String>) -> String {
    let expression_re = static_regex!(r#"(?:\$\{\{|\{\{)\s*([^{}\r\n]+?)\s*\}\}"#);
    let identifier_re = static_regex!(r"^[A-Za-z_][A-Za-z0-9_]*$");
    let replace_re = static_regex!(
        r#"^replace\(\s*(?:\"([^\"]*)\"|'([^']*)')\s*,\s*(?:\"([^\"]*)\"|'([^']*)')\s*\)$"#
    );

    expression_re
        .replace_all(text, |capture: &regex::Captures<'_>| {
            // A capture that did not participate leaves the expression as
            // written rather than ending the parse.
            match capture.get(1) {
                Some(inner) => evaluate_conda_variable_expression(
                    inner.as_str(),
                    vars,
                    identifier_re,
                    replace_re,
                )
                .unwrap_or_else(|| capture[0].to_string()),
                None => capture[0].to_string(),
            }
        })
        .to_string()
}

fn evaluate_conda_variable_expression(
    expression: &str,
    vars: &HashMap<String, String>,
    identifier_re: &Regex,
    replace_re: &Regex,
) -> Option<String> {
    let mut segments = expression.split('|').map(str::trim);
    let variable = segments.next()?;
    if !identifier_re.is_match(variable) {
        return None;
    }
    let mut value = vars.get(variable)?.clone();

    for filter in segments {
        if filter == "lower" {
            value.make_ascii_lowercase();
            continue;
        }
        let captures = replace_re.captures(filter)?;
        let from = captures.get(1).or_else(|| captures.get(2))?.as_str();
        let to = captures.get(3).or_else(|| captures.get(4))?.as_str();
        value = value.replace(from, to);
    }

    Some(value)
}

enum CondaTemplateValue {
    String(String),
    Date(NaiveDate),
}

fn eval_conda_set_expression(
    expression: &str,
    vars: &HashMap<String, String>,
    dates: &HashMap<String, NaiveDate>,
) -> Option<CondaTemplateValue> {
    let quoted = static_regex!(r#"^[\"']([^\"']*)[\"']$"#);
    if let Some(value) = quoted
        .captures(expression)
        .and_then(|capture| capture.get(1))
    {
        return Some(CondaTemplateValue::String(value.as_str().to_string()));
    }

    let scalar = static_regex!(r"^[A-Za-z0-9_.+-]+$");
    if scalar.is_match(expression) {
        return Some(CondaTemplateValue::String(
            vars.get(expression)
                .cloned()
                .unwrap_or_else(|| expression.to_string()),
        ));
    }

    let strptime = static_regex!(
        r#"^datetime\.datetime\.strptime\(([A-Za-z_][A-Za-z0-9_]*)\.split\([\"']([^\"']*)[\"']\)\[([0-9]+)\],\s*[\"']([^\"']+)[\"']\)$"#
    );
    if let Some(capture) = strptime.captures(expression) {
        let value = vars.get(&capture[1])?;
        let index = capture[3].parse::<usize>().ok()?;
        let part = value.split(&capture[2]).nth(index)?;
        let date = NaiveDate::parse_from_str(part, &capture[4]).ok()?;
        return Some(CondaTemplateValue::Date(date));
    }

    let date_format =
        static_regex!(r#"^[\"']\{:(%[^\"']+)\}[\"']\.format\(([A-Za-z_][A-Za-z0-9_]*)\)$"#);
    if let Some(capture) = date_format.captures(expression) {
        let date = dates.get(&capture[2])?;
        return Some(CondaTemplateValue::String(
            date.format(&capture[1]).to_string(),
        ));
    }

    // The host environment is not a recipe input. Only the literal default
    // of `environ.get` is used, so a parse does not change with the machine.
    if let Some(value) = eval_environ_default(expression) {
        return Some(CondaTemplateValue::String(value));
    }

    None
}

/// `environ.get("name", "default")` and an optional `.split("sep")[n]|int`.
///
/// There is no default, or the tail is not that split, so the expression is
/// left unevaluated. The process environment is never read.
fn eval_environ_default(expression: &str) -> Option<String> {
    let rest = expression.trim().strip_prefix("environ.get(")?;
    let (_name, rest) = take_quoted(rest)?;
    let rest = rest.trim_start();
    let rest = rest.strip_prefix(',')?;
    let (mut value, rest) = take_quoted(rest.trim_start())?;
    let rest = rest.trim_start();
    let mut rest = rest.strip_prefix(')')?.trim_start();
    if let Some(split) = rest.strip_prefix(".split(") {
        let (separator, after) = take_quoted(split.trim_start())?;
        let after = after.trim_start().strip_prefix(')')?.trim_start();
        let index_src = after.strip_prefix('[')?;
        let end = index_src.find(']')?;
        let index: usize = index_src[..end].trim().parse().ok()?;
        value = value.split(&separator).nth(index)?.to_string();
        rest = index_src[end + 1..].trim_start();
    }
    if let Some(filtered) = rest.strip_prefix('|') {
        if filtered.trim() != "int" {
            return None;
        }
        value = value.parse::<i64>().ok()?.to_string();
        rest = "";
    }
    rest.is_empty().then_some(value)
}

fn take_quoted(text: &str) -> Option<(String, &str)> {
    let text = text.trim_start();
    let mut chars = text.char_indices();
    let (_, quote) = chars.next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut out = String::new();
    for (index, ch) in chars {
        if ch == '\\' {
            return None;
        }
        if ch == quote {
            return Some((out, &text[index + ch.len_utf8()..]));
        }
        out.push(ch);
    }
    None
}

fn remove_duplicate_selector_keys(
    text: &str,
    notes: &mut Vec<String>,
) -> Result<String, ForeignError> {
    let top_level_key = static_regex!(r"^([A-Za-z_][A-Za-z0-9_.-]*):");
    let selector_key =
        static_regex!(r"^([ \t]+)([A-Za-z_][A-Za-z0-9_.-]*)(:[^#]*)#\s*\[([^]]+)\]\s*$");
    let mut section = String::new();
    let mut seen = HashSet::new();
    let mut skip_indent: Option<usize> = None;
    let mut dropped = 0usize;
    let mut out = String::with_capacity(text.len());

    for line in text.lines() {
        let trimmed = line.trim_start();
        let indent = line.len().saturating_sub(trimmed.len());
        if let Some(skip) = skip_indent {
            if trimmed.is_empty() || indent > skip {
                dropped += 1;
                continue;
            }
            skip_indent = None;
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t") {
                seen.retain(|(_, seen_indent, _)| *seen_indent < indent);
            } else {
                seen.retain(|(_, seen_indent, _)| *seen_indent <= indent);
            }
        }
        if let Some(capture) = top_level_key.captures(line) {
            section = capture[1].to_string();
            seen.clear();
        }
        if let Some(capture) = selector_key.captures(line) {
            let key_indent = capture[1].len();
            let key = capture[2].to_string();
            let selector = &capture[4];
            if !selector_applies_to_linux(selector) {
                skip_indent = Some(key_indent);
                dropped += 1;
                continue;
            }
            let identity = (section.clone(), key_indent, key);
            if !seen.insert(identity) {
                return Err(ForeignError::Parse(format!(
                    "conda selector left more than one linux value in {section}"
                )));
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if dropped > 0 {
        notes.push(format!(
            "dropped {dropped} selector line(s) that do not apply to linux"
        ));
    }
    Ok(out)
}

fn quote_unquoted_version_scalars(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let trimmed = line.trim_start();
        let indent_len = line.len().saturating_sub(trimmed.len());
        if let Some(rest) = trimmed.strip_prefix("version:") {
            let rest = rest.trim();
            let (value, comment) = rest
                .split_once(" #")
                .map(|(value, comment)| (value.trim(), Some(comment)))
                .unwrap_or((rest, None));
            let quoted = value.starts_with(['\'', '"', '|', '>']);
            let numeric = value
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '+');
            if !quoted && numeric && !value.is_empty() && !value.contains(['{', '}']) {
                let comment = comment
                    .map(|comment| format!(" #{comment}"))
                    .unwrap_or_default();
                out.push_str(&line[..indent_len]);
                out.push_str("version: \"");
                out.push_str(&value.replace('\\', "\\\\").replace('"', "\\\""));
                out.push('"');
                out.push_str(&comment);
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn parse_conda_sources(source_val: Option<&YamlValue>) -> Vec<ForeignSource> {
    let Some(v) = source_val else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match v {
        YamlValue::Sequence(seq) => {
            for item in seq {
                if let Some(s) = foreign_source_from_yaml_map(item) {
                    out.push(s);
                }
            }
        }
        YamlValue::Mapping(_) => {
            if let Some(s) = foreign_source_from_yaml_map(v) {
                out.push(s);
            }
        }
        _ => {}
    }
    out
}

fn foreign_source_from_yaml_map(v: &YamlValue) -> Option<ForeignSource> {
    let m = v.as_mapping()?;
    let url = m.get(YamlValue::from("url")).and_then(yaml_as_string);
    let git = m
        .get(YamlValue::from("git_url"))
        .or_else(|| m.get(YamlValue::from("git")))
        .and_then(yaml_as_string);
    let filename = m
        .get(YamlValue::from("fn"))
        .or_else(|| m.get(YamlValue::from("file")))
        .and_then(yaml_as_string);
    let sha256 = m.get(YamlValue::from("sha256")).and_then(yaml_as_string);
    let tag = m.get(YamlValue::from("tag")).and_then(yaml_as_string);
    let target_directory = m
        .get(YamlValue::from("target_directory"))
        .or_else(|| m.get(YamlValue::from("folder")))
        .and_then(yaml_as_string);
    if url.is_none() && git.is_none() && sha256.is_none() {
        return None;
    }
    Some(ForeignSource {
        url,
        filename,
        sha256,
        git,
        tag,
        commit: m
            .get(YamlValue::from("git_rev"))
            .or_else(|| m.get(YamlValue::from("git_commit")))
            .and_then(yaml_as_string),
        target_directory,
        condition: ConditionExpr::Always,
    })
}

#[derive(Debug, Clone)]
struct CondaRequirementItem {
    raw: String,
    condition: ConditionExpr,
}

/// Flatten a requirements list item while preserving selector branches.
fn flatten_conda_req_item(
    item: &YamlValue,
    inherited: &ConditionExpr,
) -> Vec<CondaRequirementItem> {
    match item {
        YamlValue::String(s) => vec![CondaRequirementItem {
            raw: s.clone(),
            condition: inherited.clone(),
        }],
        YamlValue::Mapping(m) => {
            // Selector form: { if: ..., then: "pkg" | [..], else: ... }
            if let Some(selector) = m.get(YamlValue::from("if")).and_then(yaml_as_string) {
                let selector_condition = parse_conda_selector(&selector);
                let mut out = Vec::new();
                if let Some(value) = m.get(YamlValue::from("then")) {
                    let condition = condition_all(inherited.clone(), selector_condition.clone());
                    out.extend(flatten_conda_req_item(value, &condition));
                }
                if let Some(value) = m.get(YamlValue::from("else")) {
                    let condition = condition_all(
                        inherited.clone(),
                        ConditionExpr::Not(Box::new(selector_condition)),
                    );
                    out.extend(flatten_conda_req_item(value, &condition));
                }
                return out;
            }

            let mut out = Vec::new();
            for value in m.values() {
                out.extend(flatten_conda_req_item(value, inherited));
            }
            out
        }
        YamlValue::Sequence(seq) => seq
            .iter()
            .flat_map(|value| flatten_conda_req_item(value, inherited))
            .collect(),
        _ => Vec::new(),
    }
}

fn condition_all(left: ConditionExpr, right: ConditionExpr) -> ConditionExpr {
    match (left, right) {
        (ConditionExpr::Never, _) | (_, ConditionExpr::Never) => ConditionExpr::Never,
        (ConditionExpr::Always, expression) | (expression, ConditionExpr::Always) => expression,
        (ConditionExpr::All(mut left), ConditionExpr::All(right)) => {
            left.extend(right);
            ConditionExpr::All(left)
        }
        (ConditionExpr::All(mut expressions), expression) => {
            expressions.push(expression);
            ConditionExpr::All(expressions)
        }
        (expression, ConditionExpr::All(mut expressions)) => {
            expressions.insert(0, expression);
            ConditionExpr::All(expressions)
        }
        (left, right) => ConditionExpr::All(vec![left, right]),
    }
}

fn condition_any(left: ConditionExpr, right: ConditionExpr) -> ConditionExpr {
    match (left, right) {
        (ConditionExpr::Always, _) | (_, ConditionExpr::Always) => ConditionExpr::Always,
        (ConditionExpr::Never, expression) | (expression, ConditionExpr::Never) => expression,
        (ConditionExpr::Any(mut left), ConditionExpr::Any(right)) => {
            for expression in right {
                if !left.contains(&expression) {
                    left.push(expression);
                }
            }
            ConditionExpr::Any(left)
        }
        (ConditionExpr::Any(mut expressions), expression)
        | (expression, ConditionExpr::Any(mut expressions)) => {
            if !expressions.contains(&expression) {
                expressions.push(expression);
            }
            ConditionExpr::Any(expressions)
        }
        (left, right) if left == right => left,
        (left, right) => ConditionExpr::Any(vec![left, right]),
    }
}

fn parse_conda_selector(selector: &str) -> ConditionExpr {
    let selector = strip_selector_outer_parentheses(selector.trim());
    if let Some((left, right)) = split_selector_top_level(selector, " or ") {
        return ConditionExpr::Any(vec![
            parse_conda_selector(left),
            parse_conda_selector(right),
        ]);
    }
    if let Some((left, right)) = split_selector_top_level(selector, " and ") {
        return ConditionExpr::All(vec![
            parse_conda_selector(left),
            parse_conda_selector(right),
        ]);
    }
    if let Some(rest) = selector.strip_prefix("not ") {
        return ConditionExpr::Not(Box::new(parse_conda_selector(rest)));
    }
    if let Some((left, right)) = split_selector_top_level(selector, " != ") {
        return ConditionExpr::Predicate(ConditionPredicate::VariableComparison {
            left: left.trim().into(),
            operator: "!=".into(),
            right: right.trim().into(),
        });
    }
    if let Some((left, right)) = split_selector_top_level(selector, " == ") {
        return ConditionExpr::Predicate(ConditionPredicate::VariableComparison {
            left: left.trim().into(),
            operator: "==".into(),
            right: right.trim().into(),
        });
    }
    if let Some(condition) = parse_conda_python_selector(selector) {
        return condition;
    }
    if selector == "unix" {
        // conda-build: unix is every non-Windows platform.
        return ConditionExpr::Not(Box::new(ConditionExpr::Predicate(
            ConditionPredicate::Platform { name: "win".into() },
        )));
    }
    if matches!(selector, "aarch64" | "x86_64" | "arm64" | "ppc64le") {
        return ConditionExpr::Predicate(ConditionPredicate::Architecture {
            name: selector.into(),
        });
    }
    if matches!(selector, "linux" | "osx" | "win") {
        return ConditionExpr::Predicate(ConditionPredicate::Platform {
            name: selector.into(),
        });
    }
    ConditionExpr::Opaque {
        source: selector.into(),
    }
}

/// `py3k`, `py2k` and `py>=38`: undecidable without an interpreter, so
/// opaque rather than a platform.
fn parse_conda_python_selector(selector: &str) -> Option<ConditionExpr> {
    let selector = selector.trim();
    if selector == "py2k" || selector == "py3k" {
        return Some(ConditionExpr::Opaque {
            source: selector.into(),
        });
    }
    let rest = selector.strip_prefix("py")?;
    let (operator, digits) = if let Some(rest) = rest.strip_prefix(">=") {
        (">=", rest)
    } else if let Some(rest) = rest.strip_prefix("<=") {
        ("<=", rest)
    } else if let Some(rest) = rest.strip_prefix('>') {
        (">", rest)
    } else if let Some(rest) = rest.strip_prefix('<') {
        ("<", rest)
    } else if let Some(rest) = rest.strip_prefix("==") {
        ("==", rest)
    } else if rest.chars().all(|character| character.is_ascii_digit()) {
        ("==", rest)
    } else {
        return None;
    };
    if digits.is_empty() || !digits.chars().all(|character| character.is_ascii_digit()) {
        return None;
    }
    Some(ConditionExpr::Opaque {
        source: format!("py{operator}{digits}"),
    })
}

fn strip_selector_outer_parentheses(mut selector: &str) -> &str {
    loop {
        let Some(inner) = selector.strip_prefix('(') else {
            return selector.trim();
        };
        let mut depth = 1usize;
        let mut closing = None;
        let mut quote = None;
        for (index, character) in inner.char_indices() {
            if let Some(active) = quote {
                if character == active {
                    quote = None;
                }
                continue;
            }
            match character {
                '\'' | '"' => quote = Some(character),
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        closing = Some(index);
                        break;
                    }
                }
                _ => {}
            }
        }
        if closing == Some(inner.len().saturating_sub(1)) {
            selector = inner[..inner.len().saturating_sub(1)].trim();
        } else {
            return selector.trim();
        }
    }
}

fn split_selector_top_level<'a>(selector: &'a str, separator: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0usize;
    let mut quote = None;
    for (index, character) in selector.char_indices() {
        if let Some(active) = quote {
            if character == active {
                quote = None;
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && selector[index..].starts_with(separator) => {
                return Some((&selector[..index], &selector[index + separator.len()..]));
            }
            _ => {}
        }
    }
    None
}

fn yaml_as_string(v: &YamlValue) -> Option<String> {
    match v {
        YamlValue::String(s) => Some(s.clone()),
        YamlValue::Number(n) => Some(n.to_string()),
        YamlValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_conda_dep_line(
    raw: &str,
    role: &str,
    condition: ConditionExpr,
    provenance: Provenance,
) -> Option<ForeignDep> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // "name", "name version", "name >=1.2", "libtorch *cpu*"
    let mut parts = line.split_whitespace();
    let name = parts.next()?.to_string();
    if name.contains("{{") || name.contains("${{") {
        return None;
    }
    let pin = {
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty()
            || rest
                .iter()
                .any(|fragment| fragment.contains("{{") || fragment.contains("${{"))
        {
            None
        } else {
            Some(rest.join(" "))
        }
    };
    Some(ForeignDep {
        name: sanitize_pkg_name(&name),
        pin,
        role: role.into(),
        original_spec: Some(line.into()),
        condition,
        provenance: vec![provenance],
    })
}

fn is_conda_compiler_macro(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("compiler(")
        || n.contains("stdlib(")
        || n.starts_with("cross-python")
        || n == "sccache"
}

fn sanitize_pkg_name(name: &str) -> String {
    let n = name.trim();
    if n.is_empty() {
        return "unknown".into();
    }
    n.to_string()
}

// ===========================================================================
// Spack package.py (static Python syntax model)
// ===========================================================================

fn parse_spack_package(text: &str) -> Result<ForeignRecipe, ForeignError> {
    let mut notes = Vec::new();
    notes.push("Spack package.py: static Python AST evaluation (no execution)".into());
    let syntax = parse_spack_syntax(text).map_err(ForeignError::Parse)?;
    notes.extend(syntax.residuals.iter().cloned());
    let mut residuals = syntax
        .residuals
        .iter()
        .map(|summary| foreign_residual("dynamic-directive", summary.clone()))
        .collect::<Vec<_>>();
    let class_name = syntax.class_name.as_str();
    let bases = syntax.bases.clone();
    let name = spack_class_to_pkg_name(class_name);
    let mut build_system_hints = bases.clone();
    notes.push(format!("class {class_name} bases: {}", bases.join(", ")));

    let homepage = static_attribute_string(&syntax.attributes, "homepage");
    let url = static_attribute_string(&syntax.attributes, "url");
    let git = static_attribute_string(&syntax.attributes, "git");

    // version("X", sha256="...", tag="...", commit="...", url="...")
    let versions = parse_spack_versions(&syntax.calls)?;
    let preferred = pick_preferred_spack_version(&versions)
        .ok_or_else(|| ForeignError::Parse("spack: no version(\"...\") directives found".into()))?;
    notes.push(format!(
        "preferred version {} (from {} version() directives)",
        preferred.version,
        versions.len()
    ));
    if versions.len() > 1 {
        notes.push(format!(
            "additional versions not emitted: {}",
            versions
                .iter()
                .filter(|v| v.version != preferred.version)
                .take(8)
                .map(|v| v.version.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    let dependencies = parse_spack_depends_on(text, &syntax.calls, &mut notes);

    let resource_calls = syntax
        .calls
        .iter()
        .filter(|call| call.name == "resource")
        .collect::<Vec<_>>();
    if !resource_calls.is_empty() {
        notes.push(format!(
            "{} conditional resource() fetch(es) included in planned sources",
            resource_calls.len()
        ));
    }

    let primary_url = if preferred.url.is_some() {
        preferred.url.clone()
    } else if text.contains("def url_for_version") {
        let materialized =
            materialize_spack_url_for_version(text, &preferred.version, url.as_deref());
        if materialized.is_some() {
            notes.push(format!(
                "materialized dynamic url_for_version for {}",
                preferred.version
            ));
        } else {
            let summary =
                "dynamic url_for_version could not be materialized; stale class URL ignored";
            notes.push(summary.into());
            residuals.push(foreign_residual("dynamic-source", summary));
        }
        materialized
    } else {
        url.clone()
    };

    // Keep http(s) `url` separate from `git` so tag→archive materialization can run.
    let mut sources = vec![ForeignSource {
        url: primary_url,
        filename: None,
        sha256: preferred.sha256.clone(),
        git: git.clone(),
        tag: preferred.tag.clone(),
        commit: preferred.commit.clone(),
        target_directory: None,
        condition: ConditionExpr::Always,
    }];
    if sources[0].url.is_none() && sources[0].git.is_none() {
        sources[0].git = git.clone();
    }

    // resource(name=..., url=..., sha256=..., destination=..., placement=...)
    let placement_re = static_regex!(r#"placement\s*=\s*\{[^:}]+:\s*[\"']([^\"']+)[\"']\s*\}"#);
    for call in resource_calls {
        if let Some(url) = call.kw_string("url") {
            let inherited_condition = static_scoped_condition(call);
            let direct_condition = call
                .kw_string("when")
                .as_deref()
                .map(parse_spack_condition)
                .unwrap_or(ConditionExpr::Always);
            let target_directory = call
                .kw_string("destination")
                .or_else(|| static_placement_target(call.kw_value("placement")))
                .or_else(|| {
                    let original = &text[call.start..call.end];
                    placement_re
                        .captures(original)
                        .and_then(|capture| capture.get(1).map(|value| value.as_str().to_string()))
                });
            sources.push(ForeignSource {
                url: Some(url),
                filename: call.kw_string("name"),
                sha256: call.kw_string("sha256"),
                target_directory,
                condition: condition_all(inherited_condition, direct_condition),
                ..Default::default()
            });
        }
    }

    let summary = spack_docstring(text);
    let license = spack_license(&syntax.calls);
    let variants = parse_spack_variants(text, &syntax.calls, &mut notes);
    let rules = parse_spack_rules(text, &syntax.calls, &mut notes);

    // Meson/CMake from bases
    if build_system_hints.is_empty() {
        build_system_hints = bases;
    }

    let configopts = extract_spack_config_flags(text);
    if let Some(ref c) = configopts {
        notes.push(format!(
            "extracted {} configure flag token(s) from meson_args/cmake_args",
            c.split_whitespace().count()
        ));
    }

    let patches = parse_spack_patches(text, &syntax.calls);
    for method in &syntax.dynamic_patches {
        let condition =
            static_conditions(&method.scoped_when).specialize_package_version(&preferred.version);
        if condition != ConditionExpr::Never {
            let provenance = provenance_for_range(
                text,
                method.start,
                method.end,
                "spack-static",
                Confidence::Exact,
            );
            let summary = "imperative patch method requires EasyBuild translation";
            notes.push(format!(
                "{summary} at package.py:{}",
                provenance.span.start_line
            ));
            let mut residual = foreign_residual("imperative-patch", summary);
            residual.provenance = Some(provenance);
            residuals.push(residual);
        }
    }

    Ok(ForeignRecipe {
        format: ForeignFormat::Spack,
        name,
        version: preferred.version.clone(),
        homepage,
        source_url: sources[0].url.clone(),
        source_filename: None,
        sha256: preferred.sha256.clone(),
        sources,
        summary: summary.clone(),
        description: summary,
        license,
        dependencies,
        build_system_hints,
        configopts,
        patches,
        variants,
        rules,
        notes,
        residuals,
        classifiers: Vec::new(),
        sanity_paths: None,
        build_script: Vec::new(),
    })
}

fn static_attribute_string(
    attributes: &std::collections::BTreeMap<String, StaticValue>,
    name: &str,
) -> Option<String> {
    attributes.get(name)?.as_string()
}

fn static_placement_target(value: Option<&StaticValue>) -> Option<String> {
    let StaticValue::Mapping(entries) = value? else {
        return None;
    };
    entries.first()?.1.as_string()
}

fn static_scoped_condition(call: &StaticCall) -> ConditionExpr {
    static_conditions(&call.scoped_when)
}

fn static_conditions(conditions: &[StaticScopedCondition]) -> ConditionExpr {
    conditions
        .iter()
        .map(|condition| match condition {
            StaticScopedCondition::Spec(spec) => parse_spack_condition(spec),
            StaticScopedCondition::Opaque(source) => ConditionExpr::Opaque {
                source: source.clone(),
            },
        })
        .fold(ConditionExpr::Always, condition_all)
}

fn parse_spack_patches(text: &str, calls: &[StaticCall]) -> Vec<ForeignPatch> {
    calls
        .iter()
        .filter(|call| call.name == "patch")
        .filter_map(|call| {
            let location = call.arg_string(0)?;
            let direct = call
                .kw_string("when")
                .as_deref()
                .map(parse_spack_condition)
                .unwrap_or(ConditionExpr::Always);
            Some(ForeignPatch {
                location,
                sha256: call.kw_string("sha256"),
                condition: condition_all(static_scoped_condition(call), direct),
                provenance: vec![provenance_for_range(
                    text,
                    call.start,
                    call.end,
                    "spack-static",
                    Confidence::Exact,
                )],
            })
        })
        .collect()
}

fn spack_license(calls: &[StaticCall]) -> Option<String> {
    calls
        .iter()
        .find(|call| call.name == "license")?
        .arg_string(0)
}

fn parse_spack_variants(
    text: &str,
    calls: &[StaticCall],
    notes: &mut Vec<String>,
) -> Vec<ForeignVariant> {
    let mut out = Vec::new();
    for call in calls.iter().filter(|call| call.name == "variant") {
        let provenance = provenance_for_range(
            text,
            call.start,
            call.end,
            "spack-static",
            Confidence::Exact,
        );
        if let Some(variant) = parse_spack_variant_call(call, provenance) {
            out.push(variant);
        }
    }
    if !out.is_empty() {
        notes.push(format!(
            "spack: {} variant() directive(s) extracted",
            out.len()
        ));
    }
    out
}

fn parse_spack_variant_call(call: &StaticCall, provenance: Provenance) -> Option<ForeignVariant> {
    let when = call.kw_string("when");
    let direct = when
        .as_deref()
        .map(parse_spack_condition)
        .unwrap_or(ConditionExpr::Always);
    Some(ForeignVariant {
        name: call.arg_string(0)?,
        default: call.kw_string("default"),
        description: call.kw_string("description"),
        condition: condition_all(static_scoped_condition(call), direct),
        provenance: vec![provenance],
    })
}

fn parse_spack_rules(
    text: &str,
    calls: &[StaticCall],
    notes: &mut Vec<String>,
) -> Vec<ForeignRule> {
    let mut rules = Vec::new();
    for (name, kind) in [
        ("conflicts", ForeignRuleKind::Conflict),
        ("requires", ForeignRuleKind::Requirement),
    ] {
        for call in calls.iter().filter(|call| call.name == name) {
            let provenance = provenance_for_range(
                text,
                call.start,
                call.end,
                "spack-static",
                Confidence::Exact,
            );
            if let Some(rule) = parse_spack_rule_call(call, kind, provenance) {
                rules.push(rule);
            }
        }
    }
    let conflicts = rules
        .iter()
        .filter(|rule| rule.kind == ForeignRuleKind::Conflict)
        .count();
    let requirements = rules
        .iter()
        .filter(|rule| rule.kind == ForeignRuleKind::Requirement)
        .count();
    if conflicts > 0 {
        notes.push(format!(
            "spack: {conflicts} conflicts() directive(s) preserved"
        ));
    }
    if requirements > 0 {
        notes.push(format!(
            "spack: {requirements} requires() directive(s) preserved"
        ));
    }
    rules.sort_by_key(|rule| rule.provenance.span.start_line);
    rules
}

fn parse_spack_rule_call(
    call: &StaticCall,
    kind: ForeignRuleKind,
    provenance: Provenance,
) -> Option<ForeignRule> {
    let when = call.kw_string("when");
    let direct = when
        .as_deref()
        .map(parse_spack_condition)
        .unwrap_or(ConditionExpr::Always);
    Some(ForeignRule {
        kind,
        spec: call.arg_string(0)?,
        when,
        condition: condition_all(static_scoped_condition(call), direct),
        message: call.kw_string("msg"),
        provenance,
    })
}

#[derive(Debug, Clone)]
struct SpackVersion {
    version: String,
    preferred: bool,
    sha256: Option<String>,
    tag: Option<String>,
    commit: Option<String>,
    url: Option<String>,
}

fn parse_spack_versions(calls: &[StaticCall]) -> Result<Vec<SpackVersion>, ForeignError> {
    Ok(calls
        .iter()
        .filter(|call| call.name == "version")
        .filter_map(parse_spack_version_call)
        .collect())
}

fn parse_spack_version_call(call: &StaticCall) -> Option<SpackVersion> {
    Some(SpackVersion {
        version: call.arg_string(0)?,
        preferred: call.kw_bool("preferred").unwrap_or(false),
        sha256: call.kw_string("sha256"),
        tag: call.kw_string("tag"),
        commit: call.kw_string("commit"),
        url: call.kw_string("url"),
    })
}

/// The version a spack recipe should build, when it declares any.
///
/// `None` for an empty slice, so the caller reports a parse error rather than
/// this panicking on an invariant it cannot see from here.
fn pick_preferred_spack_version(versions: &[SpackVersion]) -> Option<SpackVersion> {
    let is_floating = |v: &str| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "develop" | "main" | "master" | "head" | "stable" | "latest"
        )
    };
    versions
        .iter()
        .find(|version| version.preferred && !is_floating(&version.version))
        .or_else(|| {
            versions
                .iter()
                .find(|version| !is_floating(&version.version))
        })
        .or_else(|| versions.first())
        .cloned()
}

fn calver_archive_version(version: &str) -> bool {
    let Some((date, update)) = version.split_once('.') else {
        return version.len() == 8 && version.bytes().all(|byte| byte.is_ascii_digit());
    };
    date.len() == 8
        && date.bytes().all(|byte| byte.is_ascii_digit())
        && !update.is_empty()
        && !update.contains('.')
        && update.bytes().all(|byte| byte.is_ascii_digit())
}

/// The `{...}` that opens after `marker`, respecting strings so a `}` inside
/// a comment or a nested mapping does not end the block early.
fn brace_block_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let start = text.find(marker)?;
    let bytes = text.as_bytes();
    let mut index = start;
    while index < bytes.len() && bytes[index] != b'{' {
        index += 1;
    }
    if index >= bytes.len() {
        return None;
    }
    let open = index;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while index < bytes.len() {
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
            b'#' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'{' => {
                depth += 1;
                index += 1;
            }
            b'}' => {
                depth -= 1;
                index += 1;
                if depth == 0 {
                    return Some(&text[open + 1..index - 1]);
                }
            }
            _ => index += 1,
        }
    }
    None
}

fn materialize_spack_url_for_version(
    text: &str,
    version: &str,
    class_url: Option<&str>,
) -> Option<String> {
    if !calver_archive_version(version)
        || !text.contains("datetime.strptime")
        || !text.contains("stable_versions")
        || !text.contains("_update")
    {
        return None;
    }

    let (date, raw_update) = version.split_once('.').unwrap_or((version, ""));
    // `calver_archive_version` already requires a digit suffix. The `_update`
    // prefix is a constant we add; checking it would reject every real suffix.
    if !raw_update.is_empty() && !raw_update.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let update = if raw_update.is_empty() {
        String::new()
    } else {
        format!("_update{raw_update}")
    };
    let date = NaiveDate::parse_from_str(date, "%Y%m%d").ok()?;
    let stable_block = brace_block_after(text, "stable_versions")?;
    let quoted_version = format!("\"{version}\"");
    let single_quoted_version = format!("'{version}'");
    let release_kind = if stable_block.contains(&quoted_version)
        || stable_block.contains(&single_quoted_version)
    {
        "stable"
    } else {
        "patch"
    };
    let date = date.format("%d%b%Y").to_string();
    let date = date.trim_start_matches('0');
    let filename = format!("{release_kind}_{date}{update}.tar.gz");
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return None;
    }
    let prefix = class_url?.split_once("/archive/")?.0;
    let built = format!("{prefix}/archive/{filename}");
    built
        .starts_with(&format!("{prefix}/archive/"))
        .then_some(built)
}

fn parse_spack_depends_on(
    text: &str,
    calls: &[StaticCall],
    notes: &mut Vec<String>,
) -> Vec<ForeignDep> {
    let mut out = Vec::new();
    for call in calls.iter().filter(|call| call.name == "depends_on") {
        let provenance = provenance_for_range(
            text,
            call.start,
            call.end,
            "spack-static",
            Confidence::Exact,
        );
        if let Some(dependency) = parse_spack_depends_on_call(call, notes, provenance) {
            if let Some(existing) = out.iter_mut().find(|existing: &&mut ForeignDep| {
                existing.name == dependency.name
                    && existing.pin == dependency.pin
                    && existing.role == dependency.role
                    && existing.original_spec == dependency.original_spec
            }) {
                existing.condition =
                    condition_any(existing.condition.clone(), dependency.condition);
                for provenance in dependency.provenance {
                    if !existing.provenance.contains(&provenance) {
                        existing.provenance.push(provenance);
                    }
                }
            } else {
                out.push(dependency);
            }
        }
    }
    out
}

fn parse_spack_depends_on_call(
    call: &StaticCall,
    notes: &mut Vec<String>,
    provenance: Provenance,
) -> Option<ForeignDep> {
    let spec = call.arg_string(0)?;
    let (dep_name, pin) = split_spack_spec(&spec);

    if matches!(dep_name.as_str(), "c" | "cxx" | "fortran") {
        notes.push(format!("skipped language virtual depends_on({spec})"));
        return None;
    }

    let role = static_dependency_role(call.kw_value("type"));

    let when = call.kw_string("when");
    let direct_condition = when
        .as_deref()
        .map(parse_spack_condition)
        .unwrap_or(ConditionExpr::Always);
    let condition = condition_all(static_scoped_condition(call), direct_condition);
    if let Some(when) = &when {
        notes.push(format!("depends_on({spec}) condition preserved: {when}"));
    }

    Some(ForeignDep {
        name: spack_dep_to_eb_name(&dep_name),
        pin,
        role,
        original_spec: Some(spec),
        condition,
        provenance: vec![provenance],
    })
}

fn static_dependency_role(value: Option<&StaticValue>) -> String {
    match value {
        Some(StaticValue::String(role)) => role.clone(),
        Some(StaticValue::Sequence(roles)) => {
            let roles = roles
                .iter()
                .filter_map(StaticValue::as_string)
                .collect::<Vec<_>>();
            if roles.is_empty() {
                "run".into()
            } else {
                roles.join("+")
            }
        }
        _ => "run".into(),
    }
}

fn parse_spack_condition(spec: &str) -> ConditionExpr {
    let terms = split_spack_condition_terms(spec)
        .into_iter()
        .map(|term| {
            parse_spack_condition_term(term).unwrap_or_else(|| ConditionExpr::Opaque {
                source: term.to_string(),
            })
        })
        .collect::<Vec<_>>();
    match terms.len() {
        0 if spec.trim().is_empty() => ConditionExpr::Always,
        0 => ConditionExpr::Opaque {
            source: spec.trim().to_string(),
        },
        1 => terms.into_iter().next().unwrap_or(ConditionExpr::Always),
        _ => ConditionExpr::All(terms),
    }
}

fn split_spack_condition_terms(spec: &str) -> Vec<&str> {
    let mut terms = Vec::new();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    for (index, character) in spec.char_indices() {
        match character {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            character if character.is_whitespace() && bracket_depth == 0 => {
                if start < index {
                    terms.push(spec[start..index].trim());
                }
                start = index + character.len_utf8();
            }
            character if bracket_depth == 0 && start < index => {
                let first = spec[start..].chars().next();
                let starts_version = first == Some('@');
                let starts_feature = matches!(first, Some('+') | Some('~'));
                let starts_new_term = (starts_version
                    && matches!(character, '+' | '~' | '%' | '^'))
                    || (starts_feature && matches!(character, '+' | '~'));
                if starts_new_term {
                    terms.push(spec[start..index].trim());
                    start = index;
                }
            }
            _ => {}
        }
    }
    if start < spec.len() {
        terms.push(spec[start..].trim());
    }
    terms.into_iter().filter(|term| !term.is_empty()).collect()
}

fn parse_spack_condition_term(term: &str) -> Option<ConditionExpr> {
    if let Some(feature) = term.strip_prefix('+') {
        return Some(ConditionExpr::Predicate(ConditionPredicate::Feature {
            name: feature.into(),
            enabled: true,
        }));
    }
    if let Some(feature) = term.strip_prefix('~') {
        return Some(ConditionExpr::Predicate(ConditionPredicate::Feature {
            name: feature.into(),
            enabled: false,
        }));
    }
    if let Some(range) = term.strip_prefix('@') {
        return Some(ConditionExpr::Predicate(
            ConditionPredicate::PackageVersion {
                requirement: spack_version_range(range),
            },
        ));
    }
    if let Some(compiler) = term.strip_prefix('%') {
        let (name, version) = compiler
            .split_once('@')
            .map(|(name, version)| (name, Some(spack_version_range(version))))
            .unwrap_or((compiler, None));
        return Some(ConditionExpr::Predicate(ConditionPredicate::Compiler {
            name: name.into(),
            version,
        }));
    }
    if let Some(dependency) = term.strip_prefix('^') {
        let dependency = dependency
            .trim_start_matches('[')
            .split([']', '@', '+', '~', '%'])
            .find(|part| !part.is_empty() && !part.contains('='))
            .unwrap_or(dependency);
        return Some(ConditionExpr::Predicate(
            ConditionPredicate::DependencyFeature {
                dependency: dependency.into(),
                name: "selected".into(),
                enabled: true,
            },
        ));
    }
    if let Some((name, value)) = term.split_once('=') {
        let name = name.trim();
        let value = value.trim();
        if !name.is_empty() && !value.is_empty() {
            return Some(ConditionExpr::Predicate(
                ConditionPredicate::VariableComparison {
                    left: name.into(),
                    operator: "==".into(),
                    right: value.into(),
                },
            ));
        }
    }
    None
}

fn spack_version_range(range: &str) -> String {
    if let Some((minimum, maximum)) = range.split_once(':') {
        match (minimum.trim(), maximum.trim()) {
            ("", "") => String::new(),
            ("", maximum) => format!("<={maximum}"),
            (minimum, "") => format!(">={minimum}"),
            (minimum, maximum) => format!(">={minimum},<={maximum}"),
        }
    } else {
        format!("=={}", range.trim())
    }
}

fn spack_class_to_pkg_name(class_name: &str) -> String {
    // Spack: directory name is usually hyphenated; class PyFoo -> py-foo
    if let Some(rest) = class_name.strip_prefix("Py") {
        if !rest.is_empty() && rest.starts_with(|c: char| c.is_uppercase()) {
            return format!("py-{}", camel_to_kebab(rest));
        }
    }
    // R packages: RFoo -> r-foo is less common; keep camel_to_kebab
    camel_to_kebab(class_name)
}

fn camel_to_kebab(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
                if prev.is_lowercase() || next_lower {
                    out.push('-');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn spack_dep_to_eb_name(name: &str) -> String {
    name.to_string()
}

fn split_spack_spec(spec: &str) -> (String, Option<String>) {
    // Package identity stops before versions, variants, compilers, and
    // assignment tokens. The complete spec remains in `original_spec`.
    let name_end = spec
        .char_indices()
        .find_map(|(index, character)| {
            (character.is_whitespace() || matches!(character, '@' | '+' | '~' | '%'))
                .then_some(index)
        })
        .unwrap_or(spec.len());
    let name = spec[..name_end].to_string();
    let pin = spec.find('@').and_then(|at| {
        let version = &spec[at + 1..];
        let end = version
            .char_indices()
            .find_map(|(index, character)| {
                (character.is_whitespace() || matches!(character, '+' | '~' | '%')).then_some(index)
            })
            .unwrap_or(version.len());
        (end > 0).then(|| version[..end].to_string())
    });
    (name, pin)
}

fn spack_docstring(text: &str) -> Option<String> {
    let re = Regex::new(r#"(?s)class\s+\w+\s*\([^)]*\)\s*:\s*(?:r)?\"\"\"(.+?)\"\"\""#).ok()?;
    re.captures(text).and_then(|c| {
        c.get(1)
            .map(|m| m.as_str().split_whitespace().collect::<Vec<_>>().join(" "))
    })
}

#[cfg(test)]
mod tests {
    use super::moduleclass_from_classifiers;

    #[test]
    fn a_classifier_says_what_the_module_is_for() {
        let bio = vec!["Topic :: Scientific/Engineering :: Bio-Informatics".to_string()];
        assert_eq!(moduleclass_from_classifiers(&bio).as_deref(), Some("bio"));
        let tools = vec![
            "Environment :: Console".to_string(),
            "Topic :: Utilities".to_string(),
        ];
        assert_eq!(
            moduleclass_from_classifiers(&tools).as_deref(),
            Some("tools")
        );
        // Bio-informatics beats the library topic it also carries: upstream
        // classes such a package as bio, not lib.
        let both = vec![
            "Topic :: Software Development :: Libraries".to_string(),
            "Topic :: Scientific/Engineering :: Bio-Informatics".to_string(),
        ];
        assert_eq!(moduleclass_from_classifiers(&both).as_deref(), Some("bio"));
        assert_eq!(moduleclass_from_classifiers(&[]), None);
    }

    use super::*;

    const CONDA_ZLIB: &str = r#"
package:
  name: zlib
  version: 1.3.1
source:
  url: https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz
  sha256: 9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
requirements:
  build:
    - make
  run:
    - libgcc-ng
about:
  home: https://zlib.net/
  summary: zlib compression library
"#;

    const SPACK_ZLIB: &str = r#"
class Zlib(Package):
    """A free compression library."""

    homepage = "https://zlib.net"
    url = "https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz"

    version("1.3.1", sha256="9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23")
    version("1.2.13", sha256="b3a24de97a8fdbc835b9833169501030b8977031bcb54b3b3ac13740f846ab30")

    depends_on("c", type="build")
    depends_on("gmake", type="build")
"#;

    const SPACK_MULTI_BASE: &str = r#"
class Qmcpack(CMakePackage, CudaPackage):
    """QMCPACK."""

    homepage = "https://www.qmcpack.org/"
    git = "https://github.com/QMCPACK/qmcpack.git"

    version("develop")
    version("4.3.0", tag="v4.3.0", commit="bb7eede051f98ec03296664b304982e655f960c4")
    version("4.2.0", tag="v4.2.0", commit="44a7f7e99a5770ea368b8ea35b181329606bc343")

    depends_on("c", type="build")
    depends_on("cxx", type="build")
    depends_on("cmake@3.17.0:", when="@3.16.0:", type="build")
    depends_on("boost@1.61.0:+exception+serialization+random", when="@3.6.0:", type="build")
    depends_on("libxml2")
    depends_on("mpi", when="+mpi")
    depends_on("python@3.10:", when="@4.3:", type=("build", "run", "test"))
    depends_on("hdf5~mpi", when="~phdf5")
    depends_on("blas")
    depends_on("lapack")
"#;

    const CONDA_RATTLE_EON_MIN: &str = r#"
context:
  version: "2.16.0"

package:
  name: eon
  version: ${{ version }}

source:
  - url: https://github.com/TheochemUI/eOn/releases/download/v${{ version }}/eon-v${{ version }}.tar.xz
    sha256: 3d4da89a393c8821bf370cb97c9d2403718d83f9cbb5e8b918cd90af14ed52dc
  - url: https://github.com/OmniPotentRPC/rgpot/archive/refs/tags/v2.2.1.tar.gz
    sha256: d4687bc719e19174e89288dd16dd45d7a8645d7205c7f8d8fc4d677266055918
    target_directory: subprojects/rgpot

requirements:
  build:
    - ${{ compiler('c') }}
    - cmake
    - ninja
    - meson
  host:
    - python
    - numpy
    - xtb
    - libmetatomic-torch >=0.1.15,<0.2
  run:
    - python
    - xtb
    - quill

about:
  homepage: https://eondocs.org/
  summary: "Algorithms for long time scales"
"#;

    #[test]
    fn parse_conda_zlib_fields() {
        let r = parse_conda_forge(CONDA_ZLIB).expect("conda");
        assert_eq!(r.name, "zlib");
        assert_eq!(r.version, "1.3.1");
        assert!(r.source_url.as_ref().unwrap().contains("zlib-1.3.1.tar.gz"));
        assert_eq!(
            r.sha256.as_deref(),
            Some("9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23")
        );
        let names: Vec<_> = r.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"make"), "{names:?}");
        assert!(names.contains(&"libgcc-ng"), "{names:?}");
    }

    #[test]
    fn parse_conda_rattler_context_and_multi_source() {
        let r = parse_conda_forge(CONDA_RATTLE_EON_MIN).expect("rattler eon");
        assert_eq!(r.name, "eon");
        assert_eq!(r.version, "2.16.0");
        assert_eq!(r.sources.len(), 2, "multi-source: {:?}", r.sources);
        assert!(
            r.source_url
                .as_ref()
                .unwrap()
                .contains("eon-v2.16.0.tar.xz"),
            "{:?}",
            r.source_url
        );
        assert!(
            r.sha256.as_ref().unwrap().starts_with("3d4da89a"),
            "{:?}",
            r.sha256
        );
        let names: Vec<_> = r.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"meson"), "{names:?}");
        assert!(names.contains(&"xtb"), "{names:?}");
        assert!(names.contains(&"libmetatomic-torch"), "{names:?}");
        assert!(
            !names.iter().any(|n| n.contains("compiler")),
            "compiler macros skipped: {names:?}"
        );
        assert_eq!(r.homepage.as_deref(), Some("https://eondocs.org/"));
    }

    #[test]
    fn conda_rust_compiler_is_a_build_requirement_on_rust() {
        let recipe = r#"{% set version = "0.2.7" %}

package:
  name: libmetatensor
  version: {{ version }}

source:
  url: https://example.invalid/metatensor-core-cxx-{{ version }}.tar.gz
  sha256: 42e33e60067e2d62b70f4b44ee0e1601049decd80f5c5673739bb426d2ebcd31

requirements:
  build:
    - {{ compiler('c') }}  # [unix]
    - {{ compiler('cxx') }}
    - {{ compiler('rust') }}
    - {{ stdlib("c") }}
    - cmake
"#;
        let r = parse_conda_forge(recipe).expect("conda");
        let rust: Vec<_> = r
            .dependencies
            .iter()
            .filter(|dep| dep.name == "Rust")
            .collect();
        assert_eq!(rust.len(), 1, "{:?}", r.dependencies);
        assert_eq!(rust[0].role, "build");
        let names: Vec<_> = r.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"cmake"), "{names:?}");
        assert!(
            !names
                .iter()
                .any(|name| name.contains("compiler") || name.contains("stdlib")),
            "C/C++ compiler and stdlib macros stay dropped: {names:?}"
        );

        let rattler = recipe
            .replace("{{ compiler('rust') }}", "${{ compiler(\"rust\") }}")
            .replace("{{ version }}", "0.2.7");
        let r = parse_conda_forge(&rattler).expect("rattler");
        assert!(
            r.dependencies.iter().any(|dep| dep.name == "Rust"),
            "{:?}",
            r.dependencies
        );
    }

    #[test]
    fn parse_spack_zlib_fields() {
        let r = parse_spack_package(SPACK_ZLIB).expect("spack");
        assert_eq!(r.name, "zlib");
        assert_eq!(r.version, "1.3.1");
        assert!(r.source_url.as_ref().unwrap().contains("zlib-1.3.1"));
        assert!(r.sha256.is_some());
        let names: Vec<_> = r.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"gmake"), "{names:?}");
        assert!(!names.contains(&"c"), "language virtual skipped");
    }

    #[test]
    fn parse_spack_multi_base_and_prefer_non_develop() {
        let r = parse_spack_package(SPACK_MULTI_BASE).expect("qmcpack-like");
        assert_eq!(r.name, "qmcpack");
        assert_eq!(r.version, "4.3.0", "skip develop");
        assert!(
            r.build_system_hints.iter().any(|h| h.contains("CMake")),
            "{:?}",
            r.build_system_hints
        );
        let names: Vec<_> = r.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"boost"), "{names:?}");
        assert!(names.contains(&"hdf5"), "{names:?}");
        assert!(names.contains(&"python"), "{names:?}");
        assert!(names.contains(&"libxml2"), "{names:?}");
        // multi-type
        let py = r.dependencies.iter().find(|d| d.name == "python").unwrap();
        assert!(
            py.role.contains("build") && py.role.contains("run"),
            "role={}",
            py.role
        );
    }

    #[test]
    fn detect_format_by_filename() {
        assert_eq!(
            detect_foreign_format(Path::new("/x/meta.yaml")),
            Some(ForeignFormat::CondaForge)
        );
        assert_eq!(
            detect_foreign_format(Path::new("recipe.yaml")),
            Some(ForeignFormat::CondaForge)
        );
        assert_eq!(
            detect_foreign_format(Path::new("package.py")),
            Some(ForeignFormat::Spack)
        );
        assert_eq!(
            detect_foreign_format(Path::new("requirements.txt")),
            Some(ForeignFormat::Pypi)
        );
        assert_eq!(
            detect_foreign_format(Path::new("DESCRIPTION")),
            Some(ForeignFormat::Cran)
        );
        assert_eq!(
            detect_foreign_format(Path::new("Cargo.toml")),
            Some(ForeignFormat::Cargo)
        );
        assert_eq!(
            detect_foreign_format(Path::new("lfs-1.8.0-1.rockspec")),
            Some(ForeignFormat::Luarocks)
        );
        assert_eq!(
            detect_foreign_format(Path::new("META6.json")),
            Some(ForeignFormat::Raku)
        );
        assert_eq!(detect_foreign_format(Path::new("foo.eb")), None);
    }
}
