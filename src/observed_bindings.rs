//! What installed trees observably bind to, joined with the declared closure.
//!
//! `component-reach` and `rebuild-set` reason from easyconfigs: what a recipe
//! declares. `eb-local consumers NAME/VERSION --json` records what the
//! installed files bind to. [`Bindings`] reads those documents and
//! [`Bindings::apply`] adds an `observed` state, an `action`, and an
//! `action_reason` to each closure row of the module the document describes.
//! The declared `class` and `reason` of a row stay as they are.
//!
//! Each consumer of a provider falls in one group of the consumers document:
//!
//! * `bypass`: the consumer recorded the base path although a forwarder
//!   covers it.
//! * `path`: a run path, loader entry, shebang or text reference names the
//!   provider's directory.
//! * `name`: only the module file names the provider.
//! * `built_in`: only the recipe names it, so a static link, header use or
//!   build-time use is possible and no file shows a path.
//!
//! A consumer can appear under several providers. The strongest evidence
//! decides, in this order: a bypass, a path into a forwarder, a path into the
//! base copy, a path into a local copy, the name, the recipe. A consumer that
//! is listed under both a forwarder and the base copy by path loads through
//! the forwarder, because the loader took the first run-path directory that
//! holds the library. The scan neither sees a library opened as a plugin of
//! another program nor reads run-time logs.

use crate::rebuild_set::{RebuildRow, CLASS_MUST_REBUILD};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use thiserror::Error;

/// Schema version of the `eb-local consumers --json` document this module reads.
pub const CONSUMERS_SCHEMA_VERSION: u32 = 1;

/// Layer name of the read-only base stack in a consumers document.
const LAYER_BASE: &str = "base";

/// The consumer's files point at the base copy, so a link switch misses it.
pub const OBSERVED_BOUND_TO_BASE: &str = "bound-to-base";
/// The consumer loads the library through a forwarder link.
pub const OBSERVED_THROUGH_FORWARDER: &str = "through-forwarder";
/// The consumer's files point at a local copy that is not a forwarder.
pub const OBSERVED_BOUND_TO_LOCAL: &str = "bound-to-local";
/// Only the consumer's module file names the library.
pub const OBSERVED_FOLLOWS_NAME: &str = "follows-name";
/// Only the consumer's recipe names the library.
pub const OBSERVED_DECLARED_ONLY: &str = "declared-only";
/// No scanned tree of the consumer carries the library.
pub const OBSERVED_NOT_INSTALLED: &str = "not-installed";

/// Retargeting the forwarder reaches the consumer.
pub const ACTION_SWITCH: &str = "switch";
/// Only a rebuild reaches the consumer.
pub const ACTION_REBUILD: &str = "rebuild";
/// The consumer picks up the active provider when its module loads.
pub const ACTION_RELOAD: &str = "reload";
/// The files cannot decide.
pub const ACTION_REVIEW: &str = "review";
/// Nothing to do.
pub const ACTION_NONE: &str = "none";

/// Why a bindings file could not be used.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BindingsError {
    /// The file could not be read.
    #[error("{path}: not readable: {message}")]
    Read {
        /// Path that was passed in.
        path: String,
        /// Operating system error.
        message: String,
    },
    /// The file is not the JSON of `eb-local consumers --json`.
    #[error(
        "{path}: expected the JSON of `eb-local consumers NAME/VERSION --json` \
         (an object with `module` and `providers`): {message}"
    )]
    Shape {
        /// Path that was passed in.
        path: String,
        /// Parser or shape error.
        message: String,
    },
    /// The document carries a schema version this module does not read.
    #[error("{path}: consumers schema_version {found} is not supported; expected {expected}")]
    Version {
        /// Path that was passed in.
        path: String,
        /// Version in the document.
        found: u64,
        /// Version this module reads.
        expected: u32,
    },
}

/// How a consumer binds, as `eb-local` groups it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// Recorded the base path although a forwarder covers it.
    Bypass,
    /// A path into the provider's directory.
    Path,
    /// The module file names the provider.
    Name,
    /// The recipe names the provider and no file shows a path.
    BuiltIn,
    /// A group this reader does not know. It counts as `built_in`.
    #[serde(other)]
    Unknown,
}

/// One kind of evidence and how many files showed it.
#[derive(Debug, Clone, Deserialize)]
pub struct Kind {
    /// `rpath`, `needed`, `interp`, `module`, `declared`, `shebang`, or `text`.
    #[serde(default)]
    pub kind: String,
    /// Files or links that showed it.
    #[serde(default)]
    pub count: u64,
}

/// An installed tree that binds to a provider.
#[derive(Debug, Clone, Deserialize)]
pub struct Consumer {
    /// `NAME/VERSION` of the consumer.
    pub module: String,
    /// The consumer's installation directory.
    #[serde(default)]
    pub root: String,
    /// Layer the consumer lives in.
    #[serde(default)]
    pub layer: String,
    /// How it binds.
    pub group: Group,
    /// Evidence by kind.
    #[serde(default)]
    pub kinds: Vec<Kind>,
}

/// Where a forwarder's link points.
#[derive(Debug, Clone, Deserialize)]
pub struct Forwarder {
    /// Text of the link.
    #[serde(default)]
    pub link: String,
    /// Absolute target.
    #[serde(default)]
    pub target: String,
    /// `base`, `generation`, or `other`.
    #[serde(default)]
    pub target_kind: String,
}

/// One installed tree of the module.
#[derive(Debug, Clone, Deserialize)]
pub struct Provider {
    /// The tree's `software/NAME/VERSION` directory.
    pub root: String,
    /// `base`, `site`, `project`, `user`, or `other`.
    #[serde(default)]
    pub layer: String,
    /// Set when the root is a symbolic link.
    #[serde(default)]
    pub forwarder: Option<Forwarder>,
    /// Trees that bind to it.
    #[serde(default)]
    pub consumers: Vec<Consumer>,
}

/// Trees counted for one forwarder.
#[derive(Debug, Clone, Deserialize)]
pub struct Coverage {
    /// Forwarder directory.
    #[serde(default)]
    pub link: String,
    /// What the scan leaves open.
    #[serde(default)]
    pub not_determined: String,
}

/// The JSON of `eb-local consumers NAME/VERSION --json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ConsumersDocument {
    /// Schema version, when the document carries one.
    #[serde(default)]
    pub schema_version: Option<u64>,
    /// `consumers`, when the document carries it.
    #[serde(default)]
    pub kind: Option<String>,
    /// `NAME/VERSION` the document describes.
    pub module: String,
    /// Every provider of the module.
    pub providers: Vec<Provider>,
    /// One entry for each forwarder of the name.
    #[serde(default)]
    pub coverage: Vec<Coverage>,
}

/// Parse one document. `path` names it in errors.
pub fn parse_document(path: &str, text: &str) -> Result<ConsumersDocument, BindingsError> {
    let shape = |message: String| BindingsError::Shape {
        path: path.to_string(),
        message,
    };
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| shape(error.to_string()))?;
    if !value.is_object() {
        return Err(shape("the top level is not an object".into()));
    }
    let document: ConsumersDocument =
        serde_json::from_value(value).map_err(|error| shape(error.to_string()))?;
    if let Some(kind) = &document.kind {
        if kind != "consumers" {
            return Err(shape(format!("`kind` is `{kind}`, not `consumers`")));
        }
    }
    if let Some(found) = document.schema_version {
        if found != u64::from(CONSUMERS_SCHEMA_VERSION) {
            return Err(BindingsError::Version {
                path: path.to_string(),
                found,
                expected: CONSUMERS_SCHEMA_VERSION,
            });
        }
    }
    Ok(document)
}

/// What the installed files show about one consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Observation {
    observed: &'static str,
    /// Root of the provider the evidence names.
    provider: String,
    /// The strongest evidence was a bypass group.
    bypass: bool,
    /// The provider is a local copy and the document lists no base provider,
    /// so the local copy is the one that changed.
    provider_is_subject: bool,
}

/// A consumer the installed files show and the closure does not name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedOnly {
    /// Module the bindings describe.
    pub module: String,
    /// `NAME/VERSION` of the consumer.
    pub consumer: String,
    /// One of the `observed` states other than `not-installed`.
    pub observed: String,
    /// Root of the provider the evidence names.
    pub provider: String,
}

/// Rows per action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ActionCounts {
    /// Retarget the forwarder.
    pub switch: usize,
    /// Rebuild the consumer.
    pub rebuild: usize,
    /// Reload the module.
    pub reload: usize,
    /// Look at it.
    pub review: usize,
    /// Nothing to do.
    pub none: usize,
}

impl ActionCounts {
    fn add(&mut self, action: &str) {
        match action {
            ACTION_SWITCH => self.switch += 1,
            ACTION_REBUILD => self.rebuild += 1,
            ACTION_RELOAD => self.reload += 1,
            ACTION_REVIEW => self.review += 1,
            _ => self.none += 1,
        }
    }

    /// Add another set of counts to this one.
    pub fn merge(&mut self, other: &ActionCounts) {
        self.switch += other.switch;
        self.rebuild += other.rebuild;
        self.reload += other.reload;
        self.review += other.review;
        self.none += other.none;
    }

    /// `switch=N rebuild=N reload=N action-review=N none=N`, appended to a
    /// summary line. `review` is prefixed because the class counts already
    /// use that key.
    pub fn summary(&self) -> String {
        format!(
            "action-switch={} action-rebuild={} action-reload={} action-review={} action-none={}",
            self.switch, self.rebuild, self.reload, self.review, self.none
        )
    }
}

/// Everything [`Bindings::apply`] adds to a closure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// Consumers the closure does not name.
    pub observed_only: Vec<ObservedOnly>,
    /// Rows per action.
    pub action_counts: ActionCounts,
    /// Bindings that matched no row, and the limits of the scan.
    pub notes: Vec<String>,
}

/// Parsed bindings documents, grouped by the module each describes.
#[derive(Debug, Clone, Default)]
pub struct Bindings {
    by_module: BTreeMap<String, Vec<ConsumersDocument>>,
}

impl Bindings {
    /// Read each file. The first failure names the file.
    pub fn load(paths: &[std::path::PathBuf]) -> Result<Self, BindingsError> {
        let mut documents = Vec::new();
        for path in paths {
            documents.push(load_document(path)?);
        }
        Ok(Self::from_documents(documents))
    }

    /// Group parsed documents by module.
    pub fn from_documents(documents: Vec<ConsumersDocument>) -> Self {
        let mut by_module: BTreeMap<String, Vec<ConsumersDocument>> = BTreeMap::new();
        for document in documents {
            by_module
                .entry(document.module.clone())
                .or_default()
                .push(document);
        }
        Self { by_module }
    }

    /// True when no document was given.
    pub fn is_empty(&self) -> bool {
        self.by_module.is_empty()
    }

    /// Strongest evidence for each consumer of `module`.
    fn observe(&self, module: &str) -> BTreeMap<String, Observation> {
        let mut out: BTreeMap<String, (u8, Observation)> = BTreeMap::new();
        let Some(documents) = self.by_module.get(module) else {
            return BTreeMap::new();
        };
        for document in documents {
            let base_listed = document
                .providers
                .iter()
                .any(|provider| provider.layer == LAYER_BASE);
            for provider in &document.providers {
                for consumer in &provider.consumers {
                    let (rank, observed, bypass) = match consumer.group {
                        Group::Bypass => (0, OBSERVED_BOUND_TO_BASE, true),
                        Group::Path if provider.forwarder.is_some() => {
                            (1, OBSERVED_THROUGH_FORWARDER, false)
                        }
                        Group::Path if provider.layer == LAYER_BASE => {
                            (2, OBSERVED_BOUND_TO_BASE, false)
                        }
                        Group::Path => (3, OBSERVED_BOUND_TO_LOCAL, false),
                        Group::Name => (4, OBSERVED_FOLLOWS_NAME, false),
                        Group::BuiltIn | Group::Unknown => (5, OBSERVED_DECLARED_ONLY, false),
                    };
                    let seen = Observation {
                        observed,
                        provider: provider.root.clone(),
                        bypass,
                        provider_is_subject: !base_listed,
                    };
                    match out.get(&consumer.module) {
                        Some((have, _)) if *have <= rank => {}
                        _ => {
                            out.insert(consumer.module.clone(), (rank, seen));
                        }
                    }
                }
            }
        }
        out.into_iter()
            .map(|(module, (_, seen))| (module, seen))
            .collect()
    }

    /// Notes naming what the scan leaves open, one per distinct sentence.
    fn limits(&self, module: &str) -> BTreeSet<String> {
        self.by_module
            .get(module)
            .into_iter()
            .flatten()
            .flat_map(|document| document.coverage.iter())
            .filter(|coverage| !coverage.not_determined.is_empty())
            .map(|coverage| {
                format!(
                    "bindings for {module}: not determined: {}",
                    coverage.not_determined
                )
            })
            .collect()
    }

    /// Set `observed`, `action`, and `action_reason` on every row whose
    /// changed module has a bindings document, and list the consumers the
    /// closure does not name.
    ///
    /// A row names its changed easyconfigs in `changed`, joined with `, `
    /// when several share a review row. Each filename maps to a module
    /// through the `changed` rows of the same closure. Module names compare
    /// exactly, the way `--installed` lines do.
    pub fn apply(&self, rows: &mut [RebuildRow]) -> Applied {
        let mut applied = Applied::default();
        let module_of: BTreeMap<String, String> = rows
            .iter()
            .filter(|row| row.edge_kind == "changed")
            .map(|row| (row.dependent_easyconfig.clone(), row.dependent.clone()))
            .collect();
        let mut seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut observations: BTreeMap<String, BTreeMap<String, Observation>> = BTreeMap::new();
        let mut unbound: BTreeSet<String> = BTreeSet::new();
        for row in rows.iter_mut() {
            let mut modules: Vec<&String> = row
                .changed
                .split(", ")
                .filter_map(|file| module_of.get(file))
                .collect();
            modules.sort();
            modules.dedup();
            let matched: Vec<String> = modules
                .iter()
                .filter(|module| self.by_module.contains_key(module.as_str()))
                .map(|module| module.to_string())
                .collect();
            if matched.is_empty() {
                unbound.extend(modules.into_iter().cloned());
                continue;
            }
            if row.edge_kind == "changed" {
                for module in &matched {
                    seen.entry(module.clone()).or_default();
                }
                if matched.contains(&row.dependent) {
                    row.action = Some(ACTION_REBUILD.to_string());
                    row.action_reason = Some(
                        "the patched easyconfig itself; the forwarder or the base copy it \
                         replaces carries the old bytes until it is rebuilt"
                            .to_string(),
                    );
                    applied.action_counts.add(ACTION_REBUILD);
                }
                continue;
            }
            let mut best: Option<Observation> = None;
            for module in &matched {
                let observed = observations
                    .entry(module.clone())
                    .or_insert_with(|| self.observe(module));
                seen.entry(module.clone())
                    .or_default()
                    .insert(row.dependent.clone());
                if let Some(found) = observed.get(&row.dependent) {
                    if best
                        .as_ref()
                        .is_none_or(|have| strength(found) < strength(have))
                    {
                        best = Some(found.clone());
                    }
                }
            }
            let (observed, action, reason) = match &best {
                Some(found) => decide(row, found),
                None => (
                    OBSERVED_NOT_INSTALLED,
                    ACTION_NONE,
                    "no scanned installed tree of this module binds to the library; the \
                     declared class stands"
                        .to_string(),
                ),
            };
            row.observed = Some(observed.to_string());
            row.action = Some(action.to_string());
            row.action_reason = Some(reason);
            applied.action_counts.add(action);
        }
        for module in self.by_module.keys() {
            let Some(listed) = seen.get(module) else {
                applied.notes.push(format!(
                    "bindings for {module}: no closure row has this changed module; compare \
                     the name with the module column, toolchain suffix included"
                ));
                continue;
            };
            applied.notes.extend(self.limits(module));
            let module_observed = observations
                .entry(module.clone())
                .or_insert_with(|| self.observe(module));
            for (consumer, found) in module_observed.iter() {
                if consumer == module || listed.contains(consumer) {
                    continue;
                }
                applied.observed_only.push(ObservedOnly {
                    module: module.clone(),
                    consumer: consumer.clone(),
                    observed: found.observed.to_string(),
                    provider: found.provider.clone(),
                });
            }
        }
        for module in unbound {
            if !self.by_module.contains_key(&module) {
                applied.notes.push(format!(
                    "no bindings file for {module}; its rows keep the declared class only"
                ));
            }
        }
        applied
            .observed_only
            .sort_by(|a, b| (&a.module, &a.consumer).cmp(&(&b.module, &b.consumer)));
        applied.notes.sort();
        applied.notes.dedup();
        applied
    }
}

fn strength(found: &Observation) -> u8 {
    match found.observed {
        OBSERVED_BOUND_TO_BASE => 0,
        OBSERVED_THROUGH_FORWARDER => 1,
        OBSERVED_BOUND_TO_LOCAL => 2,
        OBSERVED_FOLLOWS_NAME => 3,
        _ => 4,
    }
}

/// The action for one row that has evidence, in rule order.
fn decide(row: &RebuildRow, found: &Observation) -> (&'static str, &'static str, String) {
    match found.observed {
        OBSERVED_BOUND_TO_BASE => {
            let reason = if found.bypass {
                "recorded the base path directly and bypasses the forwarder; a link switch \
                 does not reach it, so it keeps the old bytes until it is rebuilt"
            } else {
                "bound by path to the base copy; a link switch does not reach it, so it \
                 keeps the old bytes until it is rebuilt"
            };
            (OBSERVED_BOUND_TO_BASE, ACTION_REBUILD, reason.to_string())
        }
        OBSERVED_THROUGH_FORWARDER => {
            if row.class == CLASS_MUST_REBUILD && row.edge_kind != "runtime" {
                (
                    OBSERVED_THROUGH_FORWARDER,
                    ACTION_REVIEW,
                    format!(
                        "loads the library through the forwarder, but a switch does not serve \
                         this relation: {}",
                        row.reason
                    ),
                )
            } else {
                (
                    OBSERVED_THROUGH_FORWARDER,
                    ACTION_SWITCH,
                    "loads the library through the forwarder; retargeting the link reaches it \
                     without a rebuild"
                        .to_string(),
                )
            }
        }
        OBSERVED_BOUND_TO_LOCAL => {
            if found.provider_is_subject {
                (
                    OBSERVED_BOUND_TO_LOCAL,
                    ACTION_REBUILD,
                    "bound by path to the local copy that changed; only a rebuild rebinds it"
                        .to_string(),
                )
            } else {
                (
                    OBSERVED_BOUND_TO_LOCAL,
                    ACTION_NONE,
                    "bound by path to a local copy, not to the base copy that changed".to_string(),
                )
            }
        }
        OBSERVED_FOLLOWS_NAME => (
            OBSERVED_FOLLOWS_NAME,
            ACTION_RELOAD,
            "follows the module name only; it picks up the active provider when its module \
             loads"
                .to_string(),
        ),
        _ => (
            OBSERVED_DECLARED_ONLY,
            ACTION_REVIEW,
            "declared, no path evidence in the installed files: static link, header use, or \
             build-time only"
                .to_string(),
        ),
    }
}

fn load_document(path: &Path) -> Result<ConsumersDocument, BindingsError> {
    let name = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|error| BindingsError::Read {
        path: name.clone(),
        message: error.to_string(),
    })?;
    parse_document(&name, &text)
}

/// Markdown table of the consumers the closure does not name.
pub fn render_observed_only(items: &[ObservedOnly]) -> String {
    let mut out = String::from("## Bound in the installed files, not declared\n\n");
    if items.is_empty() {
        out.push_str("No installed tree binds to a changed module without declaring it.\n\n");
        return out;
    }
    out.push_str(
        "These trees bind to the module in the installed files and no easyconfig in the \
         closure declares the dependency.\n\n",
    );
    out.push_str("| Module | Consumer | Observed | Provider |\n|---|---|---|---|\n");
    for item in items {
        out.push_str(&format!(
            "| `{}` | `{}` | {} | `{}` |\n",
            item.module, item.consumer, item.observed, item.provider
        ));
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORWARDER: &str = include_str!("../tests/fixtures/bindings/consumers-forwarder.json");
    const LOCAL: &str = include_str!("../tests/fixtures/bindings/consumers-local.json");

    const LIB: &str = "libfoo/2.1-GCCcore-15.2.0";

    fn row(dependent: &str, edge: &str, class: &str) -> RebuildRow {
        RebuildRow {
            changed: "libfoo-2.1-GCCcore-15.2.0.eb".into(),
            dependent: dependent.into(),
            dependent_easyconfig: format!("{}.eb", dependent.replace('/', "-")),
            edge_kind: edge.into(),
            class: class.into(),
            reason: "declared reason".into(),
            eb_version: None,
            observed: None,
            action: None,
            action_reason: None,
        }
    }

    fn changed_row() -> RebuildRow {
        let mut row = row(LIB, "changed", CLASS_MUST_REBUILD);
        row.dependent_easyconfig = "libfoo-2.1-GCCcore-15.2.0.eb".into();
        row.reason = "patched easyconfig".into();
        row
    }

    fn bindings(text: &str) -> Bindings {
        Bindings::from_documents(vec![parse_document("fixture.json", text).expect("parse")])
    }

    fn joined(text: &str, rows: &mut Vec<RebuildRow>) -> Applied {
        rows.insert(0, changed_row());
        bindings(text).apply(rows)
    }

    fn get<'a>(rows: &'a [RebuildRow], dependent: &str) -> &'a RebuildRow {
        rows.iter()
            .find(|row| row.dependent == dependent)
            .expect("row")
    }

    /// Output of `eb-local consumers GSL/2.8-GCC-15.2.0 --json` from eb-local
    /// 3.10.0, with the prefix path replaced.
    const RELEASED: &str =
        include_str!("../tests/fixtures/bindings/consumers-gsl-eb-local-3.10.0.json");

    #[test]
    fn a_document_written_by_eb_local_joins_a_closure() {
        let gsl = "GSL/2.8-GCC-15.2.0";
        let mut changed = row(gsl, "changed", CLASS_MUST_REBUILD);
        changed.dependent_easyconfig = "GSL-2.8-GCC-15.2.0.eb".into();
        let mut rows = vec![changed];
        for dependent in [
            "fwdhello/1.0-GCC-15.2.0",
            "fwdleak/1.0-GCC-15.2.0",
            "absent/1.0-GCC-15.2.0",
        ] {
            let mut next = row(dependent, "runtime", "no-rebuild");
            next.changed = "GSL-2.8-GCC-15.2.0.eb".into();
            rows.push(next);
        }
        let applied = bindings(RELEASED).apply(&mut rows);
        let through = get(&rows, "fwdhello/1.0-GCC-15.2.0");
        assert_eq!(through.observed.as_deref(), Some("through-forwarder"));
        assert_eq!(through.action.as_deref(), Some("switch"));
        let bypass = get(&rows, "fwdleak/1.0-GCC-15.2.0");
        assert_eq!(bypass.observed.as_deref(), Some("bound-to-base"));
        assert_eq!(bypass.action.as_deref(), Some("rebuild"));
        let absent = get(&rows, "absent/1.0-GCC-15.2.0");
        assert_eq!(absent.observed.as_deref(), Some("not-installed"));
        let unseen: Vec<&str> = applied
            .observed_only
            .iter()
            .map(|entry| entry.consumer.as_str())
            .collect();
        assert_eq!(
            unseen,
            [
                "fwdauto/1.0-GCC-15.2.0",
                "fwdfilt/1.0-GCC-15.2.0",
                "fwdnone/1.0-GCC-15.2.0"
            ]
        );
    }

    #[test]
    fn the_forwarder_fixture_parses_with_its_real_shape() {
        let document = parse_document("fixture.json", FORWARDER).expect("parse");
        assert_eq!(document.module, LIB);
        assert_eq!(document.schema_version, Some(1));
        assert_eq!(document.providers.len(), 2);
        let link = &document.providers[1];
        assert_eq!(
            link.forwarder.as_ref().expect("forwarder").target_kind,
            "base"
        );
        assert_eq!(link.consumers[0].group, Group::Path);
        assert_eq!(document.coverage.len(), 1);
    }

    #[test]
    fn an_unknown_field_is_tolerated() {
        let text = FORWARDER.replacen('{', "{\"added_later\": [1, 2],", 1);
        assert!(parse_document("fixture.json", &text).is_ok());
    }

    #[test]
    fn a_file_that_is_not_the_document_names_itself_and_what_was_expected() {
        for text in [
            "[]",
            "{\"module\": \"x/1\"}",
            "not json",
            "{\"kind\": \"providers\", \"module\": \"x/1\", \"providers\": []}",
        ] {
            let error = parse_document("/tmp/bad.json", text)
                .unwrap_err()
                .to_string();
            assert!(
                error.starts_with("/tmp/bad.json: expected the JSON of `eb-local consumers"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_schema_version_other_than_one_is_refused() {
        let text = FORWARDER.replace("\"schema_version\": 1", "\"schema_version\": 2");
        let error = parse_document("/tmp/new.json", &text).unwrap_err();
        assert_eq!(
            error,
            BindingsError::Version {
                path: "/tmp/new.json".into(),
                found: 2,
                expected: 1
            }
        );
        assert!(error.to_string().contains("/tmp/new.json"));
    }

    #[test]
    fn a_document_without_a_schema_version_is_accepted() {
        let text = FORWARDER.replace("\"schema_version\": 1,", "");
        assert!(parse_document("fixture.json", &text).is_ok());
    }

    #[test]
    fn a_missing_file_names_the_path() {
        let error = Bindings::load(&["/nonexistent/consumers.json".into()]).unwrap_err();
        assert!(error
            .to_string()
            .starts_with("/nonexistent/consumers.json: not readable"));
    }

    fn observed(rows: &[RebuildRow], dependent: &str) -> (String, String) {
        let row = get(rows, dependent);
        (
            row.observed.clone().unwrap_or_default(),
            row.action.clone().unwrap_or_default(),
        )
    }

    #[test]
    fn a_bypass_is_bound_to_base_and_rebuilt_even_when_a_forwarder_also_lists_it() {
        let mut rows = vec![row("basefirst/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        joined(FORWARDER, &mut rows);
        assert_eq!(
            observed(&rows, "basefirst/1.0-GCCcore-15.2.0"),
            ("bound-to-base".into(), "rebuild".into())
        );
        assert_eq!(
            get(&rows, "basefirst/1.0-GCCcore-15.2.0").class,
            "no-rebuild"
        );
        assert_eq!(
            get(&rows, "basefirst/1.0-GCCcore-15.2.0").reason,
            "declared reason"
        );
    }

    #[test]
    fn a_path_into_a_forwarder_is_a_switch_and_beats_the_base_path_listing() {
        let mut rows = vec![
            row("demo/1.0-GCCcore-15.2.0", "runtime", "no-rebuild"),
            row("localfirst/1.0-GCCcore-15.2.0", "runtime", "no-rebuild"),
        ];
        joined(FORWARDER, &mut rows);
        assert_eq!(
            observed(&rows, "demo/1.0-GCCcore-15.2.0"),
            ("through-forwarder".into(), "switch".into())
        );
        assert_eq!(
            observed(&rows, "localfirst/1.0-GCCcore-15.2.0"),
            ("through-forwarder".into(), "switch".into())
        );
    }

    #[test]
    fn a_review_row_through_a_forwarder_is_still_a_switch() {
        let mut rows = vec![row("demo/1.0-GCCcore-15.2.0", "builddependency", "review")];
        joined(FORWARDER, &mut rows);
        assert_eq!(
            get(&rows, "demo/1.0-GCCcore-15.2.0").action.as_deref(),
            Some("switch")
        );
    }

    #[test]
    fn a_must_rebuild_that_is_not_a_runtime_edge_is_review_with_its_reason() {
        let mut rows = vec![row(
            "demo/1.0-GCCcore-15.2.0",
            "builddependency",
            "must-rebuild",
        )];
        rows[0].reason = "defines an export of the patched library".into();
        joined(FORWARDER, &mut rows);
        let found = get(&rows, "demo/1.0-GCCcore-15.2.0");
        assert_eq!(found.observed.as_deref(), Some("through-forwarder"));
        assert_eq!(found.action.as_deref(), Some("review"));
        assert!(found
            .action_reason
            .as_deref()
            .unwrap()
            .ends_with("defines an export of the patched library"));
        assert_eq!(found.class, "must-rebuild");
    }

    #[test]
    fn a_must_rebuild_extension_through_a_forwarder_is_review() {
        let mut rows = vec![row("demo/1.0-GCCcore-15.2.0", "extension", "must-rebuild")];
        joined(FORWARDER, &mut rows);
        assert_eq!(
            get(&rows, "demo/1.0-GCCcore-15.2.0").action.as_deref(),
            Some("review")
        );
    }

    #[test]
    fn a_path_into_the_base_copy_without_a_forwarder_is_bound_to_base() {
        let mut rows = vec![row("basepath/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        joined(LOCAL, &mut rows);
        assert_eq!(
            observed(&rows, "basepath/1.0-GCCcore-15.2.0"),
            ("bound-to-base".into(), "rebuild".into())
        );
    }

    #[test]
    fn a_local_copy_that_is_not_the_changed_one_needs_nothing() {
        let mut rows = vec![row("localpath/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        joined(LOCAL, &mut rows);
        assert_eq!(
            observed(&rows, "localpath/1.0-GCCcore-15.2.0"),
            ("bound-to-local".into(), "none".into())
        );
    }

    #[test]
    fn a_local_copy_is_rebuilt_when_the_document_lists_no_base_provider() {
        let text = LOCAL.replace("\"layer\": \"base\"", "\"layer\": \"site\"");
        let mut rows = vec![row("localpath/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        joined(&text, &mut rows);
        assert_eq!(
            observed(&rows, "localpath/1.0-GCCcore-15.2.0"),
            ("bound-to-local".into(), "rebuild".into())
        );
    }

    #[test]
    fn a_consumer_that_follows_the_name_is_reloaded() {
        let mut rows = vec![row("viewer/1.3-GCCcore-15.2.0", "runtime", "no-rebuild")];
        joined(FORWARDER, &mut rows);
        assert_eq!(
            observed(&rows, "viewer/1.3-GCCcore-15.2.0"),
            ("follows-name".into(), "reload".into())
        );
    }

    #[test]
    fn a_declared_only_consumer_is_review() {
        let mut rows = vec![row(
            "packer/0.9-GCCcore-15.2.0",
            "builddependency",
            "review",
        )];
        joined(FORWARDER, &mut rows);
        let found = get(&rows, "packer/0.9-GCCcore-15.2.0");
        assert_eq!(found.observed.as_deref(), Some("declared-only"));
        assert_eq!(found.action.as_deref(), Some("review"));
        assert!(found
            .action_reason
            .as_deref()
            .unwrap()
            .starts_with("declared, no path evidence in the installed files"));
    }

    #[test]
    fn a_consumer_no_scan_found_keeps_its_class_and_gets_none() {
        let mut rows = vec![row("ghost/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        joined(FORWARDER, &mut rows);
        assert_eq!(
            observed(&rows, "ghost/1.0-GCCcore-15.2.0"),
            ("not-installed".into(), "none".into())
        );
        assert_eq!(get(&rows, "ghost/1.0-GCCcore-15.2.0").class, "no-rebuild");
    }

    #[test]
    fn the_changed_row_is_rebuilt_and_has_no_observation() {
        let mut rows = Vec::new();
        joined(FORWARDER, &mut rows);
        let found = get(&rows, LIB);
        assert_eq!(found.observed, None);
        assert_eq!(found.action.as_deref(), Some("rebuild"));
    }

    #[test]
    fn consumers_the_closure_does_not_name_are_listed_with_their_provider() {
        let mut rows = vec![row("demo/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        let applied = joined(FORWARDER, &mut rows);
        let names: Vec<&str> = applied
            .observed_only
            .iter()
            .map(|item| item.consumer.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "basefirst/1.0-GCCcore-15.2.0",
                "localfirst/1.0-GCCcore-15.2.0",
                "packer/0.9-GCCcore-15.2.0",
                "plotter/2.0-GCCcore-15.2.0",
                "scratch/0.1-GCCcore-15.2.0",
                "viewer/1.3-GCCcore-15.2.0",
            ]
        );
        let undeclared = applied
            .observed_only
            .iter()
            .find(|item| item.consumer == "scratch/0.1-GCCcore-15.2.0")
            .unwrap();
        assert_eq!(undeclared.observed, "bound-to-base");
        assert_eq!(
            undeclared.provider,
            "/opt/base/software/libfoo/2.1-GCCcore-15.2.0"
        );
        assert_eq!(undeclared.module, LIB);
    }

    #[test]
    fn counts_follow_the_actions() {
        let mut rows = vec![
            row("demo/1.0-GCCcore-15.2.0", "runtime", "no-rebuild"),
            row("plotter/2.0-GCCcore-15.2.0", "runtime", "no-rebuild"),
            row("viewer/1.3-GCCcore-15.2.0", "runtime", "no-rebuild"),
            row("packer/0.9-GCCcore-15.2.0", "builddependency", "review"),
            row("ghost/1.0-GCCcore-15.2.0", "runtime", "no-rebuild"),
        ];
        let applied = joined(FORWARDER, &mut rows);
        assert_eq!(
            applied.action_counts,
            ActionCounts {
                switch: 1,
                rebuild: 2,
                reload: 1,
                review: 1,
                none: 1
            }
        );
    }

    #[test]
    fn the_scan_limit_is_a_note() {
        let mut rows = vec![row("demo/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        let applied = joined(FORWARDER, &mut rows);
        assert!(
            applied
                .notes
                .iter()
                .any(|note| note.contains("plugin of another program")),
            "{:?}",
            applied.notes
        );
    }

    #[test]
    fn a_document_for_another_module_marks_nothing_and_says_so() {
        let mut rows = vec![row("demo/1.0-GCCcore-15.2.0", "runtime", "no-rebuild")];
        let text = FORWARDER.replace(LIB, "other/9.9");
        let applied = joined(&text, &mut rows);
        assert!(rows
            .iter()
            .all(|row| row.action.is_none() && row.observed.is_none()));
        assert!(applied
            .notes
            .iter()
            .any(|note| note.contains("no closure row has this changed module")));
        assert!(applied
            .notes
            .iter()
            .any(|note| note.contains("no bindings file for libfoo/2.1")));
        assert_eq!(applied.action_counts, ActionCounts::default());
    }

    #[test]
    fn a_collapsed_review_row_matches_through_any_of_its_changed_files() {
        let mut rows = vec![row(
            "packer/0.9-GCCcore-15.2.0",
            "builddependency",
            "review",
        )];
        rows[0].changed = "other-1.0.eb, libfoo-2.1-GCCcore-15.2.0.eb".into();
        joined(FORWARDER, &mut rows);
        assert_eq!(
            get(&rows, "packer/0.9-GCCcore-15.2.0").action.as_deref(),
            Some("review")
        );
        assert_eq!(
            get(&rows, "packer/0.9-GCCcore-15.2.0").observed.as_deref(),
            Some("declared-only")
        );
    }

    #[test]
    fn markdown_lists_the_undeclared_consumers_under_the_named_heading() {
        let text = render_observed_only(&[ObservedOnly {
            module: LIB.into(),
            consumer: "scratch/0.1-GCCcore-15.2.0".into(),
            observed: "bound-to-base".into(),
            provider: "/opt/base/software/libfoo/2.1-GCCcore-15.2.0".into(),
        }]);
        assert!(text.starts_with("## Bound in the installed files, not declared\n"));
        assert!(text.contains(
            "| `libfoo/2.1-GCCcore-15.2.0` | `scratch/0.1-GCCcore-15.2.0` | bound-to-base |"
        ));
    }
}
