//! What provided a module at a time, read from a ledger.
//!
//! [`provider`] reads a log through [`ledger::read_log`], keeps the records
//! of one module on one target up to a time, and walks them in log order.
//! The result is the chain of records that decide where the module is, and
//! the provider the chain ends in.
//!
//! * A record with stage `started` decides nothing. It is `open` until a
//!   later record of the same action, the same `corrects` and the same
//!   `build.run_id` finishes or aborts it.
//! * An `aborted` record decides nothing.
//! * A `correction` or an `unforward` that is stageless or `finished` voids
//!   the earlier record it names in `corrects`. Walking from the newest
//!   record settles a correction of a correction.
//! * The provider is the newest record that is left: an installation at its
//!   `location`, a retirement, a removal, a move, or a forward whose
//!   `location` leads to `build.new_target`. A finished `unforward` puts the
//!   `location` back to what `build.old_kind` and `build.old_target` say.

use crate::ledger::{self, Entry};
use anyhow::{Context, Result};
use chrono::{DateTime, FixedOffset};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

/// The actions that decide where a module is.
pub const CHAIN_ACTIONS: &[&str] = &[
    "install",
    "rebuild-inplace",
    "rebuild-bump",
    "retire",
    "unretire",
    "move",
    "remove",
    "forward",
    "unforward",
    "correction",
];

/// What `ledger show --provider` needs.
#[derive(Debug, Clone)]
pub struct ProviderRequest {
    /// The JSON Lines log.
    pub log: PathBuf,
    /// The full module name (`PETSc/3.25.0-foss-2026.1`).
    pub module: String,
    /// The CPU target. Needed when the module has records on several.
    pub target: Option<String>,
    /// The time to answer for, RFC 3339. Every record when absent.
    pub at: Option<String>,
    /// Print the report as JSON instead of a table.
    pub json: bool,
}

/// One record of the chain.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    /// Leaf number.
    pub index: usize,
    /// The record `id`.
    pub id: String,
    /// The record `ts`.
    pub ts: String,
    /// The record `action`.
    pub action: String,
    /// The record `stage`, when it has one.
    pub stage: Option<String>,
    /// `effective`, `corrected`, `open`, `started` or `aborted`.
    pub status: &'static str,
    /// The record `location`.
    pub location: String,
    /// `build.old_target` of a `forward` or `unforward`.
    pub old_target: Option<String>,
    /// `build.new_target` of a `forward` or `unforward`.
    pub new_target: Option<String>,
    /// The record `corrects`, when it has one.
    pub corrects: Option<String>,
    /// Leaf numbers of the records that voided this one.
    pub corrected_by: Vec<usize>,
}

/// Where a module is after the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provider {
    /// `installed`, `forwarded`, `moved`, `retired`, `removed` or `absent`.
    pub state: &'static str,
    /// The stable path: the `location` of the deciding record.
    pub location: String,
    /// What a forwarded `location` leads to.
    pub leads_to: Option<String>,
    /// `build.end_condition` of the forward that made `location` lead there.
    pub end_condition: Option<String>,
    /// Leaf number of the deciding record.
    pub index: usize,
    /// The `id` of the deciding record.
    pub id: String,
    /// The `action` of the deciding record.
    pub action: String,
    /// The `ts` of the deciding record.
    pub ts: String,
}

/// What `ledger show --provider` found.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderReport {
    /// The module asked for.
    pub module: String,
    /// The CPU target the chain is for, when the module has a record.
    pub target: Option<String>,
    /// The time asked for.
    pub at: Option<String>,
    /// The records that decide where the module is, oldest first.
    pub chain: Vec<Step>,
    /// Leaf numbers of `started` records nothing finished or aborted.
    pub open: Vec<usize>,
    /// Where the module is, or nothing when no record decides it.
    pub provider: Option<Provider>,
    /// What the command prints.
    #[serde(skip)]
    pub stdout: String,
}

fn text<'a>(entry: &'a Entry, field: &str) -> Option<&'a str> {
    entry.record.get(field).and_then(Value::as_str)
}

fn build_text<'a>(entry: &'a Entry, field: &str) -> Option<&'a str> {
    entry
        .record
        .get("build")
        .and_then(|build| build.get(field))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

/// The operation a staged record belongs to.
fn operation(entry: &Entry) -> (Option<&str>, Option<&str>, Option<&str>) {
    (
        text(entry, "action"),
        text(entry, "corrects"),
        build_text(entry, "run_id"),
    )
}

fn parse_time(value: &str, what: &str) -> Result<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(value).with_context(|| format!("{what} {value:?} is not RFC 3339"))
}

/// The chain of `entries`, which are the records of one module on one
/// target up to the time asked for, and the provider it ends in.
fn walk(entries: &[&Entry]) -> (Vec<Step>, Vec<usize>, Option<Provider>) {
    let by_id = entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.index))
        .collect::<HashMap<_, _>>();
    let mut closed = HashSet::new();
    for (at, entry) in entries.iter().enumerate() {
        if text(entry, "stage") != Some("started") {
            continue;
        }
        let ends = entries[at + 1..].iter().any(|later| {
            matches!(text(later, "stage"), Some("finished" | "aborted"))
                && operation(later) == operation(entry)
        });
        if ends {
            closed.insert(entry.index);
        }
    }
    let mut voided = HashSet::new();
    let mut corrected_by: HashMap<usize, Vec<usize>> = HashMap::new();
    for entry in entries.iter().rev() {
        if !matches!(text(entry, "action"), Some("correction" | "unforward")) {
            continue;
        }
        let Some(&named) = text(entry, "corrects").and_then(|id| by_id.get(id)) else {
            continue;
        };
        let applied = matches!(text(entry, "stage"), None | Some("finished"));
        if named >= entry.index || !applied || voided.contains(&entry.index) {
            continue;
        }
        voided.insert(named);
        corrected_by.entry(named).or_default().push(entry.index);
    }
    let mut chain = Vec::new();
    let mut open = Vec::new();
    let mut provider: Option<Provider> = None;
    for entry in entries {
        let action = text(entry, "action").unwrap_or_default();
        let status = match text(entry, "stage") {
            Some("aborted") => "aborted",
            Some("started") if closed.contains(&entry.index) => "started",
            Some("started") => "open",
            _ if voided.contains(&entry.index) => "corrected",
            _ => "effective",
        };
        if status == "open" {
            open.push(entry.index);
        }
        let location = text(entry, "location").unwrap_or_default().to_string();
        // A rebuild of a forwarded module switches the link as a forward
        // does, and its record names the tree the link leads to.
        let takes_over = matches!(action, "rebuild-inplace" | "rebuild-bump")
            && build_text(entry, "new_target").is_some();
        let forwards = matches!(action, "forward" | "unforward") || takes_over;
        let mut by = corrected_by.remove(&entry.index).unwrap_or_default();
        by.sort_unstable();
        chain.push(Step {
            index: entry.index,
            id: entry.id.clone(),
            ts: text(entry, "ts").unwrap_or_default().to_string(),
            action: action.to_string(),
            stage: text(entry, "stage").map(str::to_string),
            status,
            location: location.clone(),
            old_target: build_text(entry, "old_target")
                .filter(|_| forwards)
                .map(str::to_string),
            new_target: build_text(entry, "new_target")
                .filter(|_| forwards)
                .map(str::to_string),
            corrects: text(entry, "corrects").map(str::to_string),
            corrected_by: by,
        });
        if status != "effective" {
            continue;
        }
        let (state, leads_to, end_condition) = match action {
            "rebuild-inplace" | "rebuild-bump" if takes_over => (
                "forwarded",
                build_text(entry, "new_target").map(str::to_string),
                build_text(entry, "end_condition").map(str::to_string),
            ),
            "install" | "rebuild-inplace" | "rebuild-bump" | "unretire" => {
                ("installed", None, None)
            }
            "move" => ("moved", None, None),
            "retire" => ("retired", None, None),
            "remove" => ("removed", None, None),
            "forward" => (
                "forwarded",
                build_text(entry, "new_target").map(str::to_string),
                build_text(entry, "end_condition").map(str::to_string),
            ),
            "unforward" => {
                let old_kind = build_text(entry, "old_kind");
                match build_text(entry, "old_target") {
                    Some(old) if old_kind != Some("directory") => {
                        // The link is back on what an earlier forward made
                        // it lead to; that forward's end condition holds.
                        let earlier = provider
                            .as_ref()
                            .filter(|before| before.leads_to.as_deref() == Some(old))
                            .and_then(|before| before.end_condition.clone());
                        ("forwarded", Some(old.to_string()), earlier)
                    }
                    _ if old_kind == Some("directory") => ("installed", None, None),
                    _ => ("absent", None, None),
                }
            }
            _ => continue,
        };
        provider = Some(Provider {
            state,
            location,
            leads_to,
            end_condition,
            index: entry.index,
            id: entry.id.clone(),
            action: action.to_string(),
            ts: text(entry, "ts").unwrap_or_default().to_string(),
        });
    }
    (chain, open, provider)
}

fn render(report: &ProviderReport) -> String {
    let mut out = String::from("index\tts\taction\tstage\tstatus\tlocation\tleads to\n");
    for step in &report.chain {
        let leads_to = match step.action.as_str() {
            "unforward" => step.old_target.as_deref(),
            // A forward, or a rebuild that took a forwarder over.
            _ => step.new_target.as_deref(),
        };
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            step.index,
            step.ts,
            step.action,
            step.stage.as_deref().unwrap_or_default(),
            step.status,
            step.location,
            leads_to.unwrap_or_default()
        );
    }
    let mut subject = report.module.clone();
    if let Some(target) = &report.target {
        let _ = write!(subject, " on {target}");
    }
    if let Some(at) = &report.at {
        let _ = write!(subject, " at {at}");
    }
    match &report.provider {
        None => {
            let _ = writeln!(out, "provider of {subject}: no record");
        }
        Some(provider) => {
            let _ = write!(
                out,
                "provider of {subject}: {} {}",
                provider.state, provider.location
            );
            if let Some(leads_to) = &provider.leads_to {
                let _ = write!(out, " -> {leads_to}");
            }
            if let Some(end) = &provider.end_condition {
                let _ = write!(out, "; end condition: {end}");
            }
            let _ = writeln!(
                out,
                "; record {} id {} ({} at {})",
                provider.index, provider.id, provider.action, provider.ts
            );
        }
    }
    for index in &report.open {
        if let Some(step) = report.chain.iter().find(|step| step.index == *index) {
            let _ = writeln!(
                out,
                "open: record {} {} started at {} and has not finished",
                step.index, step.action, step.ts
            );
        }
    }
    out
}

/// The chain of install, rebuild, retire, move, forward and correction
/// records of one module up to a time, and the provider it ends in.
///
/// A module with records on several targets needs `target`. A module the
/// log does not know has an empty chain and no provider, which is not an
/// error.
pub fn provider(request: &ProviderRequest) -> Result<ProviderReport> {
    let at = request
        .at
        .as_deref()
        .map(|at| parse_time(at, "--at"))
        .transpose()
        .map_err(crate::cli_parse::usage)?;
    let entries = ledger::read_log(&request.log)?;
    let of_module = entries
        .iter()
        .filter(|entry| entry.module() == request.module)
        .collect::<Vec<_>>();
    let targets = of_module
        .iter()
        .filter_map(|entry| text(entry, "target"))
        .collect::<BTreeSet<_>>();
    let target = match &request.target {
        Some(target) => Some(target.clone()),
        None if targets.len() > 1 => {
            return Err(crate::cli_parse::usage(format!(
                "{} has records on {}; pass --target",
                request.module,
                targets.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        None => targets.first().map(|target| (*target).to_string()),
    };
    let mut selected = Vec::new();
    for entry in of_module {
        if text(entry, "target") != target.as_deref()
            || !CHAIN_ACTIONS.contains(&text(entry, "action").unwrap_or_default())
        {
            continue;
        }
        if let Some(at) = &at {
            let ts = text(entry, "ts").unwrap_or_default();
            if parse_time(ts, "ledger ts")? > *at {
                continue;
            }
        }
        selected.push(entry);
    }
    let (chain, open, provider) = walk(&selected);
    let mut report = ProviderReport {
        module: request.module.clone(),
        target,
        at: request.at.clone(),
        chain,
        open,
        provider,
        stdout: String::new(),
    };
    report.stdout = if request.json {
        let mut text = serde_json::to_string_pretty(&report)?;
        text.push('\n');
        text
    } else {
        render(&report)
    };
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sealed(records: &[Value]) -> Vec<Entry> {
        records
            .iter()
            .enumerate()
            .map(|(index, record)| ledger::seal_record(record, index, "unused").expect("seal"))
            .collect()
    }

    fn record(action: &str, ts: &str, extra: Value) -> Value {
        let mut record = json!({
            "ts": ts,
            "actor": "site/run/1",
            "stack": "2026.06",
            "target": "x86_64/amd/zen4",
            "module": "demo/1",
            "location": "/project/mygroup/eb-overlay/software/demo/1",
            "action": action,
        });
        for (key, value) in extra.as_object().expect("object") {
            record[key] = value.clone();
        }
        record
    }

    fn walked(entries: &[Entry]) -> (Vec<Step>, Vec<usize>, Option<Provider>) {
        walk(&entries.iter().collect::<Vec<_>>())
    }

    #[test]
    fn a_started_record_is_open_and_not_the_provider() {
        let entries = sealed(&[
            record("install", "2026-11-03T10:00:00Z", json!({})),
            record(
                "rebuild-inplace",
                "2026-11-04T10:00:00Z",
                json!({"stage": "started", "location": "/project/mygroup/eb-overlay/gen2/demo/1"}),
            ),
        ]);
        let (chain, open, provider) = walked(&entries);
        assert_eq!(open, [1]);
        assert_eq!(chain[1].status, "open");
        let provider = provider.expect("provider");
        assert_eq!((provider.index, provider.state), (0, "installed"));
    }

    #[test]
    fn a_finished_correction_voids_the_record_it_names() {
        let mut records = vec![
            record("install", "2026-11-03T10:00:00Z", json!({})),
            record("retire", "2026-11-04T10:00:00Z", json!({})),
        ];
        let retired = sealed(&records)[1].id.clone();
        records.push(record(
            "correction",
            "2026-11-05T10:00:00Z",
            json!({"stage": "started", "corrects": retired.clone()}),
        ));
        let entries = sealed(&records);
        let (chain, open, provider) = walked(&entries);
        assert_eq!(open, [2]);
        assert_eq!(chain[1].status, "effective");
        assert_eq!(provider.expect("provider").state, "retired");

        records.push(record(
            "correction",
            "2026-11-05T10:05:00Z",
            json!({"stage": "finished", "corrects": retired}),
        ));
        let entries = sealed(&records);
        let (chain, open, provider) = walked(&entries);
        assert!(open.is_empty());
        assert_eq!(chain[1].status, "corrected");
        assert_eq!(chain[1].corrected_by, [3]);
        assert_eq!(chain[2].status, "started");
        let provider = provider.expect("provider");
        assert_eq!((provider.index, provider.state), (0, "installed"));
    }

    #[test]
    fn an_aborted_forward_leaves_the_provider() {
        let build = json!({
            "run_id": "r1",
            "old_kind": "missing",
            "old_target": null,
            "new_target": "/base/software/demo/1",
        });
        let entries = sealed(&[
            record(
                "forward",
                "2026-11-03T10:00:00Z",
                json!({"stage": "started", "build": build}),
            ),
            record(
                "forward",
                "2026-11-03T10:01:00Z",
                json!({"stage": "aborted", "build": build}),
            ),
        ]);
        let (chain, open, provider) = walked(&entries);
        assert!(open.is_empty());
        assert_eq!((chain[0].status, chain[1].status), ("started", "aborted"));
        assert_eq!(provider, None);
    }
}
