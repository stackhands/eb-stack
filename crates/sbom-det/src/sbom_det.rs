//! Deterministic CycloneDX 1.5 documents on top of `cyclonedx-bom`.
//!
//! The models, hashes, purls and the JSON 1.5 writer come from `cyclonedx-bom`.
//! This module controls what is allowed to vary: a timestamp is written only
//! when the caller supplies an RFC 3339 date-time (or a form that normalises
//! to one with `Z` or a colon offset), `serialNumber` is a UUIDv5 over the
//! canonical document with the serial omitted, and [`Document::build`] orders
//! components, dependencies, formulation tasks, and properties before sealing.
//! Identical inputs always yield byte-identical CycloneDX 1.5 JSON regardless
//! of input ordering or wall-clock time.

use std::str::FromStr;

use cyclonedx_bom::external_models::date_time::DateTime;
use cyclonedx_bom::external_models::normalized_string::NormalizedString;
use cyclonedx_bom::external_models::uri::{Purl, Uri};
use cyclonedx_bom::models::bom::BomReference;
use cyclonedx_bom::models::component::{Classification, Component, Components};
use cyclonedx_bom::models::dependency::{Dependencies, Dependency};
use cyclonedx_bom::models::external_reference::{
    ExternalReference, ExternalReferenceType, ExternalReferences, Uri as ExternalUri,
};
use cyclonedx_bom::models::formulation::workflow::input::{Input, RequiredInputField};
use cyclonedx_bom::models::formulation::workflow::output::{
    Output, RequiredOutputField, Type as OutputType,
};
use cyclonedx_bom::models::formulation::workflow::resource_reference::ResourceReference;
use cyclonedx_bom::models::formulation::workflow::step::{Command, Step};
use cyclonedx_bom::models::formulation::workflow::{Task, TaskType, Workflow};
use cyclonedx_bom::models::formulation::Formula;
use cyclonedx_bom::models::hash::{Hash, HashAlgorithm, HashValue, Hashes};
use cyclonedx_bom::models::lifecycle::{Lifecycle, Lifecycles, Phase};
use cyclonedx_bom::models::metadata::Metadata;
use cyclonedx_bom::models::property::{Properties, Property};
use cyclonedx_bom::models::tool::{Tool, Tools};
use cyclonedx_bom::prelude::{Bom, SpecVersion, UrnUuid};
use uuid::Uuid;

/// Library, application, or standalone file component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentKind {
    /// A library, module, or other linked unit.
    Library,
    /// An application or executable product.
    Application,
    /// An individual file component.
    File,
}

/// Where an external reference points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalKind {
    /// A download of the artifact.
    Distribution,
    /// A version-control location.
    Vcs,
    /// A website.
    Website,
}

/// One component, independent of any package ecosystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentSpec {
    /// CycloneDX component type.
    pub kind: ComponentKind,
    /// Component name.
    pub name: String,
    /// Component version.
    pub version: String,
    /// `bom-ref` for this component.
    pub bom_ref: String,
    /// Package URL. Dropped when it does not parse.
    pub purl: Option<String>,
    /// Prose description. Omitted when absent.
    pub description: Option<String>,
    /// SHA-256 digests, hex. Values that are not 64 hex digits are dropped.
    pub sha256: Vec<String>,
    /// Name/value properties, in the order to emit when not sorting.
    pub properties: Vec<(String, String)>,
    /// External references. A URL that does not parse is dropped.
    pub external_references: Vec<ExternalRef>,
}

/// One URL attached to a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRef {
    /// Reference class.
    pub kind: ExternalKind,
    /// Absolute URL.
    pub url: String,
    /// Optional comment stored verbatim.
    pub comment: Option<String>,
}

/// A tool named in document metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolSpec {
    /// Tool vendor.
    pub vendor: String,
    /// Tool name.
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// Lifecycle phase written on the document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecyclePhase {
    /// The document describes a plan, not a finished build.
    PreBuild,
    /// The document describes a post-build or installed host inventory.
    PostBuild,
}

/// One `dependencies` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyEdge {
    /// `bom-ref` of the dependent.
    pub bom_ref: String,
    /// Dependency `bom-ref` values.
    pub depends_on: Vec<String>,
}

/// One command step inside a formulation task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormulationStep {
    /// Short name for the step.
    pub name: String,
    /// Exact verbatim commands executed in order.
    pub commands: Vec<String>,
}

/// One reproducible build or installation task in a CycloneDX formulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormulationTask {
    /// `bom-ref` of this task.
    pub bom_ref: String,
    /// Stable unique identifier (for example an input hash or component ref).
    pub uid: String,
    /// Human-readable task name.
    pub name: String,
    /// Optional description of what the task reproduces.
    pub description: Option<String>,
    /// Component `bom-ref` values consumed as inputs.
    pub input_refs: Vec<String>,
    /// Component `bom-ref` values produced as outputs.
    pub output_refs: Vec<String>,
    /// Task `bom-ref` values that must complete before this task.
    pub depends_on_tasks: Vec<String>,
    /// Ordered command steps.
    pub steps: Vec<FormulationStep>,
    /// Task-level properties.
    pub properties: Vec<(String, String)>,
}

/// CycloneDX 1.5 formulation workflow describing how components are reproduced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormulationSpec {
    /// `bom-ref` of the formula object.
    pub bom_ref: String,
    /// `bom-ref` of the workflow object.
    pub workflow_ref: String,
    /// Stable unique identifier for the workflow.
    pub uid: String,
    /// Workflow name.
    pub name: String,
    /// Workflow description.
    pub description: Option<String>,
    /// Build or rehydration tasks.
    pub tasks: Vec<FormulationTask>,
    /// Formula-level environment properties.
    pub properties: Vec<(String, String)>,
}

/// Inputs for one CycloneDX 1.5 document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    /// CycloneDX document version (the `version` integer, not the spec).
    pub version: u32,
    /// Timestamp from the caller. `None` or an invalid string omits the field.
    /// The wall clock is never read.
    pub timestamp: Option<String>,
    /// Tools that produced the document.
    pub tools: Vec<ToolSpec>,
    /// The component this document is about.
    pub metadata_component: ComponentSpec,
    /// Document-level properties.
    pub metadata_properties: Vec<(String, String)>,
    /// Lifecycle phase, when known.
    pub lifecycle: Option<LifecyclePhase>,
    /// Components other than the metadata component.
    pub components: Vec<ComponentSpec>,
    /// Dependency edges.
    pub dependencies: Vec<DependencyEdge>,
    /// Optional CycloneDX 1.5 build/rehydration formulation workflow.
    pub formulation: Option<FormulationSpec>,
}

impl Document {
    /// Build a document in the caller's order, with no serial number.
    pub fn assemble(&self) -> Bom {
        let tools = if self.tools.is_empty() {
            None
        } else {
            Some(Tools::List(
                self.tools
                    .iter()
                    .map(|tool| Tool::new(&tool.vendor, &tool.name, &tool.version))
                    .collect(),
            ))
        };
        let lifecycles = self
            .lifecycle
            .map(|phase| Lifecycles(vec![Lifecycle::Phase(phase.into())]));
        let metadata = Metadata {
            timestamp: self.timestamp.as_deref().and_then(rfc3339_timestamp),
            tools,
            component: Some(component(&self.metadata_component)),
            properties: properties_of(&self.metadata_properties),
            lifecycles,
            ..Default::default()
        };

        Bom {
            version: self.version,
            serial_number: None,
            metadata: Some(metadata),
            components: Some(Components(
                keep_emitted(&self.components)
                    .iter()
                    .map(component)
                    .collect(),
            )),
            services: None,
            external_references: None,
            dependencies: Some(Dependencies(
                dependency_edges(&self.dependencies)
                    .into_iter()
                    .map(|edge| Dependency {
                        dependency_ref: edge.bom_ref,
                        dependencies: edge.depends_on,
                        provides: Vec::new(),
                    })
                    .collect(),
            )),
            compositions: None,
            properties: None,
            vulnerabilities: None,
            signature: None,
            annotations: None,
            formulation: self.formulation.as_ref().map(|spec| vec![formula(spec)]),
            definitions: None,
            declarations: None,
            citations: None,
            spec_version: SpecVersion::V1_5,
        }
    }

    /// Sort components, dependencies, formulation tasks, and properties, then
    /// assemble and seal.
    ///
    /// Identical inputs always produce identical bytes regardless of wall clock
    /// or caller ordering.
    pub fn build(&self) -> Bom {
        let mut ordered = self.clone();
        ordered.order();
        let mut bom = ordered.assemble();
        seal(&mut bom);
        bom
    }

    /// JSON 1.5 bytes of [`Self::build`].
    pub fn to_bytes(&self) -> Vec<u8> {
        to_json_bytes(self.build())
    }

    fn order(&mut self) {
        normalize_emitted(&mut self.metadata_component);
        sort_pairs(&mut self.metadata_component.properties);
        self.metadata_component.sha256.sort();
        sort_external_refs(&mut self.metadata_component.external_references);
        self.tools.sort_by(|left, right| {
            (&left.vendor, &left.name, &left.version).cmp(&(
                &right.vendor,
                &right.name,
                &right.version,
            ))
        });
        sort_pairs(&mut self.metadata_properties);
        for component in &mut self.components {
            normalize_emitted(component);
            sort_pairs(&mut component.properties);
            component.sha256.sort();
            sort_external_refs(&mut component.external_references);
        }
        self.components = keep_emitted(&self.components);
        self.components.sort_by(|left, right| {
            (&left.bom_ref, &left.name, &left.version)
                .cmp(&(&right.bom_ref, &right.name, &right.version))
                .then_with(|| {
                    canonical_json(&component_value(left))
                        .cmp(&canonical_json(&component_value(right)))
                })
        });
        for edge in &mut self.dependencies {
            edge.depends_on.sort();
            edge.depends_on.dedup();
        }
        self.dependencies.sort_by(|left, right| {
            left.bom_ref.cmp(&right.bom_ref).then_with(|| {
                canonical_json(&edge_value(left)).cmp(&canonical_json(&edge_value(right)))
            })
        });
        if let Some(formulation) = &mut self.formulation {
            sort_pairs(&mut formulation.properties);
            for task in &mut formulation.tasks {
                task.input_refs.sort();
                task.input_refs.dedup();
                task.output_refs.sort();
                task.output_refs.dedup();
                task.depends_on_tasks.sort();
                task.depends_on_tasks.dedup();
                sort_pairs(&mut task.properties);
            }
            formulation.tasks.sort_by(|left, right| {
                (&left.bom_ref, &left.uid, &left.name).cmp(&(
                    &right.bom_ref,
                    &right.uid,
                    &right.name,
                ))
            });
            formulation.tasks.dedup();
        }
    }
}

fn formula(spec: &FormulationSpec) -> Formula {
    let mut tasks = Vec::with_capacity(spec.tasks.len());
    let mut task_edges = Vec::with_capacity(spec.tasks.len());

    for task_spec in &spec.tasks {
        let inputs: Vec<Input> = unique_in_order(&task_spec.input_refs)
            .into_iter()
            .map(|input_ref| Input {
                required: RequiredInputField::Resource(ResourceReference::Ref(input_ref)),
                source: None,
                target: None,
                properties: None,
            })
            .collect();
        let outputs: Vec<Output> = unique_in_order(&task_spec.output_refs)
            .into_iter()
            .map(|output_ref| Output {
                required: RequiredOutputField::Resource(ResourceReference::Ref(output_ref)),
                r#type: Some(OutputType::Artifact),
                source: None,
                target: None,
                properties: None,
            })
            .collect();
        let steps: Vec<Step> = task_spec
            .steps
            .iter()
            .map(|step_spec| Step {
                name: Some(step_spec.name.clone()),
                description: None,
                commands: if step_spec.commands.is_empty() {
                    None
                } else {
                    Some(
                        step_spec
                            .commands
                            .iter()
                            .map(|cmd| Command {
                                executed: Some(cmd.clone()),
                                properties: None,
                            })
                            .collect(),
                    )
                },
                properties: None,
            })
            .collect();

        let task = Task {
            bom_ref: BomReference::new(&task_spec.bom_ref),
            uid: task_spec.uid.clone(),
            name: Some(task_spec.name.clone()),
            description: task_spec.description.clone(),
            resource_references: None,
            task_types: vec![TaskType::Build],
            trigger: None,
            steps: if steps.is_empty() { None } else { Some(steps) },
            inputs: if inputs.is_empty() {
                None
            } else {
                Some(inputs)
            },
            outputs: if outputs.is_empty() {
                None
            } else {
                Some(outputs)
            },
            time_start: None,
            time_end: None,
            workspaces: None,
            runtime_topology: None,
            properties: properties_of(&task_spec.properties),
        };
        if !tasks.contains(&task) {
            tasks.push(task);
        }

        let edge = Dependency {
            dependency_ref: task_spec.bom_ref.clone(),
            dependencies: unique_in_order(&task_spec.depends_on_tasks),
            provides: Vec::new(),
        };
        if !task_edges.contains(&edge) {
            task_edges.push(edge);
        }
    }

    Formula {
        bom_ref: Some(BomReference::new(&spec.bom_ref)),
        components: None,
        services: None,
        workflows: Some(vec![Workflow {
            bom_ref: BomReference::new(&spec.workflow_ref),
            uid: spec.uid.clone(),
            name: Some(spec.name.clone()),
            description: spec.description.clone(),
            resource_references: None,
            tasks: if tasks.is_empty() { None } else { Some(tasks) },
            task_dependencies: if task_edges.is_empty() {
                None
            } else {
                Some(task_edges)
            },
            task_types: vec![TaskType::Build],
            trigger: None,
            steps: None,
            inputs: None,
            outputs: None,
            time_start: None,
            time_end: None,
            workspaces: None,
            runtime_topology: None,
            properties: None,
        }]),
        properties: properties_of(&spec.properties),
    }
}

/// Percent-encode one package-URL qualifier value.
///
/// Unreserved characters stay as themselves. Everything else is `%HH` with
/// an uppercase hex byte, matching the package-URL specification.
pub fn encode_purl_qualifier(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// A SHA-256 digest as CycloneDX expects it, or `None` for invalid input.
pub fn sha256_hash(value: &str) -> Option<Hash> {
    Some(Hash {
        alg: HashAlgorithm::SHA_256,
        content: HashValue(canonical_sha256(value)?),
    })
}

fn canonical_sha256(value: &str) -> Option<String> {
    let candidate = value.trim();
    if candidate.len() != 64 || !candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(candidate.to_ascii_lowercase())
}

/// Set `serialNumber` to a UUIDv5 over the canonical 1.5 JSON of `bom`
/// with the serial cleared.
pub fn seal(bom: &mut Bom) {
    bom.serial_number = None;
    let canonical = to_json_bytes(bom.clone());
    let id = Uuid::new_v5(&Uuid::NAMESPACE_URL, &canonical);
    bom.serial_number = Some(UrnUuid::from(id));
}

/// Serialize `bom` with the `cyclonedx-bom` JSON 1.5 writer and parse it back.
pub fn to_json_value(bom: Bom) -> serde_json::Value {
    let bytes = to_json_bytes(bom);
    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
}

fn to_json_bytes(bom: Bom) -> Vec<u8> {
    let mut buf = Vec::new();
    if bom.output_as_json(&mut buf, SpecVersion::V1_5).is_err() {
        buf.clear();
    }
    buf
}

fn component(spec: &ComponentSpec) -> Component {
    let mut component = Component::new(
        spec.kind.into(),
        &spec.name,
        &spec.version,
        Some(spec.bom_ref.clone()),
    );
    if let Some(purl) = spec.purl.as_deref() {
        component.purl = Purl::from_str(purl).ok();
    }
    if let Some(description) = spec.description.as_deref() {
        component.description = Some(NormalizedString::new(description));
    }
    let hashes: Vec<Hash> = spec
        .sha256
        .iter()
        .filter_map(|value| sha256_hash(value))
        .collect();
    if !hashes.is_empty() {
        component.hashes = Some(Hashes(hashes));
    }
    component.properties = properties_of(&spec.properties);
    let refs: Vec<ExternalReference> = spec
        .external_references
        .iter()
        .filter_map(|reference| {
            Uri::try_from(reference.url.clone())
                .ok()
                .map(|uri| ExternalReference {
                    external_reference_type: reference.kind.into(),
                    url: ExternalUri::Url(uri),
                    comment: reference.comment.clone(),
                    hashes: None,
                    properties: None,
                })
        })
        .collect();
    if !refs.is_empty() {
        component.external_references = Some(ExternalReferences(refs));
    }
    component
}

fn properties_of(pairs: &[(String, String)]) -> Option<Properties> {
    if pairs.is_empty() {
        None
    } else {
        Some(Properties(
            pairs
                .iter()
                .map(|(name, value)| Property::new(name, value))
                .collect(),
        ))
    }
}

fn unique_in_order(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

fn sort_pairs(pairs: &mut [(String, String)]) {
    pairs.sort_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
}

fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn component_value(spec: &ComponentSpec) -> serde_json::Value {
    serde_json::json!({
        "bom_ref": spec.bom_ref,
        "description": spec.description,
        "external_references": spec
            .external_references
            .iter()
            .map(external_ref_value)
            .collect::<Vec<_>>(),
        "kind": match spec.kind {
            ComponentKind::Library => "library",
            ComponentKind::Application => "application",
            ComponentKind::File => "file",
        },
        "name": spec.name,
        "properties": spec.properties,
        "purl": spec.purl,
        "sha256": spec.sha256,
        "version": spec.version,
    })
}

fn external_ref_value(reference: &ExternalRef) -> serde_json::Value {
    serde_json::json!({
        "comment": reference.comment,
        "kind": match reference.kind {
            ExternalKind::Distribution => "distribution",
            ExternalKind::Vcs => "vcs",
            ExternalKind::Website => "website",
        },
        "url": reference.url,
    })
}

fn edge_value(edge: &DependencyEdge) -> serde_json::Value {
    serde_json::json!({
        "bom_ref": edge.bom_ref,
        "depends_on": edge.depends_on,
    })
}

impl ExternalKind {
    fn rank(self) -> u8 {
        match self {
            Self::Distribution => 0,
            Self::Vcs => 1,
            Self::Website => 2,
        }
    }
}

impl From<ComponentKind> for Classification {
    fn from(kind: ComponentKind) -> Self {
        match kind {
            ComponentKind::Library => Self::Library,
            ComponentKind::Application => Self::Application,
            ComponentKind::File => Self::File,
        }
    }
}

impl From<ExternalKind> for ExternalReferenceType {
    fn from(kind: ExternalKind) -> Self {
        match kind {
            ExternalKind::Distribution => Self::Distribution,
            ExternalKind::Vcs => Self::Vcs,
            ExternalKind::Website => Self::Website,
        }
    }
}

impl From<LifecyclePhase> for Phase {
    fn from(phase: LifecyclePhase) -> Self {
        match phase {
            LifecyclePhase::PreBuild => Self::PreBuild,
            LifecyclePhase::PostBuild => Self::PostBuild,
        }
    }
}

fn normalize_text(value: &str) -> String {
    NormalizedString::new(value).to_string()
}

fn normalize_emitted(spec: &mut ComponentSpec) {
    spec.name = normalize_text(&spec.name);
    spec.version = normalize_text(&spec.version);
    spec.description = spec.description.as_deref().map(normalize_text);
    spec.sha256 = spec
        .sha256
        .iter()
        .filter_map(|value| canonical_sha256(value))
        .collect();
    spec.external_references
        .retain(|reference| Uri::try_from(reference.url.clone()).is_ok());
}

fn keep_emitted(specs: &[ComponentSpec]) -> Vec<ComponentSpec> {
    let mut kept = Vec::with_capacity(specs.len());
    let mut seen = Vec::with_capacity(specs.len());
    for spec in specs {
        let mut spec = spec.clone();
        normalize_emitted(&mut spec);
        let emitted = component(&spec);
        if !seen.contains(&emitted) {
            seen.push(emitted);
            kept.push(spec);
        }
    }
    kept
}

fn dependency_edges(edges: &[DependencyEdge]) -> Vec<DependencyEdge> {
    let mut kept = Vec::with_capacity(edges.len());
    for edge in edges {
        let next = DependencyEdge {
            bom_ref: edge.bom_ref.clone(),
            depends_on: unique_in_order(&edge.depends_on),
        };
        if !kept.contains(&next) {
            kept.push(next);
        }
    }
    kept
}

fn sort_external_refs(refs: &mut [ExternalRef]) {
    refs.sort_by(|left, right| {
        (left.kind.rank(), &left.url, &left.comment).cmp(&(
            right.kind.rank(),
            &right.url,
            &right.comment,
        ))
    });
}

fn rfc3339_timestamp(text: &str) -> Option<DateTime> {
    let normalized = normalize_rfc3339(text.trim())?;
    if !schema_datetime(&normalized) {
        return None;
    }
    DateTime::try_from(normalized).ok()
}

fn normalize_rfc3339(text: &str) -> Option<String> {
    let split = text.find(['T', 't'])?;
    let date = normalize_date(&text[..split])?;
    let (time, offset) = normalize_clock(&text[split + 1..])?;
    Some(format!("{date}T{time}{offset}"))
}

fn normalize_date(date: &str) -> Option<String> {
    let bytes = date.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && all_digits(&date[..4])
        && all_digits(&date[5..7])
        && all_digits(&date[8..10])
    {
        return Some(date.to_string());
    }
    if bytes.len() == 8 && all_digits(date) {
        return Some(format!("{}-{}-{}", &date[..4], &date[4..6], &date[6..8]));
    }
    None
}

fn normalize_clock(rest: &str) -> Option<(String, String)> {
    let offset_at = rest
        .bytes()
        .position(|byte| matches!(byte, b'+' | b'-' | b'Z' | b'z'))?;
    let body = rest[..offset_at].replace(',', ".");
    let offset = normalize_offset(&rest[offset_at..])?;
    Some((normalize_hms(&body)?, offset))
}

fn normalize_offset(offset: &str) -> Option<String> {
    if offset == "Z" || offset == "z" {
        return Some("Z".to_string());
    }
    let sign = offset.chars().next()?;
    if sign != '+' && sign != '-' {
        return None;
    }
    let rest = &offset[1..];
    let bytes = rest.as_bytes();
    if bytes.len() == 5 && bytes[2] == b':' && all_digits(&rest[..2]) && all_digits(&rest[3..]) {
        return Some(offset.to_string());
    }
    if bytes.len() == 4 && all_digits(rest) {
        return Some(format!("{sign}{}:{}", &rest[..2], &rest[2..]));
    }
    if bytes.len() == 2 && all_digits(rest) {
        return Some(format!("{sign}{rest}:00"));
    }
    None
}

fn normalize_hms(body: &str) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let (main, fraction) = match body.split_once('.') {
        Some((main, fraction)) if !fraction.is_empty() && all_digits(fraction) => {
            (main, Some(fraction))
        }
        Some(_) => return None,
        None => (body, None),
    };
    let clock = if main.contains(':') {
        let mut parts = main.split(':');
        let hour = parts.next()?;
        let minute = parts.next()?;
        let second = parts.next();
        if parts.next().is_some() || !two_digits(hour) || !two_digits(minute) {
            return None;
        }
        match second {
            Some(second) if two_digits(second) => format!("{hour}:{minute}:{second}"),
            None => format!("{hour}:{minute}:00"),
            Some(_) => return None,
        }
    } else if main.len() == 6 && all_digits(main) {
        format!("{}:{}:{}", &main[..2], &main[2..4], &main[4..])
    } else if main.len() == 4 && all_digits(main) {
        format!("{}:{}:00", &main[..2], &main[2..])
    } else {
        return None;
    };
    match fraction {
        Some(fraction) => Some(format!("{clock}.{fraction}")),
        None => Some(clock),
    }
}

fn schema_datetime(value: &str) -> bool {
    let Some(split) = value.find('T') else {
        return false;
    };
    schema_date(&value[..split]) && schema_time(&value[split + 1..])
}

fn schema_date(date: &str) -> bool {
    if date.len() != 10 {
        return false;
    }
    let Some(year) = parse_four(&date[..4]) else {
        return false;
    };
    let Some(month) = parse_two(&date[5..7]) else {
        return false;
    };
    let Some(day) = parse_two(&date[8..10]) else {
        return false;
    };
    if date.as_bytes()[4] != b'-' || date.as_bytes()[7] != b'-' {
        return false;
    }
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
    };
    day <= max
}

fn schema_time(time: &str) -> bool {
    let bytes = time.as_bytes();
    if bytes.len() < 9 || bytes[2] != b':' || bytes[5] != b':' {
        return false;
    }
    let Some(hour) = parse_two(&time[..2]) else {
        return false;
    };
    let Some(minute) = parse_two(&time[3..5]) else {
        return false;
    };
    let Some(second) = parse_two(&time[6..8]) else {
        return false;
    };
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let mut index = 8;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    if index >= bytes.len() {
        return false;
    }
    match bytes[index] {
        b'Z' => index + 1 == bytes.len() && (second != 60 || (hour == 23 && minute == 59)),
        b'+' => offset_ok(time, index, hour, minute, second, true),
        b'-' => offset_ok(time, index, hour, minute, second, false),
        _ => false,
    }
}

fn offset_ok(time: &str, index: usize, hour: u8, minute: u8, second: u8, plus: bool) -> bool {
    let bytes = time.as_bytes();
    if bytes.len() - index != 6 || bytes[index + 3] != b':' {
        return false;
    }
    let Some(offset_hour) = parse_two(&time[index + 1..index + 3]) else {
        return false;
    };
    let Some(offset_minute) = parse_two(&time[index + 4..index + 6]) else {
        return false;
    };
    if offset_hour > 23 || offset_minute > 59 {
        return false;
    }
    if second != 60 {
        return true;
    }
    let mut utc_hour = i16::from(hour);
    let mut utc_minute = i16::from(minute);
    let off_hour = i16::from(offset_hour);
    let off_minute = i16::from(offset_minute);
    if plus {
        utc_hour -= off_hour;
        utc_minute -= off_minute;
    } else {
        utc_hour += off_hour;
        utc_minute += off_minute;
    }
    utc_hour += utc_minute / 60;
    utc_minute %= 60;
    if utc_minute < 0 {
        utc_minute += 60;
        utc_hour -= 1;
    }
    utc_hour = (utc_hour + 24) % 24;
    utc_hour == 23 && utc_minute == 59
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn parse_two(text: &str) -> Option<u8> {
    let bytes = text.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return None;
    }
    Some((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
}

fn parse_four(text: &str) -> Option<u16> {
    let bytes = text.as_bytes();
    if bytes.len() != 4 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        u16::from(bytes[0] - b'0') * 1000
            + u16::from(bytes[1] - b'0') * 100
            + u16::from(bytes[2] - b'0') * 10
            + u16::from(bytes[3] - b'0'),
    )
}

fn two_digits(text: &str) -> bool {
    text.len() == 2 && all_digits(text)
}

fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod determinism {
    use super::*;

    fn library(name: &str, version: &str) -> ComponentSpec {
        ComponentSpec {
            kind: ComponentKind::Library,
            name: name.to_string(),
            version: version.to_string(),
            bom_ref: format!("pkg:generic/{name}@{version}"),
            purl: Some(format!("pkg:generic/{name}@{version}")),
            description: None,
            sha256: vec!["ab".repeat(32)],
            properties: vec![
                ("zeta".to_string(), "1".to_string()),
                ("alpha".to_string(), "2".to_string()),
            ],
            external_references: vec![ExternalRef {
                kind: ExternalKind::Website,
                url: format!("https://example.com/{name}"),
                comment: None,
            }],
        }
    }

    fn sample() -> Document {
        Document {
            version: 1,
            timestamp: None,
            tools: vec![ToolSpec {
                vendor: "stackhands".to_string(),
                name: "sbom-det".to_string(),
                version: "0.1.0".to_string(),
            }],
            metadata_component: ComponentSpec {
                kind: ComponentKind::Application,
                name: "demo".to_string(),
                version: "1.0.0".to_string(),
                bom_ref: "pkg:generic/demo@1.0.0".to_string(),
                purl: Some("pkg:generic/demo@1.0.0".to_string()),
                description: Some("demo".to_string()),
                sha256: vec!["cd".repeat(32)],
                properties: vec![
                    ("zeta".to_string(), "1".to_string()),
                    ("alpha".to_string(), "2".to_string()),
                ],
                external_references: vec![],
            },
            metadata_properties: vec![("kind".to_string(), "test".to_string())],
            lifecycle: Some(LifecyclePhase::PreBuild),
            components: vec![library("zlib", "1.3.1"), library("bzip2", "1.0.8")],
            dependencies: vec![DependencyEdge {
                bom_ref: "pkg:generic/demo@1.0.0".to_string(),
                depends_on: vec![
                    "pkg:generic/zlib@1.3.1".to_string(),
                    "pkg:generic/bzip2@1.0.8".to_string(),
                ],
            }],
            formulation: Some(FormulationSpec {
                bom_ref: "pkg:generic/demo@1.0.0#formula".to_string(),
                workflow_ref: "pkg:generic/demo@1.0.0#workflow".to_string(),
                uid: "demo-1.0.0".to_string(),
                name: "rehydrate demo".to_string(),
                description: Some("Rehydration tasks".to_string()),
                tasks: vec![
                    FormulationTask {
                        bom_ref: "pkg:generic/zlib@1.3.1#task".to_string(),
                        uid: "zlib-1.3.1".to_string(),
                        name: "zlib".to_string(),
                        description: None,
                        input_refs: vec![],
                        output_refs: vec!["pkg:generic/zlib@1.3.1".to_string()],
                        depends_on_tasks: vec![],
                        steps: vec![FormulationStep {
                            name: "build".to_string(),
                            commands: vec!["cargo build --release --locked".to_string()],
                        }],
                        properties: vec![("b".to_string(), "2".to_string())],
                    },
                    FormulationTask {
                        bom_ref: "pkg:generic/bzip2@1.0.8#task".to_string(),
                        uid: "bzip2-1.0.8".to_string(),
                        name: "bzip2".to_string(),
                        description: None,
                        input_refs: vec![],
                        output_refs: vec!["pkg:generic/bzip2@1.0.8".to_string()],
                        depends_on_tasks: vec![],
                        steps: vec![FormulationStep {
                            name: "install".to_string(),
                            commands: vec!["pacman -S --needed bzip2".to_string()],
                        }],
                        properties: vec![("a".to_string(), "1".to_string())],
                    },
                ],
                properties: vec![("arch".to_string(), "x86_64".to_string())],
            }),
        }
    }

    fn serial_number(bytes: &[u8]) -> String {
        let value: serde_json::Value = serde_json::from_slice(bytes).expect("json");
        value["serialNumber"]
            .as_str()
            .expect("serialNumber")
            .to_string()
    }

    #[test]
    fn identical_inputs_match_across_reversals() {
        let forward = sample();
        let mut flipped = sample();
        flipped.components.reverse();
        flipped.metadata_component.properties.reverse();
        flipped.components[0].properties.reverse();
        flipped.dependencies[0].depends_on.reverse();
        if let Some(form) = &mut flipped.formulation {
            form.tasks.reverse();
        }
        let first = forward.to_bytes();
        let second = flipped.to_bytes();
        assert_eq!(first, second);
        assert_eq!(serial_number(&first), serial_number(&second));
        let value: serde_json::Value = serde_json::from_slice(&first).expect("json");
        assert!(value["formulation"]
            .as_array()
            .is_some_and(|a| a.len() == 1));
    }

    #[test]
    fn emitted_components_are_unique() {
        let digest = "ab".repeat(32);
        let mut folded = sample();
        let mut upper = library("twin", "1.0.0");
        upper.sha256 = vec![digest.to_ascii_uppercase()];
        let mut lower = library("twin", "1.0.0");
        lower.sha256 = vec![digest.clone()];
        folded.components = vec![upper, lower];

        let value: serde_json::Value = serde_json::from_slice(&folded.to_bytes()).expect("json");
        let components = value["components"].as_array().expect("components");
        assert_eq!(components.len(), 1);
        assert!(components[0].to_string().contains(&digest));
    }
}
