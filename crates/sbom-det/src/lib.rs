//! Deterministic CycloneDX 1.5 SBOM construction, source artifact
//! classification, and fail-closed SBOM-driven binary and package
//! deduplication.
//!
//! This crate extracts the ecosystem-neutral core of `eb-stack` so backup,
//! recovery, and provenance tools can emit identical CycloneDX 1.5 bytes for
//! unchanged host inventories, bind artifacts to strict [`ArtifactClass`]
//! rules, and replace verifiable recompilable binaries with compact build or
//! install recipes while failing closed to raw capture for everything else.

#![warn(missing_docs)]

pub mod artifact_class;
pub mod dedup;
pub mod sbom_det;

pub use artifact_class::{
    classify_foreign, classify_url, declared_version, verify_declared_version, verify_sources,
    ArtifactClass, DeclaredVersion, FindingLevel, SeededChecksum, SourceFinding,
};
pub use dedup::{
    build_dedup_report, export_provenance_catalog, DedupPlan, DedupReport, DedupSummary,
    Disposition, FileDecision, FileKind, ProvenanceCatalog, ProvenanceEntry, RehydrationPlan,
    RehydrationStep, ScanConfig, SourceRecipe,
};
pub use sbom_det::{
    encode_purl_qualifier, seal, sha256_hash, to_json_value, ComponentKind, ComponentSpec,
    DependencyEdge, Document, ExternalKind, ExternalRef, FormulationSpec, FormulationStep,
    FormulationTask, LifecyclePhase, ToolSpec,
};
