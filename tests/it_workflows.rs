//! Consolidated integration-test harness for workflow, metadata, packaging,
//! known-bump, solve-report, and package-closure suites.

mod common;

#[path = "build_list_and_stack_diff.rs"]
mod build_list_and_stack_diff;
#[path = "bump_build_backend.rs"]
mod bump_build_backend;
#[path = "bump_companion.rs"]
mod bump_companion;
#[path = "bump_emit.rs"]
mod bump_emit;
#[path = "bump_source_patches.rs"]
mod bump_source_patches;
#[path = "bump_workflow.rs"]
mod bump_workflow;
#[path = "bundle_component_checksums.rs"]
mod bundle_component_checksums;
#[path = "campaign.rs"]
mod campaign;
#[path = "canonical_cli.rs"]
mod canonical_cli;
#[path = "container_contract.rs"]
mod container_contract;
#[path = "eon_core_rgpot.rs"]
mod eon_core_rgpot;
#[path = "eon_foss_2026_1.rs"]
mod eon_foss_2026_1;
#[path = "eon_packaging.rs"]
mod eon_packaging;
#[path = "foreign_conditions.rs"]
mod foreign_conditions;
#[path = "foreign_ingest.rs"]
mod foreign_ingest;
#[path = "foreign_package_plan.rs"]
mod foreign_package_plan;
#[path = "goal_scenario.rs"]
mod goal_scenario;
#[path = "manifest_requires_resolvo.rs"]
mod manifest_requires_resolvo;
#[path = "no_helper_script.rs"]
mod no_helper_script;
#[path = "package_catalog.rs"]
mod package_catalog;
#[path = "package_closure.rs"]
mod package_closure;
#[path = "package_closure_write.rs"]
mod package_closure_write;
#[path = "package_config.rs"]
mod package_config;
#[path = "package_model.rs"]
mod package_model;
#[path = "package_sources_discovery.rs"]
mod package_sources_discovery;
#[path = "package_workflow.rs"]
mod package_workflow;
#[path = "profile_emission.rs"]
mod profile_emission;
#[path = "public_metadata.rs"]
mod public_metadata;
#[path = "qmcpack_foss_2026_1.rs"]
mod qmcpack_foss_2026_1;
#[path = "real_tree_scale.rs"]
mod real_tree_scale;
#[path = "reproduce_real_prs.rs"]
mod reproduce_real_prs;
#[path = "source_artifact_class.rs"]
mod source_artifact_class;
#[path = "stack_policy.rs"]
mod stack_policy;
#[path = "target_config.rs"]
mod target_config;
