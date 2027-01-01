//! Consolidated integration-test harness (part A of general integration suites).

#[path = "admission_forecast_lifecycle.rs"]
mod admission_forecast_lifecycle;
#[path = "arch_known_failures.rs"]
mod arch_known_failures;
#[path = "arch_unsupported.rs"]
mod arch_unsupported;
#[path = "backport_list.rs"]
mod backport_list;
#[path = "baseline_easystack.rs"]
mod baseline_easystack;
#[path = "batch_versions.rs"]
mod batch_versions;
#[path = "bot_classify.rs"]
mod bot_classify;
#[path = "build_list_and_bare_tuple.rs"]
mod build_list_and_bare_tuple;
#[path = "bump_wheel_tags.rs"]
mod bump_wheel_tags;
#[path = "cli_ergonomics.rs"]
mod cli_ergonomics;
#[path = "cli_reference.rs"]
mod cli_reference;
#[path = "component_reach.rs"]
mod component_reach;
#[path = "component_reach_eessi.rs"]
mod component_reach_eessi;
#[path = "component_reach_real.rs"]
mod component_reach_real;
#[path = "conda_build_script.rs"]
mod conda_build_script;
#[path = "conda_sanity_paths.rs"]
mod conda_sanity_paths;
#[path = "cuda_cc.rs"]
mod cuda_cc;
#[path = "cuda_toolchain_templates.rs"]
mod cuda_toolchain_templates;
#[path = "dep_matching_and_append.rs"]
mod dep_matching_and_append;
#[path = "doc_walkthrough.rs"]
mod doc_walkthrough;
#[path = "easyblock_layers.rs"]
mod easyblock_layers;
#[path = "easyblock_owed.rs"]
mod easyblock_owed;
#[path = "easyblock_reach_real.rs"]
mod easyblock_reach_real;
#[path = "extension_provides.rs"]
mod extension_provides;
#[path = "family_site_layer.rs"]
mod family_site_layer;
#[path = "fetch_prs_script.rs"]
mod fetch_prs_script;
#[path = "fix_cost.rs"]
mod fix_cost;
#[path = "from_commit.rs"]
mod from_commit;
#[path = "fuzz_harness.rs"]
mod fuzz_harness;
#[path = "generation_lint.rs"]
mod generation_lint;
#[path = "hierarchy_universe.rs"]
mod hierarchy_universe;
#[path = "inode_footprints_snapshot.rs"]
mod inode_footprints_snapshot;
#[path = "jenkins_build_list.rs"]
mod jenkins_build_list;
#[path = "lint_fixtures.rs"]
mod lint_fixtures;
#[path = "manual_index.rs"]
mod manual_index;
#[path = "mcp_registry.rs"]
mod mcp_registry;
#[path = "mcp_stdio.rs"]
mod mcp_stdio;
#[path = "module_tree_dump_script.rs"]
mod module_tree_dump_script;
#[path = "observed_bindings_cli.rs"]
mod observed_bindings_cli;
#[path = "oom_profile.rs"]
mod oom_profile;
#[path = "optimisation_criteria.rs"]
mod optimisation_criteria;
#[path = "parity_audit_script.rs"]
mod parity_audit_script;
#[cfg(unix)]
#[path = "planner_traversal.rs"]
mod planner_traversal;
#[path = "planning_capacity.rs"]
mod planning_capacity;
