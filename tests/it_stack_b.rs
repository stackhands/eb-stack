//! Consolidated integration-test harness (part B of general integration suites).

mod common;

#[path = "planning_storage.rs"]
mod planning_storage;
#[path = "pr_merge_order.rs"]
mod pr_merge_order;
#[path = "pr_merge_order_parity.rs"]
mod pr_merge_order_parity;
#[path = "pr_merge_order_real.rs"]
mod pr_merge_order_real;
#[path = "pr_overlap.rs"]
mod pr_overlap;
#[path = "pr_overlap_arch.rs"]
mod pr_overlap_arch;
#[path = "pr_overlap_easyconfigs.rs"]
mod pr_overlap_easyconfigs;
#[path = "pr_overlap_easyconfigs_open.rs"]
mod pr_overlap_easyconfigs_open;
#[path = "pr_overlap_easyconfigs_real.rs"]
mod pr_overlap_easyconfigs_real;
#[path = "pypi_cran_extend.rs"]
mod pypi_cran_extend;
#[path = "raw_string_literals.rs"]
mod raw_string_literals;
#[path = "rebuild_set.rs"]
mod rebuild_set;
#[path = "recipe_commands.rs"]
mod recipe_commands;
#[path = "recipe_review.rs"]
mod recipe_review;
#[path = "repro_scoring.rs"]
mod repro_scoring;
#[path = "ring0_ingest_repro.rs"]
mod ring0_ingest_repro;
#[path = "robot_lookup.rs"]
mod robot_lookup;
#[path = "robot_lookup_versionprefix_field.rs"]
mod robot_lookup_versionprefix_field;
#[path = "sbom_from_lock.rs"]
mod sbom_from_lock;
#[path = "sbom_page_drift.rs"]
mod sbom_page_drift;
#[path = "sbom_schema.rs"]
mod sbom_schema;
#[path = "schedule_retry.rs"]
mod schedule_retry;
#[path = "skill_easyblock_fix.rs"]
mod skill_easyblock_fix;
#[path = "solved_dot.rs"]
mod solved_dot;
#[path = "solver_completeness.rs"]
mod solver_completeness;
#[path = "source_probe.rs"]
mod source_probe;
#[path = "stack_admit.rs"]
mod stack_admit;
#[path = "stack_files.rs"]
mod stack_files;
#[path = "stack_gap.rs"]
mod stack_gap;
#[path = "stack_order_filter.rs"]
mod stack_order_filter;
#[path = "stack_order_version.rs"]
mod stack_order_version;
#[path = "stack_progress.rs"]
mod stack_progress;
#[path = "stack_provided.rs"]
mod stack_provided;
#[path = "stack_shadow.rs"]
mod stack_shadow;
#[path = "stack_shard.rs"]
mod stack_shard;
#[path = "stack_shard_cpu_prelude.rs"]
mod stack_shard_cpu_prelude;
#[path = "stack_shard_destinations.rs"]
mod stack_shard_destinations;
#[path = "stack_shard_parity.rs"]
mod stack_shard_parity;
#[path = "stack_shard_robot_layout.rs"]
mod stack_shard_robot_layout;
#[path = "stack_shard_robot_versionprefix_field.rs"]
mod stack_shard_robot_versionprefix_field;
#[path = "stack_shard_sources.rs"]
mod stack_shard_sources;
#[path = "toolchain_hierarchy_parity.rs"]
mod toolchain_hierarchy_parity;
#[path = "where_inventory.rs"]
mod where_inventory;
