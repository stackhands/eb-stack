//! CLI for fail-closed SBOM-based binary and package deduplication.

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sbom_det::{build_dedup_report, export_provenance_catalog, ScanConfig};

#[derive(Parser, Debug)]
#[command(
    name = "sbom-dedup",
    version,
    about = "Fail-closed deterministic CycloneDX 1.5 binary and package deduper"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan binary roots and emit a deterministic CycloneDX SBOM, dedup plan,
    /// and rehydration manifest.
    Scan {
        /// Directories to scan (repeatable).
        #[arg(long = "root", required = true)]
        roots: Vec<PathBuf>,
        /// Optional Arch/pacman local package database path (for example /var/lib/pacman/local).
        #[arg(long = "pacman-db")]
        pacman_db: Option<PathBuf>,
        /// Optional Git workspace roots for source recipe attribution (repeatable).
        #[arg(long = "git-root")]
        git_roots: Vec<PathBuf>,
        /// Optional JSON provenance catalog files pinning attested SHA-256 receipts (repeatable).
        #[arg(long = "catalog")]
        catalog_files: Vec<PathBuf>,
        /// Binary basenames pinned to inline capture for Day-0 recovery (repeatable).
        #[arg(long = "bootstrap")]
        bootstrap_names: Vec<String>,
        /// Allow clean pushed Git source matches to deduplicate without an explicit
        /// SHA-256 receipt catalog.
        #[arg(long = "allow-unattested-git")]
        allow_unattested_git: bool,
        /// Optional RFC 3339 timestamp for the CycloneDX document (default: omitted).
        #[arg(long = "timestamp")]
        timestamp: Option<String>,
        /// Logical inventory name in the CycloneDX metadata component.
        #[arg(long = "name", default_value = "host-binary-inventory")]
        inventory_name: String,
        /// Logical inventory version in the CycloneDX metadata component.
        #[arg(long = "inventory-version", default_value = "1")]
        inventory_version: String,
        /// Write deterministic CycloneDX 1.5 JSON SBOM to this file.
        #[arg(long = "sbom-out")]
        sbom_out: Option<PathBuf>,
        /// Write full deduplication plan JSON to this file.
        #[arg(long = "plan-out")]
        plan_out: Option<PathBuf>,
        /// Write ordered rehydration manifest JSON to this file.
        #[arg(long = "rehydrate-out")]
        rehydrate_out: Option<PathBuf>,
        /// Export a SHA-256-pinned provenance catalog JSON from verified recipes.
        #[arg(long = "export-catalog")]
        export_catalog: Option<PathBuf>,
        /// Print the deduplication summary as JSON on stdout.
        #[arg(long = "json")]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            roots,
            pacman_db,
            git_roots,
            catalog_files,
            bootstrap_names,
            allow_unattested_git,
            timestamp,
            inventory_name,
            inventory_version,
            sbom_out,
            plan_out,
            rehydrate_out,
            export_catalog,
            json,
        } => {
            let config = ScanConfig {
                roots,
                pacman_db,
                git_roots,
                catalog_files,
                bootstrap_names,
                strict_attested: !allow_unattested_git,
                timestamp,
                inventory_name,
                inventory_version,
            };
            let report = build_dedup_report(&config)?;

            if let Some(path) = sbom_out {
                write_bytes(&path, &report.sbom.to_bytes())?;
            }
            if let Some(path) = plan_out {
                let bytes = serde_json::to_vec_pretty(&report.plan)?;
                write_bytes(&path, &bytes)?;
            }
            if let Some(path) = rehydrate_out {
                let bytes = serde_json::to_vec_pretty(&report.rehydration)?;
                write_bytes(&path, &bytes)?;
            }
            if let Some(path) = export_catalog {
                let catalog = export_provenance_catalog(&report);
                let bytes = serde_json::to_vec_pretty(&catalog)?;
                write_bytes(&path, &bytes)?;
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&report.plan.summary)?);
            } else {
                let s = &report.plan.summary;
                println!(
                    "files={} total_bytes={} reproducible={} ({} B) aliases={} ({} B) symlinks={} capture={} ({} B) saved_bytes={}",
                    s.total_files,
                    s.total_bytes,
                    s.reproducible_files,
                    s.reproducible_bytes,
                    s.duplicate_alias_files,
                    s.duplicate_alias_bytes,
                    s.symlink_files,
                    s.capture_files,
                    s.capture_bytes,
                    s.saved_bytes,
                );
                if !s.drift_warnings.is_empty() {
                    println!("drift_warnings={}", s.drift_warnings.len());
                }
                if !s.stale_warnings.is_empty() {
                    println!("stale_warnings={}", s.stale_warnings.len());
                }
            }
        }
    }
    Ok(())
}

fn write_bytes(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
    }
    fs::write(path, bytes).with_context(|| format!("write {}", path.display()))
}
