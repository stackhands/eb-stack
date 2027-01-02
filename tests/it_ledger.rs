//! Consolidated integration-test harness for ledger suites.

#[path = "ledger.rs"]
mod ledger;
#[cfg(unix)]
#[path = "ledger_durability.rs"]
mod ledger_durability;
#[cfg(unix)]
#[path = "ledger_evidence.rs"]
mod ledger_evidence;
#[path = "ledger_forward.rs"]
mod ledger_forward;
#[cfg(unix)]
#[path = "ledger_lock_aliases.rs"]
mod ledger_lock_aliases;
#[cfg(unix)]
#[path = "ledger_maintenance.rs"]
mod ledger_maintenance;
#[cfg(unix)]
#[path = "ledger_posix_lock.rs"]
mod ledger_posix_lock;
#[path = "ledger_retry.rs"]
mod ledger_retry;
#[path = "ledger_tile_namespace.rs"]
mod ledger_tile_namespace;
#[path = "ledger_tiles.rs"]
mod ledger_tiles;
