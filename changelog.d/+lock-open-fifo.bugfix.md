`open_lock_file` in `src/campaign.rs`, `open_lock` in `src/inode_budget.rs` and `open_lock` in `src/schedule_run.rs` refuse a lock that is not a regular file.
On Linux those opens classify an existing lock with `O_PATH`.
