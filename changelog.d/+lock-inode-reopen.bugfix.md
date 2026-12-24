A classified lock is reopened with `O_EMPTYPATH`, and `/proc/self/fd` is only the fallback when that reopen is refused.
An absent lock is created with the same mode `OpenOptions` would use.
`open_record_lock` classifies an existing path with `O_PATH` before the access-mode open.
