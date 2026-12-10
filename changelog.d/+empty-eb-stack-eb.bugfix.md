`recipe lint` treats an empty `EB_STACK_EB` as unset and runs the `eb` on `PATH`, as the other commands that run `eb` do. It skipped `eb --check-contrib` for an empty value, as for `none`.
