The musl release builds compile again: the `FICLONE` request code is typed as `libc::Ioctl`, which is `c_ulong` on glibc and `c_int` on musl, so 0.17.0 has no musl assets.
