//! Open a regular file after classifying its inode.
//!
//! `O_PATH` obtains a descriptor for a FIFO or a device without calling the open method of that file.
//! The access-mode open then uses `openat` with `O_EMPTYPATH` on that descriptor.
//! `/proc/self/fd` is the fallback when the kernel rejects the empty path.
//! A second lookup of the caller's path is not used, because that lookup can name a different inode.

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Error, ErrorKind};
use std::path::Path;

/// Mode `OpenOptions` uses when `mode` is unset, before the process umask.
pub(crate) const OPEN_OPTIONS_DEFAULT_MODE: u32 = 0o666;

/// Generic Linux open flag `O_EMPTYPATH` (`1 << 26`).
/// Kernels that lack the flag mask it off and reject an empty path with `ENOENT`.
/// Glibc 2.39 does not export the macro.
#[cfg(target_os = "linux")]
const O_EMPTYPATH: i32 = 1 << 26;

/// Access mode of a classified descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// `O_RDONLY`.
    Read,
    /// `O_WRONLY`.
    Write,
    /// `O_RDWR`.
    ReadWrite,
}

/// How an absent path is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClassifiedCreate {
    /// Access mode of the descriptor for the new file.
    pub access: Access,
    /// Permission bits before the process umask.
    pub mode: u32,
}

/// Classified open of one path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClassifiedOpen {
    /// Access mode used to reopen an existing regular inode.
    pub access: Access,
    /// Truncate that inode when it already exists.
    pub truncate: bool,
    /// Create the path when it is absent.
    pub create: Option<ClassifiedCreate>,
}

/// Open `path` as a regular file.
///
/// An existing FIFO, directory, device, or socket is refused before any access-mode open.
/// A symbolic link is refused with `ELOOP`.
/// An absent path is created with `O_CREAT` and `O_EXCL` when `create` is set, using `mode` the way `OpenOptions` does.
pub(crate) fn open_classified_regular(path: &Path, request: ClassifiedOpen) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        open_linux(path, request)
    }
    #[cfg(not(target_os = "linux"))]
    {
        open_other(path, request)
    }
}

fn apply_access(options: &mut OpenOptions, access: Access) {
    match access {
        Access::Read => {
            options.read(true);
        }
        Access::Write => {
            options.write(true);
        }
        Access::ReadWrite => {
            options.read(true).write(true);
        }
    }
}

#[cfg(target_os = "linux")]
fn access_flags(access: Access) -> i32 {
    match access {
        Access::Read => libc::O_RDONLY,
        Access::Write => libc::O_WRONLY,
        Access::ReadWrite => libc::O_RDWR,
    }
}

#[cfg(target_os = "linux")]
fn c_path(path: &Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::new(ErrorKind::InvalidInput, "path contains an interior NUL"))
}

#[cfg(target_os = "linux")]
fn open_opath(path: &Path) -> io::Result<File> {
    use std::os::fd::FromRawFd;
    let owned = c_path(path)?;
    // SAFETY: `owned` is NUL-terminated and lives for the call.
    // A non-negative result is an owned descriptor.
    // `O_PATH` obtains a descriptor without calling the open method of that file, so a FIFO at this name returns at once.
    let fd = unsafe {
        libc::open(
            owned.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_LARGEFILE,
        )
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `fd` is an owned descriptor from `open` and is not used again.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn classify(held: &File, path: &Path) -> io::Result<()> {
    let info = held.metadata()?;
    // `O_PATH|O_NOFOLLOW` returns a descriptor for a symlink instead of `ELOOP`.
    // Reopening that descriptor would follow the link.
    if info.file_type().is_symlink() {
        return Err(Error::from_raw_os_error(libc::ELOOP));
    }
    if !info.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn exclusive_create(path: &Path, create: ClassifiedCreate) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    apply_access(&mut options, create.access);
    options
        .create_new(true)
        .mode(create.mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_LARGEFILE);
    options.open(path)
}

#[cfg(target_os = "linux")]
fn reopen(path: &Path, held: &File, access: Access, truncate: bool) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;
    let mut flags = access_flags(access) | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_LARGEFILE;
    if truncate {
        flags |= libc::O_TRUNC;
    }
    // SAFETY: `held` stays open across the call.
    // The empty path names that descriptor when the kernel honors `O_EMPTYPATH`.
    let fd = unsafe { libc::openat(held.as_raw_fd(), c"".as_ptr(), flags | O_EMPTYPATH) };
    if fd >= 0 {
        // SAFETY: `fd` is an owned descriptor from `openat` and is not used again.
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    let empty_err = Error::last_os_error();
    // The procfs entry is itself a symlink.
    // `O_NOFOLLOW` would fail with `ELOOP`.
    let proc = format!("/proc/self/fd/{}", held.as_raw_fd());
    let mut options = OpenOptions::new();
    apply_access(&mut options, access);
    if truncate {
        options.truncate(true);
    }
    options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    match options.open(&proc) {
        Ok(file) => Ok(file),
        Err(proc_err) => Err(Error::other(format!(
            "cannot reopen the classified inode of {} (O_EMPTYPATH: {empty_err}; /proc/self/fd: {proc_err})",
            path.display()
        ))),
    }
}

#[cfg(target_os = "linux")]
fn open_linux(path: &Path, request: ClassifiedOpen) -> io::Result<File> {
    let mut raced = None;
    for _ in 0..4 {
        match open_opath(path) {
            Ok(held) => {
                classify(&held, path)?;
                return reopen(path, &held, request.access, request.truncate);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let Some(create) = request.create else {
                    return Err(error);
                };
                match exclusive_create(path, create) {
                    Ok(file) => return Ok(file),
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => raced = Some(error),
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(raced.unwrap_or_else(|| {
        Error::other(format!(
            "lock path changed while opening {}",
            path.display()
        ))
    }))
}

#[cfg(not(target_os = "linux"))]
fn open_other(path: &Path, request: ClassifiedOpen) -> io::Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(info) => {
            if info.file_type().is_symlink() {
                #[cfg(unix)]
                {
                    return Err(Error::from_raw_os_error(libc::ELOOP));
                }
                #[cfg(not(unix))]
                {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!("{} is not a regular file", path.display()),
                    ));
                }
            }
            if !info.is_file() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("{} is not a regular file", path.display()),
                ));
            }
            open_with(path, request.access, request.truncate, None)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let Some(create) = request.create else {
                return Err(error);
            };
            match open_with(path, create.access, false, Some(create.mode)) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    open_with(path, request.access, request.truncate, None)
                }
                other => other,
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(target_os = "linux"))]
fn open_with(path: &Path, access: Access, truncate: bool, mode: Option<u32>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    apply_access(&mut options, access);
    if truncate {
        options.truncate(true);
    }
    if let Some(mode) = mode {
        options.create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    options.open(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn read_write(create_mode: u32) -> ClassifiedOpen {
        ClassifiedOpen {
            access: Access::ReadWrite,
            truncate: false,
            create: Some(ClassifiedCreate {
                access: Access::ReadWrite,
                mode: create_mode,
            }),
        }
    }

    #[test]
    fn reopen_reads_the_classified_inode() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lock");
        std::fs::write(&path, b"ok").unwrap();
        let mut opened = open_classified_regular(
            &path,
            ClassifiedOpen {
                access: Access::Read,
                truncate: false,
                create: None,
            },
        )
        .unwrap();
        let mut text = String::new();
        opened.read_to_string(&mut text).unwrap();
        assert_eq!(text, "ok");
        let via = opened.metadata().unwrap();
        let named = std::fs::metadata(&path).unwrap();
        assert_eq!((via.dev(), via.ino()), (named.dev(), named.ino()));
    }

    #[test]
    fn exclusive_create_matches_open_options_mode() {
        assert_eq!(OPEN_OPTIONS_DEFAULT_MODE, 0o666);
        let temp = tempfile::tempdir().unwrap();
        for mode in [0o600_u32, 0o660, 0o666] {
            let created = temp.path().join(format!("created-{mode:o}"));
            let reference = temp.path().join(format!("reference-{mode:o}"));
            open_classified_regular(&created, read_write(mode)).unwrap();
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&reference)
                .unwrap();
            assert_eq!(mode_of(&created), mode_of(&reference), "mode {mode:o}");
        }
    }

    #[test]
    fn existing_lock_keeps_its_mode() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lock");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&path)
            .unwrap();
        let before = mode_of(&path);
        open_classified_regular(&path, read_write(0o600)).unwrap();
        assert_eq!(mode_of(&path), before);
    }

    #[test]
    fn truncate_clears_an_existing_regular_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lock");
        std::fs::write(&path, b"hello").unwrap();
        open_classified_regular(
            &path,
            ClassifiedOpen {
                access: Access::Write,
                truncate: true,
                create: Some(ClassifiedCreate {
                    access: Access::Write,
                    mode: OPEN_OPTIONS_DEFAULT_MODE,
                }),
            },
        )
        .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }

    #[test]
    fn a_symlink_is_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::write(&target, b"secret").unwrap();
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = open_classified_regular(&link, read_write(0o666)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP), "{error}");
    }

    #[test]
    fn a_fifo_is_refused_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let fifo = temp.path().join("lock");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let error = open_classified_regular(&fifo, read_write(0o666)).unwrap_err();
            let _ = send.send(error.to_string());
        });
        let message = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("classified open returns on a FIFO");
        assert!(message.contains("not a regular file"), "{message}");
    }

    #[test]
    fn a_directory_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let error = open_classified_regular(temp.path(), read_write(0o666)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reopen_reports_procfs_when_it_is_hidden() {
        if std::env::var_os("EB_STACK_HIDE_PROC").is_some() {
            hide_proc_and_reopen();
            return;
        }
        let name = module_path!()
            .split_once("::")
            .map(|(_, rest)| format!("{rest}::reopen_reports_procfs_when_it_is_hidden"))
            .expect("test module path");
        let output = std::process::Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
                "--",
            ])
            .arg(std::env::current_exe().unwrap())
            .arg(&name)
            .arg("--exact")
            .env("EB_STACK_HIDE_PROC", "1")
            .output();
        let Ok(output) = output else {
            eprintln!(
                "unshare is absent from PATH, so this test leaves the procfs probe unobserved"
            );
            return;
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !text.contains(&name) {
            assert!(
                !output.status.success(),
                "procfs probe matched no test:\n{text}"
            );
            eprintln!("the procfs probe left the mount namespace unchanged: {text}");
            return;
        }
        assert!(
            output.status.success() && text.contains("ok"),
            "reopen probe failed: {}\n{text}",
            output.status
        );
    }

    #[cfg(target_os = "linux")]
    fn hide_proc_and_reopen() {
        use std::ffi::CString;
        let target = CString::new("/proc").unwrap();
        let fstype = CString::new("tmpfs").unwrap();
        // SAFETY: the strings are NUL-terminated and live for the call.
        // Covering `/proc` hides `self/fd` for this mount namespace only.
        let mounted = unsafe {
            libc::mount(
                fstype.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                0 as libc::c_ulong,
                std::ptr::null::<libc::c_void>(),
            )
        };
        assert_eq!(
            mounted,
            0,
            "mount tmpfs on /proc: {}",
            Error::last_os_error()
        );
        assert!(
            std::fs::metadata("/proc/self").is_err(),
            "procfs is still visible"
        );
        let temp = tempfile::tempdir().unwrap();
        let existing = temp.path().join("existing");
        std::fs::write(&existing, b"ok").unwrap();
        match open_classified_regular(
            &existing,
            ClassifiedOpen {
                access: Access::Read,
                truncate: false,
                create: None,
            },
        ) {
            Ok(mut opened) => {
                let mut text = String::new();
                opened.read_to_string(&mut text).unwrap();
                assert_eq!(text, "ok");
            }
            Err(error) => {
                let message = error.to_string();
                assert!(message.contains("O_EMPTYPATH"), "{message}");
                assert!(message.contains("/proc/self/fd"), "{message}");
                assert_ne!(error.kind(), ErrorKind::NotFound, "{message}");
            }
        }
        let created = temp.path().join("created");
        open_classified_regular(&created, read_write(OPEN_OPTIONS_DEFAULT_MODE)).unwrap();
        assert!(std::fs::metadata(&created).unwrap().is_file());
    }
}
