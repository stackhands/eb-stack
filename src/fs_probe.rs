//! Per-filesystem Linux capability detection, CVMFS virtual xattr telemetry,
//! and copy-on-write reflink helpers.
//!
//! Avoids spawning `stat`, `df`, or `cvmfs_config` subprocesses on hot paths by
//! querying kernel `statfs(2)`, `/proc/self/mountinfo` (only when `FUSE_SUPER_MAGIC`
//! needs disambiguation between CVMFS, GVFS, SSHFS, WekaFS, CephFS FUSE, etc.),
//! `getxattr(2)` for CernVM-FS live client telemetry, and `ioctl(FICLONE)` for
//! O(1) reflinks on Btrfs/XFS/NFSv4.2/CIFS.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;
use std::path::Path;

/// Recognized Linux filesystem classes relevant to HPC software stacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FsKind {
    /// Linux ext2/ext3/ext4 local filesystem.
    Ext4,
    /// XFS local filesystem (supports `FICLONE` when reflink-enabled).
    Xfs,
    /// Btrfs local copy-on-write filesystem.
    Btrfs,
    /// F2FS flash-friendly local filesystem.
    F2fs,
    /// OpenZFS filesystem.
    Zfs,
    /// Bcachefs local copy-on-write filesystem.
    Bcachefs,
    /// In-memory tmpfs.
    Tmpfs,
    /// In-memory ramfs.
    Ramfs,
    /// Kernel overlayfs.
    OverlayFs,
    /// Read-only squashfs image.
    SquashFs,
    /// Read-only EROFS image.
    EroFs,
    /// IBM Spectrum Scale / GPFS parallel filesystem.
    Gpfs,
    /// Lustre parallel filesystem.
    Lustre,
    /// BeeGFS parallel filesystem.
    BeeGfs,
    /// CephFS (kernel or FUSE).
    Ceph,
    /// Panasas PanFS parallel filesystem.
    PanFs,
    /// WekaFS parallel filesystem.
    WekaFs,
    /// NFS (v3/v4/v4.2).
    Nfs,
    /// CIFS / SMB2 / SMB3.
    Cifs,
    /// OpenAFS.
    Afs,
    /// Plan 9 / 9p virtual filesystem.
    V9fs,
    /// CernVM-FS content-addressed read-only FUSE filesystem.
    Cvmfs,
    /// Desktop virtual FUSE (`gvfsd-fuse`), unsuitable for HPC builds/locks.
    Gvfs,
    /// SSHFS FUSE mount.
    SshFs,
    /// GlusterFS FUSE mount.
    GlusterFs,
    /// VirtioFS shared VM mount.
    VirtioFs,
    /// Other FUSE filesystem.
    FuseOther,
    /// Unrecognized filesystem.
    Unknown,
}

impl FsKind {
    /// Canonical lowercase label for logs and JSON diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Btrfs => "btrfs",
            Self::F2fs => "f2fs",
            Self::Zfs => "zfs",
            Self::Bcachefs => "bcachefs",
            Self::Tmpfs => "tmpfs",
            Self::Ramfs => "ramfs",
            Self::OverlayFs => "overlay",
            Self::SquashFs => "squashfs",
            Self::EroFs => "erofs",
            Self::Gpfs => "gpfs",
            Self::Lustre => "lustre",
            Self::BeeGfs => "beegfs",
            Self::Ceph => "ceph",
            Self::PanFs => "panfs",
            Self::WekaFs => "wekafs",
            Self::Nfs => "nfs",
            Self::Cifs => "cifs",
            Self::Afs => "afs",
            Self::V9fs => "9p",
            Self::Cvmfs => "cvmfs",
            Self::Gvfs => "gvfs",
            Self::SshFs => "sshfs",
            Self::GlusterFs => "glusterfs",
            Self::VirtioFs => "virtiofs",
            Self::FuseOther => "fuse",
            Self::Unknown => "unknown",
        }
    }

    /// True for cluster-wide parallel HPC filesystems.
    #[must_use]
    pub const fn is_parallel_hpc(self) -> bool {
        matches!(
            self,
            Self::Gpfs | Self::Lustre | Self::BeeGfs | Self::Ceph | Self::PanFs | Self::WekaFs
        )
    }

    /// True for FUSE-backed mounts (`cvmfs`, `gvfs`, `sshfs`, `glusterfs`, `virtiofs`, `fuse`).
    #[must_use]
    pub const fn is_virtual_fuse(self) -> bool {
        matches!(
            self,
            Self::Cvmfs
                | Self::Gvfs
                | Self::SshFs
                | Self::GlusterFs
                | Self::VirtioFs
                | Self::FuseOther
        )
    }
}

impl fmt::Display for FsKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Locality and operational semantics of a mounted filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Locality {
    /// Node-local block storage (ext4, XFS, Btrfs, ZFS, F2FS, bcachefs).
    LocalDisk,
    /// Volatile RAM-backed filesystem (tmpfs, ramfs).
    Memory,
    /// Cluster-wide parallel filesystem (GPFS, Lustre, BeeGFS, CephFS, PanFS, WekaFS).
    NetworkParallel,
    /// Cluster or host shared network filesystem (NFS, CIFS/SMB, AFS, SSHFS, GlusterFS, VirtioFS, 9p).
    NetworkShared,
    /// CernVM-FS read-only content-addressed software distribution mount.
    ContentAddressedRo,
    /// Desktop virtual FUSE (`gvfsd-fuse`), lacking POSIX locks/rename/exec guarantees.
    VirtualDesktopFuse,
    /// Layered overlay filesystem.
    Overlay,
    /// Read-only compressed image (squashfs, EROFS).
    ReadOnlyImage,
    /// Unknown locality.
    Unknown,
}

impl Locality {
    /// Canonical lowercase label for logs and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalDisk => "local-disk",
            Self::Memory => "memory",
            Self::NetworkParallel => "network-parallel",
            Self::NetworkShared => "network-shared",
            Self::ContentAddressedRo => "content-addressed-ro",
            Self::VirtualDesktopFuse => "virtual-desktop-fuse",
            Self::Overlay => "overlay",
            Self::ReadOnlyImage => "read-only-image",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Locality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-filesystem capability and mount-flag profile returned by [`probe_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsProfile {
    /// Identified filesystem type.
    pub kind: FsKind,
    /// Operational locality class.
    pub locality: Locality,
    /// Raw kernel `statfs.f_type` magic number (0 on non-Linux).
    pub magic: u64,
    /// True when mounted read-only (`ST_RDONLY`) or inherently read-only.
    pub readonly: bool,
    /// True when mounted `noexec` (`ST_NOEXEC`).
    pub noexec: bool,
    /// True when `ioctl(FICLONE)` copy-on-write reflinks may succeed.
    pub supports_ficlone: bool,
    /// True when `AT_STATX_DONT_SYNC` avoids expensive metadata RPCs (Lustre, GPFS, NFS, and CVMFS).
    pub prefer_dont_sync_statx: bool,
    /// Recommended streaming I/O buffer size in bytes.
    pub recommended_chunk_bytes: usize,
}

impl FsProfile {
    /// True for any cluster-shared or desktop-virtual filesystem that must not
    /// be mistaken for node-local scratch storage.
    #[must_use]
    pub const fn is_shared_or_virtual(self) -> bool {
        matches!(
            self.locality,
            Locality::NetworkParallel
                | Locality::NetworkShared
                | Locality::ContentAddressedRo
                | Locality::VirtualDesktopFuse
        )
    }

    /// True when backed by node-local block storage.
    #[must_use]
    pub const fn is_local_disk(self) -> bool {
        matches!(self.locality, Locality::LocalDisk)
    }

    /// True when the mount cannot safely host an EasyBuild build/staging workspace.
    #[must_use]
    pub const fn is_unsafe_build_tmpdir(self) -> bool {
        self.readonly
            || self.noexec
            || matches!(
                self.locality,
                Locality::VirtualDesktopFuse
                    | Locality::ContentAddressedRo
                    | Locality::ReadOnlyImage
            )
    }

    /// Validate that `path` is safe to use as `EASYBUILD_TMPDIR`, returning a
    /// preflight exit code and diagnostic message on failure.
    pub fn check_build_tmpdir(self, path: &Path) -> Result<(), (i32, String)> {
        let display = path.display();
        if self.readonly {
            return Err((
                41,
                format!(
                    "EASYBUILD_TMPDIR '{display}' is mounted read-only ({})",
                    self.kind
                ),
            ));
        }
        if self.noexec {
            return Err((
                44,
                format!(
                    "EASYBUILD_TMPDIR '{display}' is mounted noexec ({})",
                    self.kind
                ),
            ));
        }
        if self.locality == Locality::VirtualDesktopFuse {
            return Err((
                44,
                format!(
                    "EASYBUILD_TMPDIR '{display}' is on a {} virtual desktop FUSE mount, unsuitable for builds",
                    self.kind
                ),
            ));
        }
        Ok(())
    }
}

impl fmt::Display for FsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.kind, self.locality)?;
        if self.readonly {
            f.write_str(",ro")?;
        }
        if self.noexec {
            f.write_str(",noexec")?;
        }
        Ok(())
    }
}

/// Live CernVM-FS client telemetry read directly via `getxattr(2)` on a
/// mounted repository directory (no `cvmfs_config` subprocess).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvmfsTelemetry {
    /// Loaded catalog revision (`user.revision`).
    pub revision: Option<u64>,
    /// Client version string (`user.version`).
    pub version: Option<String>,
    /// Repository FQRN (`user.fqrn`).
    pub fqrn: Option<String>,
    /// Active HTTP proxy (`user.proxy`).
    pub proxy: Option<String>,
    /// Active Stratum-1 host (`user.host`).
    pub host: Option<String>,
    /// Cumulative I/O error count (`user.nioerr`).
    pub io_errors: Option<u64>,
    /// Loaded catalog count (`user.nclg`).
    pub loaded_catalogs: Option<u64>,
}

impl CvmfsTelemetry {
    /// True when at least one CVMFS virtual xattr was populated.
    #[must_use]
    pub fn has_any(&self) -> bool {
        self.revision.is_some()
            || self.version.is_some()
            || self.fqrn.is_some()
            || self.proxy.is_some()
            || self.host.is_some()
            || self.io_errors.is_some()
            || self.loaded_catalogs.is_some()
    }

    /// True when CernVM-FS recorded any client I/O errors (`user.nioerr > 0`).
    #[must_use]
    pub const fn has_io_errors(&self) -> bool {
        matches!(self.io_errors, Some(n) if n > 0)
    }
}

impl fmt::Display for CvmfsTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut sep = |f: &mut fmt::Formatter<'_>| -> fmt::Result {
            if first {
                first = false;
                Ok(())
            } else {
                f.write_str(", ")
            }
        };
        if let Some(rev) = self.revision {
            sep(f)?;
            write!(f, "revision={rev}")?;
        }
        if let Some(ver) = &self.version {
            sep(f)?;
            write!(f, "version={ver}")?;
        }
        if let Some(proxy) = &self.proxy {
            sep(f)?;
            write!(f, "proxy={proxy}")?;
        }
        if let Some(nclg) = self.loaded_catalogs {
            sep(f)?;
            write!(f, "catalogs={nclg}")?;
        }
        if let Some(err) = self.io_errors {
            sep(f)?;
            write!(f, "io_errors={err}")?;
        }
        Ok(())
    }
}

/// Classify a Linux `statfs.f_type` magic number into an [`FsKind`].
#[must_use]
pub const fn classify_magic(magic: u64) -> FsKind {
    match magic {
        0xEF53 => FsKind::Ext4,
        0x5846_5342 => FsKind::Xfs,
        0x9123_683E => FsKind::Btrfs,
        0xF2F5_2010 => FsKind::F2fs,
        0x2FC1_2FC1 => FsKind::Zfs,
        0xCA45_1A4E => FsKind::Bcachefs,
        0x0102_1994 => FsKind::Tmpfs,
        0x8584_58F6 => FsKind::Ramfs,
        0x794C_7630 => FsKind::OverlayFs,
        0x7371_7368 => FsKind::SquashFs,
        0xE0F5_E1E2 => FsKind::EroFs,
        0x4750_4653 => FsKind::Gpfs,
        0x0BD0_0BD0 => FsKind::Lustre,
        0x1983_0326 => FsKind::BeeGfs,
        0x00C3_6400 => FsKind::Ceph,
        0xAAD7_AAEA => FsKind::PanFs,
        0x0000_6969 => FsKind::Nfs,
        0xFF53_4D42 | 0xFE53_4D42 | 0x517B => FsKind::Cifs,
        0x5346_414F => FsKind::Afs,
        0x0102_1997 => FsKind::V9fs,
        0x6573_5546 => FsKind::FuseOther,
        _ => FsKind::Unknown,
    }
}

/// Disambiguate a mount entry's `(fstype, source, mountpoint)` — essential for
/// FUSE mounts (`FUSE_SUPER_MAGIC`) such as CVMFS, GVFS, SSHFS, WekaFS, CephFS.
#[must_use]
pub fn classify_mount(fstype: &str, source: &str, mountpoint: &str) -> FsKind {
    if fstype.contains("cvmfs")
        || ((fstype == "fuse" || fstype.starts_with("fuse.")) && source == "cvmfs2")
    {
        return FsKind::Cvmfs;
    }
    if fstype.contains("gvfs")
        || source.contains("gvfsd-fuse")
        || mountpoint.ends_with("/gvfs")
        || mountpoint.contains("/gvfs/")
    {
        return FsKind::Gvfs;
    }
    match fstype {
        "ext4" | "ext3" | "ext2" => FsKind::Ext4,
        "xfs" => FsKind::Xfs,
        "btrfs" => FsKind::Btrfs,
        "f2fs" => FsKind::F2fs,
        "zfs" => FsKind::Zfs,
        "bcachefs" => FsKind::Bcachefs,
        "tmpfs" => FsKind::Tmpfs,
        "ramfs" => FsKind::Ramfs,
        "overlay" | "overlayfs" => FsKind::OverlayFs,
        "squashfs" => FsKind::SquashFs,
        "erofs" => FsKind::EroFs,
        "gpfs" | "mmfs" => FsKind::Gpfs,
        "lustre" => FsKind::Lustre,
        "beegfs" | "fhgfs" => FsKind::BeeGfs,
        "ceph" | "fuse.ceph" => FsKind::Ceph,
        "panfs" => FsKind::PanFs,
        "wekafs" | "fuse.wekafs" => FsKind::WekaFs,
        "nfs" | "nfs4" => FsKind::Nfs,
        "cifs" | "smb" | "smb2" | "smb3" => FsKind::Cifs,
        "afs" => FsKind::Afs,
        "9p" => FsKind::V9fs,
        "fuse.sshfs" => FsKind::SshFs,
        "fuse.glusterfs" | "glusterfs" => FsKind::GlusterFs,
        "virtiofs" => FsKind::VirtioFs,
        _ if fstype == "fuse" || fstype.starts_with("fuse.") => FsKind::FuseOther,
        _ => FsKind::Unknown,
    }
}

/// Build the default [`FsProfile`] for a known [`FsKind`].
#[must_use]
pub const fn profile_for(kind: FsKind, magic: u64, readonly: bool, noexec: bool) -> FsProfile {
    let locality = match kind {
        FsKind::Ext4
        | FsKind::Xfs
        | FsKind::Btrfs
        | FsKind::F2fs
        | FsKind::Zfs
        | FsKind::Bcachefs => Locality::LocalDisk,
        FsKind::Tmpfs | FsKind::Ramfs => Locality::Memory,
        FsKind::Gpfs
        | FsKind::Lustre
        | FsKind::BeeGfs
        | FsKind::Ceph
        | FsKind::PanFs
        | FsKind::WekaFs => Locality::NetworkParallel,
        FsKind::Nfs
        | FsKind::Cifs
        | FsKind::Afs
        | FsKind::V9fs
        | FsKind::SshFs
        | FsKind::GlusterFs
        | FsKind::VirtioFs => Locality::NetworkShared,
        FsKind::Cvmfs => Locality::ContentAddressedRo,
        FsKind::Gvfs => Locality::VirtualDesktopFuse,
        FsKind::OverlayFs => Locality::Overlay,
        FsKind::SquashFs | FsKind::EroFs => Locality::ReadOnlyImage,
        FsKind::FuseOther | FsKind::Unknown => Locality::Unknown,
    };
    let supports_ficlone = matches!(
        kind,
        FsKind::Btrfs
            | FsKind::Xfs
            | FsKind::Bcachefs
            | FsKind::Nfs
            | FsKind::Cifs
            | FsKind::OverlayFs
    );
    let prefer_dont_sync_statx = matches!(
        kind,
        FsKind::Gpfs
            | FsKind::Lustre
            | FsKind::BeeGfs
            | FsKind::Ceph
            | FsKind::PanFs
            | FsKind::WekaFs
            | FsKind::Nfs
            | FsKind::Cifs
            | FsKind::Cvmfs
            | FsKind::SquashFs
            | FsKind::EroFs
            | FsKind::SshFs
            | FsKind::GlusterFs
    );
    let recommended_chunk_bytes = match kind {
        FsKind::Gpfs | FsKind::Lustre | FsKind::BeeGfs | FsKind::PanFs | FsKind::WekaFs => {
            1024 * 1024
        }
        FsKind::Nfs | FsKind::Ceph | FsKind::Cifs | FsKind::Zfs => 512 * 1024,
        FsKind::Tmpfs | FsKind::Ramfs => 128 * 1024,
        _ => 256 * 1024,
    };
    let ro = readonly || matches!(kind, FsKind::Cvmfs | FsKind::SquashFs | FsKind::EroFs);
    FsProfile {
        kind,
        locality,
        magic,
        readonly: ro,
        noexec,
        supports_ficlone,
        prefer_dont_sync_statx,
        recommended_chunk_bytes,
    }
}

#[cfg(target_os = "linux")]
fn disambiguate_fuse_mount(path: &Path) -> Option<FsKind> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let target_str = canon.to_string_lossy();
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best_len = 0usize;
    let mut best_kind = None;
    for line in mountinfo.lines() {
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        let mut head_fields = head.split_whitespace();
        let Some(mp_raw) = head_fields.nth(4) else {
            continue;
        };
        let mp = unescape_mountinfo(mp_raw);
        let covers = mp == "/"
            || target_str == mp
            || (target_str.starts_with(mp.as_str())
                && target_str.as_bytes().get(mp.len()) == Some(&b'/'));
        if !covers || mp.len() < best_len {
            continue;
        }
        let mut tail_fields = tail.split_whitespace();
        let Some(fstype) = tail_fields.next() else {
            continue;
        };
        let source = tail_fields.next().unwrap_or("");
        best_len = mp.len();
        best_kind = Some(classify_mount(fstype, source, &mp));
    }
    best_kind
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let (a, b, c) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if (b'0'..=b'7').contains(&a)
                && (b'0'..=b'7').contains(&b)
                && (b'0'..=b'7').contains(&c)
            {
                let v = ((a - b'0') as u16) * 64 + ((b - b'0') as u16) * 8 + ((c - b'0') as u16);
                if v <= 0o377 {
                    out.push(v as u8);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Probe the filesystem backing `path` via `statfs(2)` (plus `/proc/self/mountinfo`
/// only when `FUSE_SUPER_MAGIC` needs disambiguation).
pub fn probe_path(path: &Path) -> io::Result<FsProfile> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
        let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `cpath` is a valid NUL-terminated string and `sfs` is valid writable memory.
        if unsafe { libc::statfs(cpath.as_ptr(), &mut sfs) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let magic = sfs.f_type as u64;
        let mut svfs: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `cpath` is a valid NUL-terminated string and `svfs` is valid writable memory.
        let (readonly, noexec) = if unsafe { libc::statvfs(cpath.as_ptr(), &mut svfs) } == 0 {
            let flags = svfs.f_flag;
            (
                (flags & libc::ST_RDONLY) != 0,
                (flags & libc::ST_NOEXEC) != 0,
            )
        } else {
            (false, false)
        };
        let mut kind = classify_magic(magic);
        if matches!(kind, FsKind::FuseOther | FsKind::Unknown) {
            if let Some(refined) = disambiguate_fuse_mount(path) {
                kind = refined;
            }
        }
        Ok(profile_for(kind, magic, readonly, noexec))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Ok(profile_for(FsKind::Unknown, 0, false, false))
    }
}

/// The kind of file system an open file is on, by its magic number alone.
#[must_use]
pub fn probe_file(file: &std::fs::File) -> FsKind {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // SAFETY: `statfs` is plain old data, and the descriptor and the buffer
        // are valid for the call.
        let magic = unsafe {
            let mut sfs: libc::statfs = std::mem::zeroed();
            if libc::fstatfs(file.as_raw_fd(), &mut sfs) != 0 {
                return FsKind::Unknown;
            }
            sfs.f_type as u64
        };
        classify_magic(magic)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        FsKind::Unknown
    }
}

#[cfg(target_os = "linux")]
fn getxattr_trimmed(cpath: &std::ffi::CStr, attr: &std::ffi::CStr) -> Option<String> {
    let mut buf = [0u8; 4096];
    // SAFETY: `cpath` and `attr` are NUL-terminated C strings; `buf` is valid writable memory.
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            attr.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    let slice = &buf[..n as usize];
    let text = String::from_utf8_lossy(slice);
    let trimmed = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Read live CernVM-FS client telemetry from `repo_path` via direct Linux
/// `getxattr(2)` calls (`user.revision`, `user.version`, `user.fqrn`,
/// `user.proxy`, `user.host`, `user.nioerr`, `user.nclg`).
///
/// Returns `None` when `repo_path` exposes none of those virtual attributes.
#[must_use]
pub fn read_cvmfs_telemetry(repo_path: &Path) -> Option<CvmfsTelemetry> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let cpath = CString::new(repo_path.as_os_str().as_bytes()).ok()?;
        let t = CvmfsTelemetry {
            revision: getxattr_trimmed(&cpath, c"user.revision").and_then(|s| s.parse().ok()),
            version: getxattr_trimmed(&cpath, c"user.version"),
            fqrn: getxattr_trimmed(&cpath, c"user.fqrn"),
            proxy: getxattr_trimmed(&cpath, c"user.proxy"),
            host: getxattr_trimmed(&cpath, c"user.host"),
            io_errors: getxattr_trimmed(&cpath, c"user.nioerr").and_then(|s| s.parse().ok()),
            loaded_catalogs: getxattr_trimmed(&cpath, c"user.nclg").and_then(|s| s.parse().ok()),
        };
        if t.has_any() {
            Some(t)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = repo_path;
        None
    }
}

/// Attempt an O(1) copy-on-write reflink (`ioctl(FICLONE)`) from `src` to `dst`
/// on Linux filesystems that support extent sharing (Btrfs, XFS reflink, NFSv4.2,
/// CIFS). Returns `Ok(true)` if cloned, `Ok(false)` when unsupported or cross-device.
pub fn try_reflink(src: &std::fs::File, dst: &std::fs::File) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // `Ioctl` is `c_ulong` on glibc and `c_int` on musl; the request fits in 31 bits.
        const FICLONE: libc::Ioctl = 0x4004_9409;
        // SAFETY: `FICLONE` takes `src_fd` as an integer argument on Linux.
        let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(
                libc::EOPNOTSUPP
                | libc::EXDEV
                | libc::EINVAL
                | libc::EBADF
                | libc::EISDIR
                | libc::ENOSYS,
            ) => Ok(false),
            _ => Err(err),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (src, dst);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_hpc_and_desktop_filesystems() {
        assert_eq!(classify_magic(0x4750_4653), FsKind::Gpfs);
        assert_eq!(classify_magic(0x0BD0_0BD0), FsKind::Lustre);
        assert_eq!(classify_magic(0x9123_683E), FsKind::Btrfs);
        assert_eq!(classify_magic(0x5846_5342), FsKind::Xfs);
        assert_eq!(classify_magic(0x0102_1994), FsKind::Tmpfs);

        assert_eq!(
            classify_mount("fuse", "cvmfs2", "/cvmfs/software.eessi.io"),
            FsKind::Cvmfs
        );
        assert_eq!(
            classify_mount(
                "fuse.cvmfs",
                "software.eessi.io",
                "/cvmfs/software.eessi.io"
            ),
            FsKind::Cvmfs
        );
        assert_eq!(
            classify_mount("fuse.gvfsd-fuse", "gvfsd-fuse", "/run/user/1000/gvfs"),
            FsKind::Gvfs
        );
        assert_eq!(
            classify_mount("fuse.wekafs", "weka", "/mnt/weka"),
            FsKind::WekaFs
        );
        assert_eq!(
            classify_mount("virtiofs", "host", "/mnt/vm"),
            FsKind::VirtioFs
        );

        let gvfs = profile_for(FsKind::Gvfs, 0x6573_5546, false, false);
        assert!(gvfs.is_shared_or_virtual());
        assert!(gvfs.is_unsafe_build_tmpdir());

        let gpfs = profile_for(FsKind::Gpfs, 0x4750_4653, false, false);
        assert!(gpfs.is_shared_or_virtual());
        assert!(gpfs.prefer_dont_sync_statx);
        assert_eq!(gpfs.recommended_chunk_bytes, 1024 * 1024);

        let xfs = profile_for(FsKind::Xfs, 0x5846_5342, false, false);
        assert!(!xfs.is_shared_or_virtual());
        assert!(xfs.is_local_disk());
        assert!(xfs.supports_ficlone);
        assert!(!xfs.is_unsafe_build_tmpdir());
        assert!(xfs.check_build_tmpdir(Path::new("/tmp/eb")).is_ok());
        assert_eq!(xfs.to_string(), "xfs (local-disk)");

        assert!(FsKind::Gpfs.is_parallel_hpc());
        assert!(FsKind::Gvfs.is_virtual_fuse());

        let ro_xfs = profile_for(FsKind::Xfs, 0x5846_5342, true, false);
        assert_eq!(
            ro_xfs.check_build_tmpdir(Path::new("/ro")).unwrap_err().0,
            41
        );
        assert_eq!(ro_xfs.to_string(), "xfs (local-disk),ro");

        let noexec_tmp = profile_for(FsKind::Tmpfs, 0x0102_1994, false, true);
        assert_eq!(
            noexec_tmp
                .check_build_tmpdir(Path::new("/nx"))
                .unwrap_err()
                .0,
            44
        );

        assert_eq!(
            gvfs.check_build_tmpdir(Path::new("/run/gvfs"))
                .unwrap_err()
                .0,
            44
        );

        let tel = CvmfsTelemetry {
            revision: Some(42),
            version: Some("2.11.5".into()),
            io_errors: Some(2),
            ..Default::default()
        };
        assert!(tel.has_io_errors());
        assert_eq!(tel.to_string(), "revision=42, version=2.11.5, io_errors=2");
    }

    #[test]
    fn probes_tmp_directory() {
        let prof = probe_path(Path::new("/tmp")).expect("statfs(/tmp)");
        assert_ne!(prof.kind, FsKind::Unknown);
        assert!(!prof.readonly);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_cvmfs_xattrs_when_present() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cpath = std::ffi::CString::new(dir.path().to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe {
            libc::setxattr(
                cpath.as_ptr(),
                c"user.revision".as_ptr(),
                b"34648".as_ptr().cast(),
                5,
                0,
            )
        };
        if rc != 0 {
            return; // tmpfs without user_xattr
        }
        let tel = read_cvmfs_telemetry(dir.path()).expect("telemetry");
        assert_eq!(tel.revision, Some(34648));
    }
}
