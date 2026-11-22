//! Paths encountered during a walk.

use std::cell::OnceCell;
use std::error::Error;
use std::ffi::OsStr;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, Metadata};
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use walkdir::DirEntry;

use super::Follow;

/// Wrapper for a directory entry.
#[derive(Debug)]
enum Entry {
    /// Wraps an explicit path and depth.
    Explicit(PathBuf, usize),
    /// Wraps a WalkDir entry and its depth below the original starting point.
    WalkDir(DirEntry, usize),
}

/// File types.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FileType {
    Unknown,
    Fifo,
    CharDevice,
    Directory,
    BlockDevice,
    Regular,
    Symlink,
    Socket,
}

impl FileType {
    pub fn is_dir(self) -> bool {
        self == Self::Directory
    }

    pub fn is_file(self) -> bool {
        self == Self::Regular
    }

    pub fn is_symlink(self) -> bool {
        self == Self::Symlink
    }
}

impl From<fs::FileType> for FileType {
    fn from(t: fs::FileType) -> Self {
        if t.is_dir() {
            return Self::Directory;
        }
        if t.is_file() {
            return Self::Regular;
        }
        if t.is_symlink() {
            return Self::Symlink;
        }

        #[cfg(unix)]
        {
            if t.is_fifo() {
                return Self::Fifo;
            }
            if t.is_char_device() {
                return Self::CharDevice;
            }
            if t.is_block_device() {
                return Self::BlockDevice;
            }
            if t.is_socket() {
                return Self::Socket;
            }
        }

        Self::Unknown
    }
}

/// Retain VFSI metadata directly rather than copying it into another schema.
#[cfg(all(target_os = "linux", feature = "vnfs"))]
pub type VfsMeta = vnfs::directory::Attrs;

#[cfg(all(target_os = "linux", feature = "vnfs"))]
fn system_time_parts(time: std::time::SystemTime) -> (i64, u32) {
    use std::time::UNIX_EPOCH;
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs() as i64, duration.subsec_nanos()),
        Err(error) => {
            let duration = error.duration();
            let seconds = duration.as_secs() as i64;
            if duration.subsec_nanos() == 0 {
                (-seconds, 0)
            } else {
                (-seconds - 1, 1_000_000_000 - duration.subsec_nanos())
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "vnfs"))]
impl From<vnfs::directory::FileType> for FileType {
    fn from(t: vnfs::directory::FileType) -> Self {
        match t {
            vnfs::directory::FileType::Regular => Self::Regular,
            vnfs::directory::FileType::Directory => Self::Directory,
            vnfs::directory::FileType::Symlink => Self::Symlink,
            vnfs::directory::FileType::BlockDevice => Self::BlockDevice,
            vnfs::directory::FileType::CharDevice => Self::CharDevice,
            vnfs::directory::FileType::Fifo => Self::Fifo,
            vnfs::directory::FileType::Socket => Self::Socket,
            vnfs::directory::FileType::Other(_) => Self::Unknown,
        }
    }
}

/// Metadata for a walked entry: either the kernel's `std::fs::Metadata` or the
/// fields carried by a VFSI/NFS directory listing.
#[derive(Clone, Debug)]
pub enum Meta {
    Std(Metadata),
    #[cfg(all(target_os = "linux", feature = "vnfs"))]
    Vfs(VfsMeta),
}

impl Meta {
    pub fn file_type(&self) -> FileType {
        match self {
            Self::Std(m) => m.file_type().into(),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v.file_type().into(),
        }
    }

    pub fn is_dir(&self) -> bool {
        self.file_type().is_dir()
    }

    pub fn is_file(&self) -> bool {
        self.file_type().is_file()
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type().is_symlink()
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> io::Result<u64> {
        match self {
            Self::Std(m) => Ok(m.len()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v.len().ok_or_else(|| {
                io::Error::new(ErrorKind::Unsupported, "file size was not supplied")
            }),
        }
    }

    /// `st_size`, mirroring `std::os::unix::fs::MetadataExt::size`.
    #[cfg(unix)]
    pub fn size(&self) -> io::Result<u64> {
        self.len()
    }

    #[cfg(unix)]
    pub fn mode(&self) -> io::Result<u32> {
        match self {
            Self::Std(m) => Ok(m.mode()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .mode()
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "mode was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn uid(&self) -> io::Result<u32> {
        match self {
            Self::Std(m) => Ok(m.uid()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .uid()
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "uid was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn gid(&self) -> io::Result<u32> {
        match self {
            Self::Std(m) => Ok(m.gid()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .gid()
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "gid was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn nlink(&self) -> io::Result<u64> {
        match self {
            Self::Std(m) => Ok(m.nlink()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .nlink()
                .map(u64::from)
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "nlink was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn ino(&self) -> io::Result<u64> {
        match self {
            Self::Std(m) => Ok(m.ino()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .file_id()
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "file_id was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn blocks(&self) -> io::Result<u64> {
        match self {
            Self::Std(m) => Ok(m.blocks()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .blocks()
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "blocks was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn dev(&self) -> io::Result<u64> {
        match self {
            Self::Std(m) => Ok(m.dev()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(_) => Err(io::Error::new(
                ErrorKind::Unsupported,
                "kernel device identity requires native metadata",
            )),
        }
    }

    #[cfg(unix)]
    pub fn atime(&self) -> io::Result<i64> {
        match self {
            Self::Std(m) => Ok(m.atime()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .accessed()
                .map(|t| system_time_parts(t).0)
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "accessed was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn atime_nsec(&self) -> io::Result<i64> {
        match self {
            Self::Std(m) => Ok(m.atime_nsec()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .accessed()
                .map(|t| i64::from(system_time_parts(t).1))
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "accessed was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn mtime(&self) -> io::Result<i64> {
        match self {
            Self::Std(m) => Ok(m.mtime()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .modified()
                .map(|t| system_time_parts(t).0)
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "modified was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn mtime_nsec(&self) -> io::Result<i64> {
        match self {
            Self::Std(m) => Ok(m.mtime_nsec()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .modified()
                .map(|t| i64::from(system_time_parts(t).1))
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "modified was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn ctime(&self) -> io::Result<i64> {
        match self {
            Self::Std(m) => Ok(m.ctime()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .changed()
                .map(|t| system_time_parts(t).0)
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "changed was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn ctime_nsec(&self) -> io::Result<i64> {
        match self {
            Self::Std(m) => Ok(m.ctime_nsec()),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v
                .changed()
                .map(|t| i64::from(system_time_parts(t).1))
                .ok_or_else(|| io::Error::new(ErrorKind::Unsupported, "changed was not supplied")),
        }
    }

    #[cfg(unix)]
    pub fn permissions(&self) -> io::Result<Perms> {
        Ok(Perms(self.mode()? & 0o7777))
    }

    #[cfg(windows)]
    pub fn file_attributes(&self) -> u32 {
        use std::os::windows::fs::MetadataExt;
        match self {
            Self::Std(m) => m.file_attributes(),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(_) => 0,
        }
    }

    pub fn modified(&self) -> io::Result<SystemTime> {
        match self {
            Self::Std(m) => m.modified(),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v.modified().ok_or_else(|| {
                io::Error::new(ErrorKind::Unsupported, "modification time was not supplied")
            }),
        }
    }

    pub fn accessed(&self) -> io::Result<SystemTime> {
        match self {
            Self::Std(m) => m.accessed(),
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(v) => v.accessed().ok_or_else(|| {
                io::Error::new(ErrorKind::Unsupported, "access time was not supplied")
            }),
        }
    }

    pub fn created(&self) -> io::Result<SystemTime> {
        match self {
            Self::Std(m) => m.created(),
            // NFS does not expose a creation timestamp here.
            #[cfg(all(target_os = "linux", feature = "vnfs"))]
            Self::Vfs(_) => Err(io::Error::new(
                ErrorKind::Unsupported,
                "creation time is not available",
            )),
        }
    }
}

/// Permission bits extracted from an entry's metadata.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
pub struct Perms(u32);

#[cfg(unix)]
impl Perms {
    pub fn mode(self) -> u32 {
        self.0
    }
}

/// An error encountered while walking a file system.
#[derive(Clone, Debug)]
pub struct WalkError {
    /// The path that caused the error, if known.
    path: Option<PathBuf>,
    /// The depth below the root path, if known.
    depth: Option<usize>,
    /// The io::Error::raw_os_error(), if known.
    raw: Option<i32>,
}

impl WalkError {
    /// Get the path this error occurred on, if known.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Get the traversal depth when this error occurred, if known.
    pub fn depth(&self) -> Option<usize> {
        self.depth
    }

    /// Get the kind of I/O error.
    pub fn kind(&self) -> ErrorKind {
        io::Error::from(self).kind()
    }

    /// Check for ErrorKind::{NotFound,NotADirectory}.
    pub fn is_not_found(&self) -> bool {
        if self.kind() == ErrorKind::NotFound {
            return true;
        }

        // NotADirectory is nightly-only
        #[cfg(unix)]
        {
            if self.raw == Some(uucore::libc::ENOTDIR) {
                return true;
            }
        }

        false
    }

    /// Check for ErrorKind::FilesystemLoop.
    pub fn is_loop(&self) -> bool {
        #[cfg(unix)]
        return self.raw == Some(uucore::libc::ELOOP);

        #[cfg(not(unix))]
        return false;
    }
}

impl Display for WalkError {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        let ioe = io::Error::from(self);
        if let Some(path) = &self.path {
            write!(f, "{}: {}", path.display(), ioe)
        } else {
            write!(f, "{}", ioe)
        }
    }
}

impl Error for WalkError {}

impl From<io::Error> for WalkError {
    fn from(e: io::Error) -> Self {
        Self::from(&e)
    }
}

impl From<&io::Error> for WalkError {
    fn from(e: &io::Error) -> Self {
        Self {
            path: None,
            depth: None,
            raw: e.raw_os_error(),
        }
    }
}

impl From<walkdir::Error> for WalkError {
    fn from(e: walkdir::Error) -> Self {
        Self::from(&e)
    }
}

impl From<&walkdir::Error> for WalkError {
    fn from(e: &walkdir::Error) -> Self {
        Self {
            path: e.path().map(std::borrow::ToOwned::to_owned),
            depth: Some(e.depth()),
            raw: e.io_error().and_then(std::io::Error::raw_os_error),
        }
    }
}

impl From<WalkError> for io::Error {
    fn from(e: WalkError) -> Self {
        Self::from(&e)
    }
}

impl From<&WalkError> for io::Error {
    fn from(e: &WalkError) -> Self {
        e.raw
            .map_or_else(|| ErrorKind::Other.into(), Self::from_raw_os_error)
    }
}

/// A path encountered while walking a file system.
#[derive(Debug)]
pub struct WalkEntry {
    /// The wrapped path/dirent.
    inner: Entry,
    /// Whether to follow symlinks.
    follow: Follow,
    /// Cached metadata.
    meta: OnceCell<Result<Meta, WalkError>>,
    /// Native metadata shared by device and ownership lookups.
    #[cfg(unix)]
    native_metadata: OnceCell<Result<Meta, WalkError>>,
}

impl WalkEntry {
    /// Create a new WalkEntry for a specific file.
    pub fn new(path: impl Into<PathBuf>, depth: usize, follow: Follow) -> Self {
        Self {
            inner: Entry::Explicit(path.into(), depth),
            follow,
            meta: OnceCell::new(),
            #[cfg(unix)]
            native_metadata: OnceCell::new(),
        }
    }

    /// Create a WalkEntry whose metadata comes from a VFSI/NFS directory
    /// listing instead of a kernel `stat`.
    #[cfg(all(target_os = "linux", feature = "vnfs"))]
    pub fn from_vfs(path: impl Into<PathBuf>, depth: usize, follow: Follow, meta: VfsMeta) -> Self {
        Self {
            inner: Entry::Explicit(path.into(), depth),
            follow,
            meta: Ok(Meta::Vfs(meta)).into(),
            #[cfg(unix)]
            native_metadata: OnceCell::new(),
        }
    }

    /// Convert a [walkdir::DirEntry] to a [WalkEntry].  Errors due to broken symbolic links will be
    /// converted to valid entries, but other errors will be propagated.
    pub fn from_walkdir(
        result: walkdir::Result<DirEntry>,
        follow: Follow,
    ) -> Result<Self, WalkError> {
        Self::from_walkdir_at_depth(result, follow, 0)
    }

    pub(crate) fn from_walkdir_at_depth(
        result: walkdir::Result<DirEntry>,
        follow: Follow,
        offset: usize,
    ) -> Result<Self, WalkError> {
        let result = result.map_err(|error| {
            let mut error = WalkError::from(error);
            error.depth = error.depth.map(|depth| depth + offset);
            error
        });

        match result {
            Ok(entry) => {
                let depth = entry.depth() + offset;
                let ret = if depth == 0 && follow != Follow::Never {
                    // DirEntry::file_type() is wrong for root symlinks when follow_root_links is set
                    Self::new(entry.path(), 0, follow)
                } else {
                    Self {
                        inner: Entry::WalkDir(entry, depth),
                        follow,
                        meta: OnceCell::new(),
                        #[cfg(unix)]
                        native_metadata: OnceCell::new(),
                    }
                };
                Ok(ret)
            }
            Err(e) if e.is_not_found() => {
                // Detect broken symlinks and replace them with explicit entries
                if let (Some(path), Some(depth)) = (e.path(), e.depth()) {
                    if let Ok(meta) = path.symlink_metadata() {
                        return Ok(Self {
                            inner: Entry::Explicit(path.into(), depth),
                            follow: Follow::Never,
                            meta: Ok(Meta::Std(meta)).into(),
                            #[cfg(unix)]
                            native_metadata: OnceCell::new(),
                        });
                    }
                }

                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Get the path to this entry.
    pub fn path(&self) -> &Path {
        match &self.inner {
            Entry::Explicit(path, _) => path.as_path(),
            Entry::WalkDir(ent, _) => ent.path(),
        }
    }

    /// Get the path to this entry.
    pub fn into_path(self) -> PathBuf {
        match self.inner {
            Entry::Explicit(path, _) => path,
            Entry::WalkDir(ent, _) => ent.into_path(),
        }
    }

    /// Get the name of this entry.
    pub fn file_name(&self) -> &OsStr {
        match &self.inner {
            Entry::Explicit(path, _) => {
                // Path::file_name() only works if the last component is normal
                path.components()
                    .next_back()
                    .map_or_else(|| path.as_os_str(), std::path::Component::as_os_str)
            }
            Entry::WalkDir(ent, _) => ent.file_name(),
        }
    }

    /// Get the depth of this entry below the root.
    pub fn depth(&self) -> usize {
        match &self.inner {
            Entry::Explicit(_, depth) => *depth,
            Entry::WalkDir(_, depth) => *depth,
        }
    }

    /// Get whether symbolic links are followed for this entry.
    pub fn follow(&self) -> bool {
        self.follow.follow_at_depth(self.depth())
    }

    #[cfg(unix)]
    pub fn device(&self) -> Result<u64, WalkError> {
        self.metadata_field(Meta::dev)
    }

    #[cfg(unix)]
    pub fn uid(&self) -> Result<u32, WalkError> {
        self.metadata_field(Meta::uid)
    }

    #[cfg(unix)]
    pub fn gid(&self) -> Result<u32, WalkError> {
        self.metadata_field(Meta::gid)
    }

    #[cfg(unix)]
    fn metadata_field<T>(&self, read: impl Fn(&Meta) -> io::Result<T>) -> Result<T, WalkError> {
        let metadata = self.metadata()?;
        match read(metadata) {
            Ok(value) => Ok(value),
            Err(error) if error.kind() == ErrorKind::Unsupported => {
                // A server may omit an attribute or supply an unmappable owner.
                // Defer the kernel lookup until a matcher actually asks for it.
                let native = self
                    .native_metadata
                    .get_or_init(|| self.get_metadata())
                    .as_ref()
                    .map_err(Clone::clone)?;
                read(native).map_err(WalkError::from)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Get the metadata on a cache miss.
    fn get_metadata(&self) -> Result<Meta, WalkError> {
        self.follow.metadata_at_depth(self.path(), self.depth())
    }

    /// Get the metadata for this entry, following symbolic links if appropriate.
    /// Multiple calls to this function will cache and re-use the same metadata.
    pub fn metadata(&self) -> Result<&Meta, WalkError> {
        let result = self.meta.get_or_init(|| match &self.inner {
            Entry::Explicit(_, _) => self.get_metadata(),
            Entry::WalkDir(ent, _) => Ok(Meta::Std(ent.metadata()?)),
        });
        result.as_ref().map_err(std::clone::Clone::clone)
    }

    /// Get the file type of this entry.
    pub fn file_type(&self) -> FileType {
        match &self.inner {
            Entry::Explicit(_, _) => self.metadata().map_or(FileType::Unknown, Meta::file_type),
            Entry::WalkDir(ent, _) => ent.file_type().into(),
        }
    }

    /// Check whether this entry is a symbolic link, regardless of whether links
    /// are being followed.
    pub fn path_is_symlink(&self) -> bool {
        match &self.inner {
            Entry::Explicit(path, _) => {
                if self.follow() {
                    path.symlink_metadata()
                        .is_ok_and(|m| m.file_type().is_symlink())
                } else {
                    self.file_type().is_symlink()
                }
            }
            Entry::WalkDir(ent, _) => ent.path_is_symlink(),
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "vnfs"))]
mod vfsi_metadata_tests {
    use super::*;
    use vnfs::directory::{Attributes, AttrsOptions};
    use vnfs::files::VfsiExt;
    use vnfs::posix::Posix;

    #[test]
    fn absent_integer_fields_and_device_identity_are_not_zero() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file");
        std::fs::write(&path, b"").unwrap();
        let fs = Posix::new(root.path()).unwrap();
        let attrs = fs
            .attrs_with_options("/file", AttrsOptions::new().with_fields(Attributes::MODE))
            .unwrap();
        let entry = WalkEntry::from_vfs(&path, 0, Follow::Never, attrs);
        let metadata = entry.metadata().unwrap();
        for missing in [
            metadata.uid().map(u64::from),
            metadata.gid().map(u64::from),
            metadata.ino(),
            metadata.nlink(),
            metadata.blocks(),
            metadata.dev(),
        ] {
            assert_eq!(missing.unwrap_err().kind(), ErrorKind::Unsupported);
        }
        assert_eq!(metadata.ctime().unwrap_err().kind(), ErrorKind::Unsupported);
        assert_eq!(
            entry.device().unwrap(),
            std::fs::symlink_metadata(&path).unwrap().dev()
        );
    }

    #[test]
    fn native_device_is_reused_after_the_first_predicate() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file");
        std::fs::write(&path, b"").unwrap();
        let fs = Posix::new(root.path()).unwrap();
        let attrs = fs
            .attrs_with_options("/file", AttrsOptions::new().with_fields(Attributes::MODE))
            .unwrap();
        let entry = WalkEntry::from_vfs(&path, 0, Follow::Never, attrs);
        let device = entry.device().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(entry.device().unwrap(), device);
    }

    #[test]
    fn native_device_failure_is_cached_for_the_same_entry() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file");
        std::fs::write(&path, b"").unwrap();
        let fs = Posix::new(root.path()).unwrap();
        let attrs = fs
            .attrs_with_options("/file", AttrsOptions::new().with_fields(Attributes::MODE))
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        let entry = WalkEntry::from_vfs(&path, 0, Follow::Never, attrs.clone());
        assert!(entry.device().is_err());
        std::fs::write(&path, b"").unwrap();
        assert!(
            entry.device().is_err(),
            "one entry must reuse its native lookup failure"
        );
        let fresh = WalkEntry::from_vfs(&path, 0, Follow::Never, attrs);
        assert_eq!(
            fresh.device().unwrap(),
            std::fs::symlink_metadata(&path).unwrap().dev()
        );
    }

    #[test]
    fn omitted_ownership_uses_actual_ids_instead_of_zero() {
        use super::super::{
            build_top_level_matcher,
            group::{GroupMatcher, NoGroupMatcher},
            stat::InodeMatcher,
            user::{NoUserMatcher, UserMatcher},
            ComparableValue, Matcher,
        };
        use crate::find::{tests::FakeDependencies, Config};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("file");
        std::fs::write(&path, b"").unwrap();
        let fs = Posix::new(root.path()).unwrap();
        let attrs = fs
            .attrs_with_options("/file", AttrsOptions::new().with_fields(Attributes::MODE))
            .unwrap();
        let native = path.symlink_metadata().unwrap();
        let entry = WalkEntry::from_vfs(&path, 0, Follow::Never, attrs.clone());
        let deps = FakeDependencies::new();
        let mut io = deps.new_matcher_io();
        assert!(UserMatcher::from_uid(native.uid()).matches(&entry, &mut io));
        std::fs::remove_file(&path).unwrap();
        assert!(GroupMatcher::from_gid(native.gid()).matches(&entry, &mut io));
        assert_eq!(entry.device().unwrap(), native.dev());

        let vanished = WalkEntry::from_vfs(&path, 0, Follow::Never, attrs);
        assert!(vanished.file_type().is_file());
        let uid = native.uid().to_string();
        let expression = build_top_level_matcher(
            &["-name", "file", "-print", "-o", "-uid", &uid],
            &mut Config::default(),
        )
        .unwrap();
        assert!(expression.matches(&vanished, &mut io));
        assert!(vanished.native_metadata.get().is_none());
        assert_eq!(vanished.uid().unwrap_err().kind(), ErrorKind::NotFound);
        assert!(!UserMatcher::from_uid(native.uid()).matches(&vanished, &mut io));
        assert!(!NoUserMatcher {}.matches(&vanished, &mut io));
        assert!(!NoGroupMatcher {}.matches(&vanished, &mut io));
        let missing = WalkEntry::new(path, 0, Follow::Never);
        assert!(NoUserMatcher {}.matches(&missing, &mut io));
        assert!(NoGroupMatcher {}.matches(&missing, &mut io));
        assert!(!InodeMatcher::new(ComparableValue::EqualTo(0)).matches(&entry, &mut io));
    }

    #[test]
    fn direct_size_matchers_reject_missing_size_and_accept_empty_files() {
        use super::super::{empty::EmptyMatcher, size::SizeMatcher, ComparableValue, Matcher};
        use crate::find::tests::FakeDependencies;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("empty"), b"").unwrap();
        let fs = Posix::new(root.path()).unwrap();
        let deps = FakeDependencies::new();
        let mut matcher_io = super::super::MatcherIO::new(&deps);
        let empty = EmptyMatcher::new();
        let size = SizeMatcher::new(ComparableValue::EqualTo(0), "c").unwrap();
        for (fields, expected) in [
            (Attributes::MODE, false),
            (Attributes::MODE | Attributes::SIZE, true),
        ] {
            let metadata = fs
                .attrs_with_options("/empty", AttrsOptions::new().with_fields(fields))
                .unwrap();
            let entry = WalkEntry::from_vfs("typed/empty", 1, Follow::Never, metadata);
            assert_eq!(empty.matches(&entry, &mut matcher_io), expected);
            assert_eq!(size.matches(&entry, &mut matcher_io), expected);
        }
    }

    #[test]
    fn direct_metadata_keeps_missing_timestamps_missing_instead_of_epoch() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"hello").unwrap();
        let fs = Posix::new(root.path()).unwrap();
        let metadata = fs
            .attrs_with_options("/file", AttrsOptions::new().with_fields(Attributes::MODE))
            .unwrap();
        let entry = WalkEntry::from_vfs("typed/file", 1, Follow::Never, metadata);
        let cached = entry.metadata().unwrap();
        assert!(cached.is_file());
        assert_eq!(cached.len().unwrap_err().kind(), ErrorKind::Unsupported);
        assert_eq!(
            cached.modified().unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            cached.accessed().unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        let full = Meta::Vfs(
            fs.attrs_with_options(
                "/file",
                AttrsOptions::new().with_fields(Attributes::stat() | Attributes::MTIME),
            )
            .unwrap(),
        );
        assert_eq!(full.len().unwrap(), 5);
        assert_eq!(
            full.modified().unwrap(),
            std::fs::metadata(root.path().join("file"))
                .unwrap()
                .modified()
                .unwrap()
        );
    }
}
