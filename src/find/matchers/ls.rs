// This file is part of the uutils findutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.
use std::{
    fs::File,
    io::{stderr, Write},
};

use super::{Matcher, MatcherIO, StdoutErrors, WalkEntry};

#[cfg(windows)]
fn format_permissions(file_attributes: u32) -> String {
    let mut attributes = Vec::new();

    // https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants
    if file_attributes & 0x0001 != 0 {
        attributes.push("read-only");
    }
    if file_attributes & 0x0002 != 0 {
        attributes.push("hidden");
    }
    if file_attributes & 0x0004 != 0 {
        attributes.push("system");
    }
    if file_attributes & 0x0020 != 0 {
        attributes.push("archive");
    }
    if file_attributes & 0x0040 != 0 {
        attributes.push("compressed");
    }
    if file_attributes & 0x0080 != 0 {
        attributes.push("offline");
    }

    attributes.join(", ")
}

pub struct Ls {
    output_file: Option<File>,
    stdout_errors: StdoutErrors,
}

impl Ls {
    fn format_last_modified(metadata: &std::fs::Metadata) -> String {
        metadata
            .modified()
            .ok()
            .and_then(|t| jiff::Timestamp::try_from(t).ok())
            .map(|ts| {
                ts.to_zoned_datetime(jiff::tz::TimeZone::system())
                    .strftime("%b %e %H:%M")
                    .to_string()
            })
            .unwrap_or_default()
    }

    pub fn new(output_file: Option<File>) -> Self {
        Self {
            output_file,
            stdout_errors: StdoutErrors::default(),
        }
    }

    pub fn with_stdout_errors(mut self, stdout_errors: StdoutErrors) -> Self {
        self.stdout_errors = stdout_errors;
        self
    }

    #[cfg(unix)]
    fn print(
        &self,
        file_info: &WalkEntry,
        matcher_io: &mut MatcherIO,
        mut out: impl Write,
        print_error_message: bool,
    ) {
        let metadata = file_info.metadata().unwrap();

        let (inode_number, nlink, uid, gid, mode, blocks) = match (|| -> std::io::Result<_> {
            Ok((
                metadata.ino()?,
                metadata.nlink()?,
                file_info.uid()?,
                file_info.gid()?,
                metadata.mode()?,
                metadata.blocks()?,
            ))
        })() {
            Ok(values) => values,
            Err(error) => {
                let _ = writeln!(
                    &mut stderr(),
                    "Error getting metadata for {}: {error}",
                    file_info.path().display()
                );
                matcher_io.set_exit_code(1);
                return;
            }
        };
        let size = match metadata.size() {
            Ok(size) => size,
            Err(error) => {
                let _ = writeln!(
                    &mut stderr(),
                    "Error getting size for {}: {error}",
                    file_info.path().display()
                );
                matcher_io.set_exit_code(1);
                return;
            }
        };
        // st_blocks counts 512-byte units; -ls shows 1 KiB ones
        let number_of_blocks = blocks.div_ceil(2);
        let permission = uucore::fs::display_permissions_unix(mode, true);
        let user = super::names::user_name(uid);
        let group = super::names::group_name(gid);
        // Device nodes show their major and minor numbers in the size column.
        let rdev = match metadata.file_type() {
            super::FileType::CharDevice | super::FileType::BlockDevice => {
                use std::os::unix::fs::MetadataExt;
                match metadata {
                    super::Meta::Std(metadata) => Some(metadata.rdev()),
                    #[cfg(all(target_os = "linux", feature = "vnfs"))]
                    super::Meta::Vfs(metadata) => metadata.device_id().or_else(|| {
                        std::fs::symlink_metadata(file_info.path())
                            .ok()
                            .map(|metadata| metadata.rdev())
                    }),
                }
            } else {
                number_of_blocks + (4 - (remainder))
            }
        };
        let permission =
            { format_permissions(metadata.permissions().mode() as uucore::libc::mode_t) };
        let hard_links = metadata.nlink();
        // Fall back to the numeric id when the uid/gid has no passwd/group entry
        // (unmapped owner) — matching GNU find, which never crashes. uucore::entries
        // serializes the non-thread-safe getpwuid/getgrgid behind a mutex.
        let user =
            uucore::entries::uid2usr(metadata.uid()).unwrap_or_else(|_| metadata.uid().to_string());
        let group =
            uucore::entries::gid2grp(metadata.gid()).unwrap_or_else(|_| metadata.gid().to_string());
        let last_modified = {
            let system_time = metadata.modified().unwrap();
            let now_utc: DateTime<chrono::Utc> = system_time.into();
            now_utc.format("%b %e %H:%M")
        };
        let last_modified = Self::format_last_modified(metadata);
        let mut path = file_info.path().to_string_lossy().into_owned();
        if file_info.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(file_info.path()) {
                path.push_str(" -> ");
                path.push_str(&target.to_string_lossy());
            }
        }

        match writeln!(
            out,
            "{:>9} {:>6} {:<10} {:>3} {:<8} {:<8} {:>8} {} {}",
            inode_number,
            number_of_blocks,
            permission,
            nlink,
            user,
            group,
            size,
            last_modified,
            path,
        ) {
            Ok(_) => {}
            Err(e) => {
                if print_error_message {
                    writeln!(
                        &mut stderr(),
                        "Error writing {:?} for {}",
                        file_info.path().to_string_lossy(),
                        e
                    )
                    .unwrap();
                    matcher_io.set_exit_code(1);
                } else {
                    self.stdout_errors.handle(&e, matcher_io);
                }
            }
        }
    }

    #[cfg(not(unix))]
    fn print(
        &self,
        file_info: &WalkEntry,
        matcher_io: &mut MatcherIO,
        mut out: impl Write,
        print_error_message: bool,
    ) {
        // Non-Unix targets (Windows, wasm, ...) don't expose inode, owner,
        // group or Unix permission bits, so those columns are left blank.
        let metadata = file_info.metadata().unwrap();

        let inode_number = 0;
        let size = metadata
            .len()
            .expect("standard metadata always supplies size");
        let number_of_blocks = {
            let number_of_blocks = size / 1024;
            let remainder = number_of_blocks % 4;
            if remainder == 0 {
                if number_of_blocks == 0 {
                    4
                } else {
                    number_of_blocks
                }
            } else {
                number_of_blocks + (4 - remainder)
            }
        };
        #[cfg(windows)]
        let permission = format_permissions(metadata.file_attributes());
        #[cfg(not(windows))]
        let permission = "?---------";
        let hard_links = 0;
        let user = 0;
        let group = 0;
        let last_modified = Self::format_last_modified(metadata);
        let path = file_info.path().to_string_lossy();

        match writeln!(
            out,
            "{:>9} {:>6} {:<10} {:>3} {:<8} {:<8} {:>8} {} {}",
            inode_number,
            number_of_blocks,
            permission,
            hard_links,
            user,
            group,
            size,
            last_modified,
            path,
        ) {
            Ok(_) => {}
            Err(e) => {
                if print_error_message {
                    writeln!(
                        &mut stderr(),
                        "Error writing {:?} for {}",
                        file_info.path().to_string_lossy(),
                        e
                    )
                    .unwrap();
                    matcher_io.set_exit_code(1);
                } else {
                    self.stdout_errors.handle(&e, matcher_io);
                }
            }
        }
    }
}

impl Matcher for Ls {
    #[cfg(all(target_os = "linux", feature = "vnfs"))]
    fn metadata_fields(&self) -> vnfs::directory::Attributes {
        use vnfs::directory::Attributes;
        Attributes::stat()
            | Attributes::BLOCKS
            | Attributes::UID
            | Attributes::GID
            | Attributes::MTIME
            | Attributes::RDEV
    }

    fn matches(&self, file_info: &WalkEntry, matcher_io: &mut MatcherIO) -> bool {
        if let Some(file) = &self.output_file {
            self.print(file_info, matcher_io, file, true);
        } else {
            self.print(
                file_info,
                matcher_io,
                &mut *matcher_io.deps.get_output().borrow_mut(),
                false,
            );
        }
        true
    }

    fn has_side_effects(&self) -> bool {
        true
    }
}
