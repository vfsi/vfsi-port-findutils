//! Incremental VFSI traversal. Pruning runs before reading a directory;
//! once matching has begun, failures never replay side effects via walkdir.
use super::matchers::WalkEntry;
use super::{Config, Dependencies, EntryDecision, Follow};
use std::io::{self, ErrorKind};
use std::path::Path;
use vnfs::directory::{
    Attributes, Attrs, AttrsOptions, CursorListing, DepthLimit, DirEntry, DirectoryCursor,
};
use vnfs::error::{native_status, transport_kind, StatusCode};
use vnfs::files::{ResourceLimits, ScalarExt, Vfsi, VfsiExt};
use vnfs::helpers::{OperandPaths, ResolvePath};
use vnfs::nfs::NfsBuilder;
use vnfs::posix::Posix;

pub enum Backend {
    Posix,
    Nfs,
}

pub fn selected() -> Option<Backend> {
    match std::env::var("VNFS_IMPL").as_deref() {
        Ok("local" | "dummy") => Some(Backend::Posix),
        Ok("nfs") => Some(Backend::Nfs),
        _ => None,
    }
}

pub fn supports(config: &Config, deps: &dyn Dependencies, fields: Attributes) -> bool {
    // A regular stdout or stderr file can alias an entry via a hard link.
    // Output and diagnostics can change fields already cached by VFSI.
    let may_read_written_metadata = fields
        .intersects(Attributes::SIZE | Attributes::BLOCKS | Attributes::CTIME | Attributes::MTIME);
    config.follow == Follow::Never
        && !config.same_file_system
        && !config.uses_delete
        && !config.may_modify_files
        && !config.interactive_exec
        // Directory scans and matcher operations such as read_link can
        // update atime after the listing snapshot. Birth time also lacks a VFS field.
        && !config.needs_native_timestamps
        && !(may_read_written_metadata
            && deps.standard_streams_use_regular_file(config.uses_stdout))
}

pub fn visit(
    backend: Backend,
    dir: &str,
    config: &Config,
    fields: Attributes,
    callback: impl FnMut(WalkEntry) -> EntryDecision,
    on_error: impl FnMut(&Path, usize, &io::Error),
) -> Option<io::Result<()>> {
    let typed = Path::new(dir);
    let (base, vroot) = ResolvePath::NoFollow.split_operand(typed).ok()?;
    // Find's CLI depth is independent of the VFSI default depth budget.
    let limits = ResourceLimits::default().with_max_walk_depth(DepthLimit::unlimited());
    match backend {
        Backend::Posix => Some(visit_backend(
            &Posix::new(&base).ok()?.with_limits(limits),
            typed,
            &vroot,
            config,
            fields,
            callback,
            on_error,
        )),
        Backend::Nfs => Some(visit_backend(
            &NfsBuilder::from_mount(&base)
                .ok()?
                .limits(limits)
                .connect()
                .ok()?,
            typed,
            &vroot,
            config,
            fields,
            callback,
            on_error,
        )),
    }
}

/// Follow the native walk under an over-budget directory. Its root was
/// admitted by the caller and is excluded from matching in both visit orders.
fn visit_native_children(
    path: &Path,
    depth: usize,
    config: &Config,
    callback: &mut impl FnMut(WalkEntry) -> EntryDecision,
    on_error: &mut impl FnMut(&Path, usize, &io::Error),
) -> bool {
    let mut walker = walkdir::WalkDir::new(path)
        .follow_root_links(false)
        .contents_first(config.depth_first)
        .max_depth(config.max_depth - depth)
        .min_depth(config.min_depth.saturating_sub(depth).max(1));
    if config.sorted_output {
        walker = walker.sort_by(|a, b| a.file_name().cmp(b.file_name()));
    }
    let mut entries = walker.into_iter();
    while let Some(entry) = entries.next() {
        match WalkEntry::from_walkdir_at_depth(entry, Follow::Never, depth) {
            Ok(entry) => match callback(entry) {
                EntryDecision::Stop => return true,
                EntryDecision::Prune if !config.depth_first => entries.skip_current_dir(),
                _ => {}
            },
            Err(error) => on_error(
                error.path().unwrap_or(path),
                error.depth().unwrap_or(depth),
                &io::Error::from(&error),
            ),
        }
    }
    false
}

struct PendingEntry {
    entry: DirEntry,
    depth: usize,
    seed: Option<DirectoryCursor>,
    leaving: bool,
}

fn emit_entry(
    paths: &OperandPaths<'_>,
    config: &Config,
    depth: usize,
    path: &Path,
    attrs: Attrs,
    callback: &mut impl FnMut(WalkEntry) -> EntryDecision,
) -> io::Result<EntryDecision> {
    if depth < config.min_depth || depth > config.max_depth {
        return Ok(EntryDecision::Continue);
    }
    Ok(callback(WalkEntry::from_vfs(
        paths.render(path)?,
        depth,
        Follow::Never,
        attrs,
    )))
}

fn visit_backend<C: Vfsi>(
    client: &C,
    typed: &Path,
    vroot: &Path,
    config: &Config,
    fields: Attributes,
    mut callback: impl FnMut(WalkEntry) -> EntryDecision,
    mut on_error: impl FnMut(&Path, usize, &io::Error),
) -> io::Result<()> {
    let limits = client.limits();
    let options = limits
        .directory_options()
        .with_fields(fields)
        .with_allow_symlink_components(false);
    let root = client.attrs_with(vroot, AttrsOptions::nofollow(options.fields()))?;
    let paths = OperandPaths::new(typed, vroot);
    let mut pending_path_bytes = vroot.as_os_str().len();
    let mut pending = vec![PendingEntry {
        entry: DirEntry::new(vroot.to_owned(), root),
        depth: 0,
        seed: None,
        leaving: false,
    }];
    let profiling = std::env::var("VNFS_PROFILE").as_deref() == Ok("1");
    let mut had_errors = false;
    let mut report_error = |path: &Path, depth, error: &io::Error| {
        if config.ignore_readdir_race
            && depth > 0
            && matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
        {
            return;
        }
        had_errors = true;
        on_error(path, depth, error);
    };
    let mut stopped = false;
    'walk: while let Some(task) = pending.pop() {
        let (path, attrs) = task.entry.into_parts();
        let task_path_bytes = path.as_os_str().len();
        pending_path_bytes -= task_path_bytes;
        let depth = task.depth;
        let descend = attrs.is_dir() && !task.leaving && depth < config.max_depth;
        // A postorder directory needs its metadata only on the return visit.
        let leave_attrs = if descend && config.depth_first && depth >= config.min_depth {
            Some(attrs)
        } else {
            match emit_entry(&paths, config, depth, &path, attrs, &mut callback)? {
                EntryDecision::Stop => {
                    stopped = true;
                    break;
                }
                EntryDecision::Prune => continue,
                EntryDecision::Continue => {}
            }
            None
        };
        if !descend {
            continue;
        }
        let mut listing = {
            if depth > limits.max_walk_depth().get() {
                return Err(io::Error::from(ErrorKind::FileTooLarge));
            }
            // Reserve a pending Leave entry before staging children in
            // postorder. Only paths still on the stack consume the budget.
            let retained_entries = pending.len() + usize::from(leave_attrs.is_some());
            let retained_path_bytes = pending_path_bytes
                + if leave_attrs.is_some() {
                    task_path_bytes
                } else {
                    0
                };
            let available = options.remaining_after(limits, retained_entries, retained_path_bytes);
            match client.list_from_cursor(&path, task.seed, available) {
                Ok(children) => children,
                Err(error) if transport_kind(&error).is_some() => return Err(error),
                Err(error) if error.kind() == ErrorKind::FileTooLarge => {
                    let path = paths.render(&path)?;
                    if profiling {
                        eprintln!(
                            "[profile] find_fallback phase=directory reason=budget replay=none"
                        );
                    }
                    if visit_native_children(&path, depth, config, &mut callback, &mut report_error)
                    {
                        stopped = true;
                        break;
                    }
                    CursorListing::default()
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::PermissionDenied
                            | ErrorKind::NotFound
                            | ErrorKind::NotADirectory
                    ) =>
                {
                    let path = paths.render(&path)?;
                    report_error(&path, depth, &error);
                    CursorListing::default()
                }
                Err(error) => return Err(error),
            }
        };
        if let Some(attrs) = leave_attrs {
            pending_path_bytes += task_path_bytes;
            pending.push(PendingEntry {
                entry: DirEntry::new(path, attrs),
                depth,
                seed: None,
                leaving: true,
            });
        }
        if config.sorted_output {
            DirEntry::sort_by_file_name(&mut listing.entries);
        }
        // At the depth limit directories are leaves too. Emit these entries
        // directly in listing order without staging a DFS frontier.
        if depth + 1 == config.max_depth
            || listing.entries.iter().all(|entry| !entry.attrs().is_dir())
        {
            for entry in listing.into_entries() {
                let (path, attrs) = entry.into_parts();
                if matches!(
                    emit_entry(&paths, config, depth + 1, &path, attrs, &mut callback)?,
                    EntryDecision::Stop
                ) {
                    stopped = true;
                    break 'walk;
                }
            }
            continue;
        }
        pending.extend(
            listing
                .into_entries_with_cursors()
                .rev()
                .map(|(entry, seed)| {
                    pending_path_bytes += entry.path().as_os_str().len();
                    PendingEntry {
                        seed,
                        entry,
                        depth: depth + 1,
                        leaving: false,
                    }
                }),
        );
        debug_assert!(pending.len() <= limits.max_directory_entries());
        debug_assert!(pending_path_bytes <= limits.max_directory_path_bytes());
    }
    if profiling {
        let marker = if stopped {
            "find_walk_stopped"
        } else if had_errors {
            "find_walk_completed_with_errors"
        } else {
            "find_walk_completed"
        };
        eprintln!("[profile] {marker}");
    }
    Ok(())
}

pub fn walk_error_message(error: &io::Error) -> String {
    use uucore::libc::{EACCES, ENOENT, ENOTDIR};

    let errno = match native_status(error) {
        Some(StatusCode::Errno(errno)) => i32::try_from(errno).ok(),
        _ => match error.kind() {
            ErrorKind::NotFound => Some(ENOENT),
            ErrorKind::PermissionDenied => Some(EACCES),
            ErrorKind::NotADirectory => Some(ENOTDIR),
            _ => None,
        },
    };
    errno.map_or_else(
        || {
            if error.kind() != ErrorKind::Other {
                return error.kind().to_string();
            }
            let mut cause: &dyn std::error::Error = error;
            while let Some(source) = cause.source() {
                cause = source;
            }
            cause.to_string()
        },
        |errno| uucore::error::strip_errno(&io::Error::from_raw_os_error(errno)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    fn unexpected_error(path: &Path, depth: usize, error: &io::Error) {
        panic!(
            "unexpected traversal error at {} depth {depth}: {error}",
            path.display()
        );
    }
    #[test]
    fn sort_keys_preserve_filename_order() {
        use std::os::unix::ffi::OsStrExt;
        let root = tempfile::tempdir().unwrap();
        let attrs = Posix::new(root.path()).unwrap().attrs("/").unwrap();
        for names in [
            [b"/dir/z".as_slice(), b"/dir/a", b"/dir/\xff"],
            [b"/dir//z".as_slice(), b"/dir/a", b"/dir/\xff"],
            [b"/dir/z/".as_slice(), b"/dir/a/.", b"/dir/\xff"],
        ] {
            let mut entries = names.map(|bytes| {
                DirEntry::new(std::ffi::OsStr::from_bytes(bytes).into(), attrs.clone())
            });
            DirEntry::sort_by_file_name(&mut entries);
            assert_eq!(
                entries.map(|entry| entry.into_parts().0),
                [names[1], names[0], names[2]]
                    .map(|b| PathBuf::from(std::ffi::OsStr::from_bytes(b)))
            );
        }
    }

    #[test]
    fn rendered_paths_preserve_the_operand_and_stay_below_the_walk_root() {
        use std::os::unix::ffi::OsStrExt;
        let typed = Path::new("./alias");
        let root = Path::new("/tree");
        assert_eq!(
            OperandPaths::new(typed, root)
                .render(root)
                .unwrap()
                .as_os_str(),
            "./alias"
        );
        let name = std::ffi::OsStr::from_bytes(b"name-\xff");
        assert_eq!(
            OperandPaths::new(typed, root)
                .render(&root.join(name))
                .unwrap()
                .as_os_str(),
            typed.join(name).as_os_str()
        );
        for malformed in ["/tree-sibling/file", "/tree/../outside"] {
            assert!(OperandPaths::new(typed, root)
                .render(Path::new(malformed))
                .is_err());
        }
    }

    #[test]
    fn directory_operand_discovers_its_mount_but_symlink_stays_on_parent() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("mounted");
        std::fs::create_dir(&directory).unwrap();
        assert_eq!(
            ResolvePath::NoFollow.split_operand(&directory).unwrap(),
            (directory.canonicalize().unwrap(), PathBuf::from("/"))
        );
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&directory, &link).unwrap();
        assert_eq!(
            ResolvePath::NoFollow.split_operand(&link).unwrap(),
            (root.path().canonicalize().unwrap(), PathBuf::from("/link"))
        );
    }
    fn collect(config: &Config, prune: bool) -> Vec<(String, usize)> {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub/deep")).unwrap();
        std::fs::write(root.path().join("a.txt"), b"a").unwrap();
        std::fs::write(root.path().join("sub/b.txt"), b"b").unwrap();
        std::fs::write(root.path().join("sub/deep/c.txt"), b"c").unwrap();
        let client = Posix::new(root.path()).unwrap();
        let mut out = Vec::new();
        visit_backend(
            &client,
            Path::new("typed"),
            Path::new("/"),
            config,
            Attributes::stat(),
            |entry| {
                let name = entry
                    .path()
                    .strip_prefix("typed")
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let control = if prune && name == "sub" {
                    EntryDecision::Prune
                } else {
                    EntryDecision::Continue
                };
                out.push((name, entry.depth()));
                control
            },
            unexpected_error,
        )
        .unwrap();
        out
    }
    #[test]
    fn sorted_preorder_and_depth_are_preserved() {
        assert_eq!(
            collect(
                &Config {
                    sorted_output: true,
                    ..Config::default()
                },
                false
            )
            .iter()
            .map(|x| x.0.as_str())
            .collect::<Vec<_>>(),
            [
                "",
                "a.txt",
                "sub",
                "sub/b.txt",
                "sub/deep",
                "sub/deep/c.txt"
            ]
        );
        assert!(collect(
            &Config {
                max_depth: 1,
                ..Config::default()
            },
            false
        )
        .iter()
        .all(|x| x.1 <= 1));
        assert!(collect(
            &Config {
                min_depth: 2,
                ..Config::default()
            },
            false
        )
        .iter()
        .all(|x| x.1 >= 2));
    }
    #[test]
    fn postorder_skips_frontier_slots_for_unreported_ancestors() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("a")).unwrap();
        std::fs::write(root.path().join("a/file"), b"").unwrap();
        let client = Posix::new(root.path())
            .unwrap()
            .with_limits(ResourceLimits::new().with_max_directory_entries(1));
        // A native fallback cannot resolve this display-only root.
        let mut visited = Vec::new();
        visit_backend(
            &client,
            Path::new("typed"),
            Path::new("/"),
            &Config {
                depth_first: true,
                min_depth: 2,
                ..Config::default()
            },
            Attributes::MODE,
            |entry| {
                visited.push(entry.into_path());
                EntryDecision::Continue
            },
            unexpected_error,
        )
        .unwrap();
        assert_eq!(visited, [Path::new("typed/a/file")]);
    }

    #[test]
    fn cumulative_client_listing_limits_do_not_restrict_find() {
        let root = tempfile::tempdir().unwrap();
        // Only the retained frontier fits; total entries and path bytes
        // consumed over the full walk exceed the configured limits.
        let limits = ResourceLimits::new()
            .with_max_directory_entries(3)
            .with_max_directory_path_bytes(10);
        for directory in ["a", "b"] {
            std::fs::create_dir(root.path().join(directory)).unwrap();
            std::fs::write(root.path().join(directory).join("file"), b"").unwrap();
        }
        let client = Posix::new(root.path()).unwrap().with_limits(limits);
        let mut visited = Vec::new();
        visit_backend(
            &client,
            Path::new("typed"),
            Path::new("/"),
            &Config {
                sorted_output: true,
                ..Config::default()
            },
            Attributes::MODE,
            |entry| {
                visited.push(entry.into_path());
                EntryDecision::Continue
            },
            unexpected_error,
        )
        .unwrap();
        assert_eq!(
            visited,
            [
                "typed",
                "typed/a",
                "typed/a/file",
                "typed/b",
                "typed/b/file"
            ]
            .map(PathBuf::from)
        );
    }

    #[test]
    fn oversized_directory_uses_native_descendants_without_replaying_matchers() {
        use super::super::matchers::Meta;

        let root = tempfile::tempdir().unwrap();
        let wide = root.path().join("a-wide");
        let pruned = wide.join("a-pruned");
        std::fs::create_dir_all(&pruned).unwrap();
        std::fs::write(pruned.join("hidden"), b"").unwrap();
        for i in 0..129 {
            std::fs::write(wide.join(format!("b-{i:03}")), b"").unwrap();
        }
        let sibling = root.path().join("z-sibling");
        std::fs::create_dir(&sibling).unwrap();
        let last = sibling.join("leaf");
        std::fs::write(&last, b"").unwrap();
        let limits = ResourceLimits::new().with_max_directory_entries(129);
        let client = Posix::new(root.path()).unwrap().with_limits(limits);

        for depth_first in [false, true] {
            let config = Config {
                sorted_output: true,
                depth_first,
                ..Config::default()
            };
            let mut visited = Vec::new();
            visit_backend(
                &client,
                root.path(),
                Path::new("/"),
                &config,
                Attributes::MODE,
                |entry| {
                    let in_wide_directory = entry.path().starts_with(&wide) && entry.path() != wide;
                    assert_eq!(
                        matches!(entry.metadata().unwrap(), Meta::Std(_)),
                        in_wide_directory
                    );
                    let depth = entry
                        .path()
                        .strip_prefix(root.path())
                        .unwrap()
                        .components()
                        .count();
                    assert_eq!(entry.depth(), depth);
                    let prune = entry.path() == pruned;
                    visited.push(entry.into_path());
                    if prune {
                        EntryDecision::Prune
                    } else {
                        EntryDecision::Continue
                    }
                },
                unexpected_error,
            )
            .unwrap();
            let files = (0..129).map(|i| wide.join(format!("b-{i:03}")));
            let expected = if depth_first {
                [pruned.join("hidden"), pruned.clone()]
                    .into_iter()
                    .chain(files)
                    .chain([
                        wide.clone(),
                        last.clone(),
                        sibling.clone(),
                        root.path().to_owned(),
                    ])
                    .collect::<Vec<_>>()
            } else {
                [root.path().to_owned(), wide.clone(), pruned.clone()]
                    .into_iter()
                    .chain(files)
                    .chain([sibling.clone(), last.clone()])
                    .collect::<Vec<_>>()
            };
            assert_eq!(visited, expected);
        }

        let mut matched = 0;
        visit_backend(
            &client,
            root.path(),
            Path::new("/"),
            &Config {
                sorted_output: true,
                min_depth: 2,
                max_depth: 2,
                ..Config::default()
            },
            Attributes::MODE,
            |entry| {
                assert_eq!(entry.path(), pruned);
                assert_eq!(entry.depth(), 2);
                matched += 1;
                EntryDecision::Stop
            },
            unexpected_error,
        )
        .unwrap();
        assert_eq!(matched, 1);
    }

    #[test]
    fn retained_frontier_budget_resumes_deep_branches_without_replaying_matches() {
        use super::super::matchers::Meta;

        let root = tempfile::tempdir().unwrap();
        let mut spine = root.path().to_path_buf();
        for depth in 0..=8 {
            for i in 0..4 {
                std::fs::write(spine.join(format!("z-{i}")), b"").unwrap();
            }
            if depth < 8 {
                spine.push("a");
                std::fs::create_dir(&spine).unwrap();
            }
        }
        let deepest_file = spine.join("z-0");
        let outer_file = root.path().join("z-0");

        // Every directory fits these independent quotas by itself. Pending
        // siblings from the spine together exceed either one before its end.
        for limits in [
            ResourceLimits::new().with_max_directory_entries(18),
            ResourceLimits::new().with_max_directory_path_bytes(96),
        ] {
            let client = Posix::new(root.path()).unwrap().with_limits(limits);
            for depth_first in [false, true] {
                let config = Config {
                    sorted_output: true,
                    depth_first,
                    ..Config::default()
                };
                let mut visited = Vec::new();
                let mut deepest_native = false;
                let mut outer_vfsi = false;
                visit_backend(
                    &client,
                    root.path(),
                    Path::new("/"),
                    &config,
                    Attributes::MODE,
                    |entry| {
                        let native = matches!(entry.metadata().unwrap(), Meta::Std(_));
                        if entry.path() == deepest_file {
                            deepest_native = native;
                        }
                        if entry.path() == outer_file {
                            outer_vfsi = !native;
                        }
                        visited.push(entry.into_path());
                        EntryDecision::Continue
                    },
                    unexpected_error,
                )
                .unwrap();

                let native: Vec<_> = walkdir::WalkDir::new(root.path())
                    .contents_first(depth_first)
                    .sort_by(|a, b| a.file_name().cmp(b.file_name()))
                    .into_iter()
                    .map(|entry| entry.unwrap().into_path())
                    .collect();
                assert_eq!(visited, native);
                assert!(deepest_native, "deep frontier must use native continuation");
                assert!(outer_vfsi, "outer siblings must return to VFSI");
            }
        }
    }

    #[test]
    fn native_timestamp_admission_follows_the_expression_and_parsed_format() {
        use super::super::{parse_args, tests::FakeDependencies};

        let root = tempfile::tempdir().unwrap();
        let reference = root.path().join("reference");
        std::fs::write(&reference, b"").unwrap();
        let reference = reference.to_str().unwrap();
        let deps = FakeDependencies::new();
        for (expression, accelerated) in [
            (&["-amin", "-1"][..], false),
            (&["-atime", "0"][..], false),
            (&["-used", "0"][..], false),
            (&["-anewer", reference][..], false),
            (&["-neweram", reference][..], false),
            (&["-newerma", reference][..], false),
            (&["-newermB", reference][..], false),
            (&["-newerat", "2020-01-01"][..], false),
            (&["-printf", "%a %p"][..], false),
            (&["-printf", "%A@"][..], false),
            (&["-printf", "%%a"][..], true),
            (&["-printf", r"\c%a"][..], true),
            (&["-newermm", reference][..], true),
            (&["-newermt", "2020-01-01"][..], true),
            (&["-type", "f"][..], true),
            (&["-mmin", "-1"][..], true),
            (&["-size", "+0c"][..], true),
        ] {
            let parsed = parse_args(expression).unwrap();
            assert_eq!(
                supports(&parsed.config, &deps, parsed.matcher.metadata_fields()),
                accelerated,
                "{expression:?}",
            );
        }
    }

    #[test]
    fn opaque_walk_errors_retain_the_backend_cause() {
        let error = io::Error::other("backend could not decode directory data");
        assert_eq!(
            walk_error_message(&error),
            "backend could not decode directory data"
        );
    }

    #[test]
    fn maxdepth_prunes_even_with_mindepth_and_postorder() {
        assert_eq!(
            collect(
                &Config {
                    max_depth: 0,
                    ..Config::default()
                },
                false
            ),
            [(String::new(), 0)]
        );
        assert_eq!(
            collect(
                &Config {
                    min_depth: 2,
                    max_depth: 1,
                    ..Config::default()
                },
                false
            ),
            Vec::<(String, usize)>::new()
        );
        let out = collect(
            &Config {
                depth_first: true,
                sorted_output: true,
                max_depth: 1,
                ..Config::default()
            },
            false,
        );
        assert_eq!(
            out,
            [("a.txt".into(), 1), ("sub".into(), 1), (String::new(), 0)]
        );
    }

    #[test]
    fn postorder_and_prune_are_preserved() {
        let out = collect(
            &Config {
                depth_first: true,
                ..Config::default()
            },
            false,
        );
        assert_eq!(out.last().unwrap().0, "");
        let index = |name: &str| out.iter().position(|x| x.0 == name).unwrap();
        assert!(index("sub/deep/c.txt") < index("sub/deep") && index("sub/deep") < index("sub"));
        assert!(collect(&Config::default(), true)
            .iter()
            .all(|x| !x.0.starts_with("sub/")));
    }
    #[test]
    fn client_depth_budget_is_preserved_with_explicit_unlimited_support() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub/deep")).unwrap();
        for (limit, requested, fails) in [
            (DepthLimit::new(0).unwrap(), usize::MAX, true),
            (DepthLimit::new(0).unwrap(), 0, false),
            (DepthLimit::unlimited(), usize::MAX, false),
        ] {
            let client = Posix::new(root.path())
                .unwrap()
                .with_limits(vnfs::files::ResourceLimits::new().with_max_walk_depth(limit));
            let mut depths = Vec::new();
            let result = visit_backend(
                &client,
                Path::new("typed"),
                Path::new("/"),
                &Config {
                    max_depth: requested,
                    ..Config::default()
                },
                Attributes::MODE,
                |entry| {
                    depths.push(entry.depth());
                    EntryDecision::Continue
                },
                unexpected_error,
            );
            if fails {
                assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::FileTooLarge);
            } else {
                result.unwrap();
                assert_eq!(
                    depths,
                    if requested == 0 {
                        vec![0]
                    } else {
                        vec![0, 1, 2]
                    }
                );
            }
        }
    }

    #[test]
    fn sorted_leaf_page_stops_before_remaining_files_and_postorder_parent() {
        let root = tempfile::tempdir().unwrap();
        for name in ["c", "a", "b"] {
            std::fs::write(root.path().join(name), b"").unwrap();
        }
        let client = Posix::new(root.path()).unwrap();
        let mut visited = Vec::new();
        visit_backend(
            &client,
            Path::new("typed"),
            Path::new("/"),
            &Config {
                depth_first: true,
                sorted_output: true,
                ..Config::default()
            },
            Attributes::MODE,
            |entry| {
                visited.push((entry.path().to_owned(), entry.depth()));
                if entry.path() == Path::new("typed/b") {
                    EntryDecision::Stop
                } else {
                    EntryDecision::Prune
                }
            },
            unexpected_error,
        )
        .unwrap();
        assert_eq!(
            visited,
            [(PathBuf::from("typed/a"), 1), (PathBuf::from("typed/b"), 1)]
        );
    }

    #[test]
    fn stop_is_immediate_and_symlink_root_is_not_followed() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("sub")).unwrap();
        let client = Posix::new(root.path()).unwrap();
        let mut calls = 0;
        visit_backend(
            &client,
            Path::new("typed"),
            Path::new("/"),
            &Config::default(),
            Attributes::MODE,
            |_| {
                calls += 1;
                EntryDecision::Stop
            },
            unexpected_error,
        )
        .unwrap();
        assert_eq!(calls, 1);
        std::os::unix::fs::symlink("sub", root.path().join("link")).unwrap();
        visit_backend(
            &client,
            Path::new("typed/link"),
            Path::new("/link"),
            &Config::default(),
            Attributes::MODE,
            |entry| {
                assert!(entry.file_type().is_symlink());
                EntryDecision::Continue
            },
            unexpected_error,
        )
        .unwrap();
    }
    #[test]
    fn raced_child_reports_or_suppresses_wrapped_errors_and_keeps_siblings() {
        for (replace_with_file, kind, expected_message) in [
            (false, ErrorKind::NotFound, "No such file or directory"),
            (true, ErrorKind::NotADirectory, "Not a directory"),
        ] {
            for ignore_readdir_race in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let changed = root.path().join("a");
                std::fs::create_dir(&changed).unwrap();
                std::fs::create_dir(root.path().join("b")).unwrap();
                std::fs::write(root.path().join("b/file"), b"data").unwrap();
                let client = Posix::new(root.path()).unwrap();
                let mut visited = Vec::new();
                let mut errors = Vec::new();
                visit_backend(
                    &client,
                    Path::new("./typed"),
                    Path::new("/"),
                    &Config {
                        sorted_output: true,
                        ignore_readdir_race,
                        ..Config::default()
                    },
                    Attributes::MODE,
                    |entry| {
                        visited.push(entry.path().to_path_buf());
                        if entry.path() == Path::new("./typed/a") {
                            std::fs::remove_dir(&changed).unwrap();
                            if replace_with_file {
                                std::fs::write(&changed, b"replacement").unwrap();
                            }
                        }
                        EntryDecision::Continue
                    },
                    |path, depth, error| {
                        assert_eq!(error.raw_os_error(), None);
                        errors.push((
                            path.to_path_buf(),
                            depth,
                            error.kind(),
                            walk_error_message(error),
                        ));
                    },
                )
                .unwrap();
                if ignore_readdir_race {
                    assert!(errors.is_empty(), "{errors:?}");
                } else {
                    assert_eq!(
                        errors,
                        [(
                            PathBuf::from("./typed/a"),
                            1,
                            kind,
                            expected_message.to_owned()
                        )]
                    );
                }
                assert_eq!(
                    visited,
                    ["./typed", "./typed/a", "./typed/b", "./typed/b/file"].map(PathBuf::from)
                );
            }
        }
    }
}
