//! Safe, symlink-refusing (`O_NOFOLLOW`) filesystem helpers.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::ExecError;

/// Ensure `dir` exists as a real directory without traversing a symlinked tail or non-directory
/// ancestor.
///
/// Walks upward from `dir` to the nearest existing ancestor via [`fs::symlink_metadata`] and
/// refuses with [`ExecError::PolicyDenied`] if that ancestor is a symlink or non-directory, then
/// creates any missing tail directories. Walking upward from `dir` avoids falsely rejecting
/// OS-managed root symlinks such as `/var` and `/tmp` on macOS when `dir` sits inside an
/// existing real directory (e.g. `std::env::temp_dir()`).
pub fn ensure_dir_no_symlink_tail(dir: &Path) -> Result<(), ExecError> {
    ensure_dir_no_symlink_tail_io(dir).map_err(|err| {
        let fallback = format!("prepare directory {}: {err}", dir.display());
        match err.into_inner() {
            Some(inner) => match inner.downcast::<ExecError>() {
                Ok(exec_err) => *exec_err,
                Err(_) => ExecError::Io(fallback),
            },
            None => ExecError::Io(fallback),
        }
    })
}

fn is_missing_or_not_dir(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOTDIR) {
        return true;
    }
    false
}

fn ensure_dir_no_symlink_tail_io(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let normalized: PathBuf = dir.components().collect();
    if normalized.as_os_str().is_empty() {
        return Ok(());
    }

    let mut cur: Option<&Path> = Some(normalized.as_path());
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            break;
        }
        if matches!(p.components().next_back(), Some(Component::ParentDir))
            && p.parent()
                .is_some_and(|parent| !parent.as_os_str().is_empty())
        {
            cur = p.parent();
            continue;
        }
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        ExecError::PolicyDenied(format!(
                            "refusing symlink directory ancestor: {}",
                            p.display()
                        )),
                    ));
                }
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        ExecError::PolicyDenied(format!(
                            "refusing non-directory ancestor: {}",
                            p.display()
                        )),
                    ));
                }
                break;
            }
            Err(e) if is_missing_or_not_dir(&e) => {
                cur = p.parent();
            }
            Err(e) => return Err(e),
        }
    }

    fs::create_dir_all(&normalized)?;

    let post_meta = fs::symlink_metadata(&normalized)?;
    if post_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            ExecError::PolicyDenied(format!(
                "refusing symlink directory: {}",
                normalized.display()
            )),
        ));
    }
    if !post_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            ExecError::PolicyDenied(format!(
                "refusing non-directory path: {}",
                normalized.display()
            )),
        ));
    }
    Ok(())
}

fn is_same_existing_file(path: &Path, target: &fs::Metadata, input: &Path) -> io::Result<bool> {
    let check_meta = |meta: &fs::Metadata| -> io::Result<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = (path, input);
            Ok((target.dev(), target.ino()) == (meta.dev(), meta.ino()))
        }
        #[cfg(not(unix))]
        {
            Ok(meta.is_file() && input.canonicalize()? == path.canonicalize()?)
        }
    };

    match fs::symlink_metadata(input) {
        Ok(link_meta) => {
            if check_meta(&link_meta)? {
                return Ok(true);
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }

    match fs::metadata(input) {
        Ok(real_meta) => check_meta(&real_meta),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Write via a sibling temporary file without truncating an existing destination.
/// Reject aliases of any protected input, including symlinks and hard links on Unix.
pub fn write_atomic(path: &Path, bytes: &[u8], protected: &[&Path]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Validate nearest existing ancestor before creating any missing directory tail.
    ensure_dir_no_symlink_tail_io(parent)?;
    let replace = match fs::symlink_metadata(path) {
        Ok(target) => {
            if target.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ExecError::PolicyDenied(format!(
                        "refusing symlink output path: {}",
                        path.display()
                    )),
                ));
            }
            if !target.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "choose a regular output file or a new path",
                ));
            }
            // Renaming a temporary file can otherwise replace a read-only
            // file when the parent directory is writable.
            if target.permissions().readonly() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "destination is read-only",
                ));
            }
            for input in protected {
                if is_same_existing_file(path, &target, input)? {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        ExecError::PolicyDenied(
                            "destination would overwrite an input. Choose a separate file".into(),
                        ),
                    ));
                }
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    if replace {
        file.persist(path)?;
    } else {
        file.persist_noclobber(path)?;
    }
    Ok(())
}

/// Verify that `rel` stays inside `root` without crossing any symlink, then open it read-only
/// with `O_NOFOLLOW` and enforce `max_bytes`.
pub fn read_no_follow_bounded(
    root: &Path,
    rel: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), ExecError> {
    if rel.is_absolute() {
        return Err(ExecError::PolicyDenied(format!(
            "refusing absolute path outside root: {}",
            rel.display()
        )));
    }
    let mut cur = PathBuf::from(root);
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .map_err(|e| ExecError::Io(format!("lstat {}: {e}", cur.display())))?;
                if meta.file_type().is_symlink() {
                    return Err(ExecError::PolicyDenied(format!(
                        "symlink traversal refused: {}",
                        cur.display()
                    )));
                }
            }
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ExecError::PolicyDenied(format!(
                    "path escape refused: {}",
                    rel.display()
                )));
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = opts
        .open(&cur)
        .map_err(|e| ExecError::PolicyDenied(format!("no-follow open {}: {e}", cur.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| ExecError::Io(format!("fstat {}: {e}", cur.display())))?;
    if !meta.is_file() {
        return Err(ExecError::PolicyDenied(format!(
            "refusing non-regular file: {}",
            cur.display()
        )));
    }
    read_file_bounded(&mut file, max_bytes)
}

#[cfg(target_os = "macos")]
fn is_macos_os_root_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_os_root_symlink(_path: &Path) -> bool {
    false
}

/// Read an arbitrary standalone file path (used for owner-provided flags) refusing symlinks,
/// symlink parent directories, and non-regular files.
pub fn read_file_no_follow(path: &Path, max_bytes: usize) -> Result<(Vec<u8>, bool), ExecError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !is_macos_os_root_symlink(parent) {
            match fs::symlink_metadata(parent) {
                Ok(parent_meta) => {
                    if parent_meta.file_type().is_symlink() {
                        return Err(ExecError::PolicyDenied(format!(
                            "refusing symlink parent directory: {}",
                            parent.display()
                        )));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(ExecError::Io(format!(
                        "lstat parent {}: {e}",
                        parent.display()
                    )));
                }
            }
        }
    }

    let meta = fs::symlink_metadata(path)
        .map_err(|e| ExecError::Io(format!("lstat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(ExecError::PolicyDenied(format!(
            "refusing symlink: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(ExecError::PolicyDenied(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut file = opts
        .open(path)
        .map_err(|e| ExecError::PolicyDenied(format!("no-follow open {}: {e}", path.display())))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| ExecError::Io(format!("fstat {}: {e}", path.display())))?;
    if !opened_meta.is_file() {
        return Err(ExecError::PolicyDenied(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }
    read_file_bounded(&mut file, max_bytes)
}

fn read_file_bounded(file: &mut File, max_bytes: usize) -> Result<(Vec<u8>, bool), ExecError> {
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| ExecError::Io(format!("read file: {e}")))?;
    let truncated = buf.len() > max_bytes;
    if truncated {
        buf.truncate(max_bytes);
    }
    Ok((buf, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn atomic_output_rejects_input_aliases_and_keeps_links_intact() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let input = dir.join("source");
        fs::write(&input, b"original").unwrap();
        symlink(&input, dir.join("link")).unwrap();
        symlink(dir, dir.join("alias")).unwrap();
        fs::hard_link(&input, dir.join("hard")).unwrap();
        for name in ["source", "hard", "link", "alias/source", "new/../source"] {
            let error = write_atomic(&dir.join(name), b"edited", &[&input]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(fs::read(dir.join(name)).unwrap(), b"original");
        }
        assert!(dir.join("link").is_symlink());
        assert_eq!(
            input.metadata().unwrap().ino(),
            dir.join("hard").metadata().unwrap().ino()
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_output_preserves_read_only_files() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("review.html");
        fs::write(&output, b"original").unwrap();
        fs::set_permissions(&output, fs::Permissions::from_mode(0o400)).unwrap();
        let error = write_atomic(&output, b"edited", &[]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read(output).unwrap(), b"original");
    }

    #[test]
    fn atomic_output_replaces_the_file_only_after_writing_its_contents() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("reports/report.html");
        write_atomic(&output, b"old", &[]).unwrap();
        let mut previous = File::open(&output).unwrap();
        write_atomic(&output, b"fresh", &[]).unwrap();
        let mut bytes = Vec::new();
        previous.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"old");
        assert_eq!(fs::read(&output).unwrap(), b"fresh");
        assert_eq!(fs::read_dir(output.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn refuses_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("escape");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hosts", &link).unwrap();
        let res = read_no_follow_bounded(dir.path(), Path::new("escape"), 4096);
        assert!(matches!(res, Err(ExecError::PolicyDenied(_))));
    }

    #[test]
    fn refuses_parent_dir_escape() {
        let dir = tempfile::tempdir().unwrap();
        let res = read_no_follow_bounded(dir.path(), Path::new("../secret"), 4096);
        assert!(matches!(res, Err(ExecError::PolicyDenied(_))));
    }

    #[test]
    fn truncates_large_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("big.txt");
        fs::write(&p, vec![b'A'; 2048]).unwrap();
        let (data, truncated) =
            read_no_follow_bounded(dir.path(), Path::new("big.txt"), 1024).unwrap();
        assert_eq!(data.len(), 1024);
        assert!(truncated);
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_rejects_protected_symlink_pointing_to_target() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let target = dir.join("evidence.json");
        let protected_link = dir.join("protected-alias.json");
        fs::write(&target, b"original-evidence").unwrap();
        symlink(&target, &protected_link).unwrap();

        let err = write_atomic(&target, b"overwritten", &[protected_link.as_path()]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(
            err.get_ref().and_then(|e| e.downcast_ref::<ExecError>()),
            Some(ExecError::PolicyDenied(_))
        ));
        assert_eq!(fs::read(&target).unwrap(), b"original-evidence");
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_rejects_symlink_parent_and_nested_tail() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let symlink_parent = temp.path().join("symlink_parent");
        symlink(outside.path(), &symlink_parent).unwrap();

        let err1 = write_atomic(&symlink_parent.join("new_file.txt"), b"x", &[]).unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(
            err1.get_ref().and_then(|e| e.downcast_ref::<ExecError>()),
            Some(ExecError::PolicyDenied(_))
        ));
        assert!(!outside.path().join("new_file.txt").exists());

        let err2 = write_atomic(&symlink_parent.join("new_sub/file.txt"), b"x", &[]).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(
            err2.get_ref().and_then(|e| e.downcast_ref::<ExecError>()),
            Some(ExecError::PolicyDenied(_))
        ));
        assert!(!outside.path().join("new_sub").exists());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dir_no_symlink_tail_rejects_symlink_and_file_ancestors() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = temp.path().join("link_dir");
        symlink(outside.path(), &link).unwrap();

        assert!(matches!(
            ensure_dir_no_symlink_tail(&link),
            Err(ExecError::PolicyDenied(_))
        ));
        assert!(matches!(
            ensure_dir_no_symlink_tail(&link.join("nested/sub")),
            Err(ExecError::PolicyDenied(_))
        ));
        assert!(!outside.path().join("nested").exists());

        let reg_file = temp.path().join("not_a_dir");
        fs::write(&reg_file, b"bytes").unwrap();
        assert!(matches!(
            ensure_dir_no_symlink_tail(&reg_file.join("sub")),
            Err(ExecError::PolicyDenied(_))
        ));

        let real_nested = temp.path().join("real/nested/out");
        ensure_dir_no_symlink_tail(&real_nested).unwrap();
        assert!(real_nested.is_dir());
    }

    #[test]
    fn write_atomic_works_with_bare_relative_filename() {
        struct CwdGuard(PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let orig_cwd = std::env::current_dir().unwrap();
        let _guard = CwdGuard(orig_cwd);
        std::env::set_current_dir(temp.path()).unwrap();

        write_atomic(Path::new("rel.txt"), b"hello-rel", &[]).unwrap();
        assert_eq!(fs::read(temp.path().join("rel.txt")).unwrap(), b"hello-rel");
        write_atomic(Path::new("rel.txt"), b"hello-rel-2", &[]).unwrap();
        assert_eq!(
            fs::read(temp.path().join("rel.txt")).unwrap(),
            b"hello-rel-2"
        );
    }

    #[test]
    fn read_file_no_follow_rejects_directory_with_policy_denied() {
        let temp = tempfile::tempdir().unwrap();
        let sub = temp.path().join("subdir");
        fs::create_dir(&sub).unwrap();

        let err = read_file_no_follow(&sub, 4096).unwrap_err();
        assert!(matches!(err, ExecError::PolicyDenied(_)));
    }

    #[cfg(unix)]
    #[test]
    fn read_file_no_follow_rejects_symlink_parent_with_policy_denied() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let real_dir = temp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::write(real_dir.join("data.txt"), b"secret").unwrap();
        let link_dir = temp.path().join("link_parent");
        symlink(&real_dir, &link_dir).unwrap();

        let err = read_file_no_follow(&link_dir.join("data.txt"), 4096).unwrap_err();
        assert!(matches!(err, ExecError::PolicyDenied(_)));
    }
}
