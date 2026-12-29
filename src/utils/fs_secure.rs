//! ## FsSecure
//!
//! `fs_secure` provides helpers to create files and directories which must be readable
//! only by the current user (keys, configuration, bookmarks, logs).
//!
//! On Unix the files are created with mode `0600` and the directories with `0700`;
//! permissions of already existing entries are fixed as well, since the mode passed
//! to `open(2)` / `mkdir(2)` is only applied when the entry is created.
//!
//! On other platforms these functions behave like the plain `std::fs` counterparts:
//! the files live in the user profile, which is protected by ACLs.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Permissions for private files (owner read/write)
pub const PRIVATE_FILE_MODE: u32 = 0o600;
/// Permissions for private directories (owner read/write/execute)
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Create (or truncate) the file at `path` for writing, making sure only the owner can
/// access it (`0600` on Unix), also when the file already existed with wider permissions.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(posix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(PRIVATE_FILE_MODE);
    }
    let file = options.open(path)?;
    #[cfg(posix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // `mode()` is applied only to newly created files; fix existing ones too.
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    }
    Ok(file)
}

/// Create the directory at `path`, making sure only the owner can access it (`0700` on
/// Unix), also when the directory already existed. The parent directory must exist.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(posix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(PRIVATE_DIR_MODE);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
        Err(err) => return Err(err),
    }
    #[cfg(posix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
    }
    Ok(())
}

/// Remove from the entry at `path` every permission bit which is not in `mode`.
///
/// Permissions are never widened: a key file with mode `0400` stays `0400` when
/// tightened with `0600`, while a file with mode `0644` becomes `0600`.
/// Symbolic links are never followed (and left untouched), so this can't change the
/// permissions of files outside the termscp directories.
/// Missing entries are ignored. On non-Unix platforms this is a no-op.
pub fn tighten_permissions(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(posix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        if metadata.file_type().is_symlink() {
            return Ok(());
        }
        // NOTE: there is a window between `symlink_metadata` and `set_permissions` in which
        // the entry could be replaced by a symlink. Closing it would need
        // `open(O_NOFOLLOW | O_NONBLOCK)` + `fchmod`, i.e. a `libc` dependency, and would
        // fail on entries the owner can't read. Exploiting it requires write access to
        // termscp's configuration directory, which already allows replacing the files
        // themselves, so the check is kept simple. Also, the mode is only ever narrowed.
        let current = metadata.permissions().mode() & 0o7777;
        let tightened = current & mode;
        if tightened != current {
            debug!(
                "Tightening permissions of {} from {:o} to {:o}",
                path.display(),
                current,
                tightened
            );
            fs::set_permissions(path, fs::Permissions::from_mode(tightened))?;
        }
    }
    #[cfg(not(posix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

/// Atomically replace the content of the file at `path` with the data written by `write`.
///
/// Data is first written to a private temporary file in the same directory, flushed to
/// disk and then renamed over `path`, so the previous content is never lost if writing
/// fails halfway. If `path` is a symbolic link, the file it points to is replaced and the
/// link is kept.
pub fn write_private_file_atomic<F>(path: &Path, write: F) -> io::Result<()>
where
    F: FnOnce(&mut File) -> io::Result<()>,
{
    let target: PathBuf = match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => fs::canonicalize(path)?,
        _ => path.to_path_buf(),
    };
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    // NOTE: tempfile creates the file with mode 0600 on Unix
    let mut tmp = tempfile::Builder::new()
        .prefix(".termscp-")
        .suffix(".tmp")
        .tempfile_in(&dir)?;
    #[cfg(posix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    }
    write(tmp.as_file_mut())?;
    tmp.as_file_mut().flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {

    use std::io::Read;

    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    use super::*;

    #[cfg(posix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[cfg(posix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn should_create_private_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("secret");
        let mut f = create_private_file(&path).unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);
        assert_eq!(fs::read_to_string(&path).unwrap(), "hello");
        #[cfg(posix)]
        assert_eq!(mode_of(&path), 0o600);
    }

    #[test]
    fn should_truncate_existing_private_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, b"a very long content").unwrap();
        let mut f = create_private_file(&path).unwrap();
        f.write_all(b"short").unwrap();
        drop(f);
        assert_eq!(fs::read_to_string(&path).unwrap(), "short");
    }

    #[test]
    #[cfg(posix)]
    fn should_fix_permissions_of_existing_file_on_create() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, b"hello").unwrap();
        set_mode(&path, 0o644);
        drop(create_private_file(&path).unwrap());
        assert_eq!(mode_of(&path), 0o600);
    }

    #[test]
    fn should_create_private_dir() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a");
        create_private_dir(&path).unwrap();
        assert!(path.is_dir());
        #[cfg(posix)]
        assert_eq!(mode_of(&path), 0o700);
        // Already existing dir is ok
        create_private_dir(&path).unwrap();
        // Missing parent is an error
        assert!(create_private_dir(&dir.path().join("x").join("y")).is_err());
        // Existing file is an error
        let file = dir.path().join("file");
        fs::write(&file, b"hello").unwrap();
        assert!(create_private_dir(&file).is_err());
    }

    #[test]
    #[cfg(posix)]
    fn should_fix_permissions_of_existing_dir() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("ssh");
        fs::create_dir(&path).unwrap();
        set_mode(&path, 0o755);
        create_private_dir(&path).unwrap();
        assert_eq!(mode_of(&path), 0o700);
    }

    #[test]
    #[cfg(posix)]
    fn should_tighten_permissions() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, b"hello").unwrap();
        set_mode(&path, 0o644);
        tighten_permissions(&path, 0o600).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        // Read-only file must stay read-only
        set_mode(&path, 0o444);
        tighten_permissions(&path, 0o600).unwrap();
        assert_eq!(mode_of(&path), 0o400);
        // Never widened
        set_mode(&path, 0o400);
        tighten_permissions(&path, 0o600).unwrap();
        assert_eq!(mode_of(&path), 0o400);
        // Directories
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        set_mode(&sub, 0o775);
        tighten_permissions(&sub, 0o700).unwrap();
        assert_eq!(mode_of(&sub), 0o700);
    }

    #[test]
    fn should_ignore_missing_file_when_tightening() {
        let dir = TempDir::new().unwrap();
        assert!(tighten_permissions(&dir.path().join("missing"), 0o600).is_ok());
    }

    #[test]
    #[cfg(posix)]
    fn should_not_follow_symlinks_when_tightening() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"hello").unwrap();
        set_mode(&target, 0o644);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        tighten_permissions(&link, 0o600).unwrap();
        assert_eq!(mode_of(&target), 0o644);
    }

    #[test]
    fn should_write_file_atomically() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bookmarks.toml");
        fs::write(&path, b"old content").unwrap();
        #[cfg(posix)]
        set_mode(&path, 0o644);
        write_private_file_atomic(&path, |f| f.write_all(b"new content")).unwrap();
        let mut content = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "new content");
        #[cfg(posix)]
        assert_eq!(mode_of(&path), 0o600);
        // No temporary files left behind
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn should_keep_old_content_when_atomic_write_fails() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bookmarks.toml");
        fs::write(&path, b"old content").unwrap();
        let res = write_private_file_atomic(&path, |f| {
            f.write_all(b"partial")?;
            Err(io::Error::other("boom"))
        });
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old content");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[cfg(posix)]
    fn should_write_through_symlink_atomically() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.toml");
        fs::write(&real, b"old").unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write_private_file_atomic(&link, |f| f.write_all(b"new")).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&real).unwrap(), "new");
    }
}
