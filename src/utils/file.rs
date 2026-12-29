//! ## File
//!
//! `file` is the module which exposes file related utilities

use std::fs::File;
use std::io;
use std::path::Path;

/// Create (or truncate) a file which is readable and writable only by the owner
/// (`0600` on Unix, also if the file already existed with wider permissions).
///
/// Use this for files which may contain sensitive data, such as the log file.
pub fn open_private_file<P>(filename: P) -> io::Result<File>
where
    P: AsRef<Path>,
{
    super::fs_secure::create_private_file(filename.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_utils_file_open() {
        let tmpfile: tempfile::NamedTempFile = tempfile::NamedTempFile::new().unwrap();
        assert!(open_private_file(tmpfile.path()).is_ok());
    }

    #[test]
    #[cfg(posix)]
    fn should_open_log_file_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("termscp.log");
        // Pre-existing log file created with a permissive umask
        std::fs::write(&path, b"old log").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_private_file(&path).is_ok());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Truncated
        assert_eq!(std::fs::read(&path).unwrap().len(), 0);
    }
}
