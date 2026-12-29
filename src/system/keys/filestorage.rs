//! ## FileStorage
//!
//! `filestorage` provides an implementation of the `KeyStorage` trait using a file

// Local
// Ext
use std::fs::{OpenOptions, Permissions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::{KeyStorage, KeyStorageError};
use crate::utils::fs_secure;

/// Permissions of the key file after it has been written (owner read-only)
#[cfg(posix)]
pub const KEY_FILE_MODE: u32 = 0o400;

/// File storage is an implementation o the `KeyStorage` which uses a file to store the key
pub struct FileStorage {
    dir_path: PathBuf,
}

impl FileStorage {
    /// Instantiates a new `FileStorage`
    pub fn new(dir_path: &Path) -> Self {
        FileStorage {
            dir_path: PathBuf::from(dir_path),
        }
    }

    /// Make file path for key file from `dir_path` and the application id
    fn make_file_path(&self, storage_id: &str) -> PathBuf {
        let mut p: PathBuf = self.dir_path.clone();
        let file_name = format!(".{storage_id}.key");
        p.push(file_name);
        p
    }
}

impl KeyStorage for FileStorage {
    /// Retrieve key from the key storage.
    /// The key might be acccess through an identifier, which identifies
    /// the key in the storage
    fn get_key(&self, storage_id: &str) -> Result<String, KeyStorageError> {
        let key_file: PathBuf = self.make_file_path(storage_id);
        // Check if file exists
        if !key_file.exists() {
            return Err(KeyStorageError::NoSuchKey);
        }
        // Read key from file
        match OpenOptions::new().read(true).open(key_file.as_path()) {
            Ok(mut file) => {
                let mut key: String = String::new();
                match file.read_to_string(&mut key) {
                    Ok(_) => Ok(key),
                    Err(_) => Err(KeyStorageError::ProviderError),
                }
            }
            Err(_) => Err(KeyStorageError::ProviderError),
        }
    }

    /// Set the key into the key storage
    fn set_key(&self, storage_id: &str, key: &str) -> Result<(), KeyStorageError> {
        let key_file: PathBuf = self.make_file_path(storage_id);
        // Make an existing read-only key file writable by the owner, so it can be replaced
        #[cfg(posix)]
        if key_file.exists() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                key_file.as_path(),
                Permissions::from_mode(fs_secure::PRIVATE_FILE_MODE),
            );
        }
        #[cfg(not(posix))]
        if let Ok(metadata) = std::fs::metadata(key_file.as_path()) {
            let mut permissions: Permissions = metadata.permissions();
            if permissions.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                permissions.set_readonly(false);
                let _ = std::fs::set_permissions(key_file.as_path(), permissions);
            }
        }
        // Write key; the file is accessible only by the owner
        match fs_secure::create_private_file(key_file.as_path()) {
            Ok(mut file) => {
                // Write key to file
                if file.write_all(key.as_bytes()).is_err() {
                    return Err(KeyStorageError::ProviderError);
                }
                // Set file to readonly (0400 on Unix: never readable by group and others)
                let mut permissions: Permissions = file
                    .metadata()
                    .map_err(|_| KeyStorageError::ProviderError)?
                    .permissions();
                #[cfg(posix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    permissions.set_mode(KEY_FILE_MODE);
                }
                #[cfg(not(posix))]
                permissions.set_readonly(true);
                let _ = file.set_permissions(permissions);
                Ok(())
            }
            Err(_) => Err(KeyStorageError::ProviderError),
        }
    }

    /// is_supported
    ///
    /// Returns whether the key storage is supported on the host system
    fn is_supported(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {

    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn test_system_keys_filestorage_make_dir() {
        let storage: FileStorage = FileStorage::new(Path::new("/tmp/"));
        assert_eq!(
            storage.make_file_path("bookmarks").as_path(),
            Path::new("/tmp/.bookmarks.key")
        );
    }

    #[test]
    fn test_system_keys_filestorage_ok() {
        let key_dir: tempfile::TempDir =
            tempfile::TempDir::new().expect("Could not create tempdir");
        let storage: FileStorage = FileStorage::new(key_dir.path());
        // Supported
        assert!(storage.is_supported());
        let app_name: &str = "termscp";
        let secret: &str = "Th15-15/My-Супер-Секрет";
        // Secret should not exist
        assert!(storage.get_key(app_name).is_err());
        // Write secret
        assert!(storage.set_key(app_name, secret).is_ok());
        // Get secret
        assert_eq!(storage.get_key(app_name).ok().unwrap().as_str(), secret);
    }

    #[test]
    #[cfg(posix)]
    fn should_write_key_file_readable_only_by_owner() {
        use std::os::unix::fs::PermissionsExt;

        let key_dir = tempfile::TempDir::new().unwrap();
        let storage = FileStorage::new(key_dir.path());
        let key_file = storage.make_file_path("termscp");
        // Pre-existing key file with world-readable permissions (old termscp: 0444)
        std::fs::write(&key_file, b"old-key").unwrap();
        std::fs::set_permissions(&key_file, Permissions::from_mode(0o444)).unwrap();
        // Replace key
        assert!(storage.set_key("termscp", "new-key").is_ok());
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, KEY_FILE_MODE);
        assert_eq!(mode & 0o077, 0);
        assert_eq!(storage.get_key("termscp").unwrap(), "new-key");
    }

    #[test]
    fn test_system_keys_filestorage_err() {
        let bad_dir: &Path = Path::new("/piro/poro/pero/");
        let storage: FileStorage = FileStorage::new(bad_dir);
        let app_name: &str = "termscp";
        let secret: &str = "Th15-15/My-Супер-Секрет";
        assert!(storage.set_key(app_name, secret).is_err());
    }
}
