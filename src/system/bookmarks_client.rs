//! ## BookmarksClient
//!
//! `bookmarks_client` is the module which provides an API between the Bookmarks module and the system

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::string::ToString;
use std::time::SystemTime;

use super::keys::filestorage::FileStorage;
use super::keys::keyringstorage::KeyringStorage;
use super::keys::{KeyStorage, KeyStorageError};
use crate::config::bookmarks::{Bookmark, UserHosts};
use crate::config::serialization::{SerializerError, SerializerErrorKind, deserialize, serialize};
use crate::filetransfer::FileTransferParams;
use crate::utils::crypto;
use crate::utils::fmt::fmt_time;
use crate::utils::fs_secure;
use crate::utils::random::random_alphanumeric_with_len;

/// Id of the bookmarks key in file storage
#[cfg(not(test))]
const FILE_KEY_ID: &str = "bookmarks";
#[cfg(test)] // NOTE: when running test, add -test
const FILE_KEY_ID: &str = "bookmarks-test";

/// BookmarksClient provides a layer between the host system and the bookmarks module
pub struct BookmarksClient {
    hosts: UserHosts,
    bookmarks_file: PathBuf,
    key: String,
    /// Whether the key is stored in a file instead of the OS keyring
    key_in_file: bool,
    recents_size: usize,
}

impl BookmarksClient {
    /// Instantiates a new BookmarksClient
    /// Bookmarks file path must be provided
    /// Storage path for file provider must be provided
    pub fn new(
        bookmarks_file: &Path,
        storage_path: &Path,
        recents_size: usize,
        keyring: bool,
    ) -> Result<BookmarksClient, SerializerError> {
        // Create default hosts
        let default_hosts: UserHosts = UserHosts::default();
        debug!("Setting up bookmarks client...");
        // Get key storage
        let (key_storage, service_id, fallback) = Self::keyring(storage_path, keyring);
        // Load key
        let key: String = Self::resolve_key(
            key_storage.as_ref(),
            service_id,
            fallback
                .as_ref()
                .map(|(storage, id)| (storage as &dyn KeyStorage, *id)),
        )?;
        // Without fallback the key storage is always the file storage; otherwise the key
        // is in the file when it was reused from it or could not be written to the keyring
        let key_in_file = match fallback.as_ref() {
            None => true,
            Some((storage, id)) => storage.get_key(id).is_ok_and(|k| k == key),
        };
        if key_in_file {
            info!("Bookmarks key is stored in a file; secrets are protected by file permissions");
        }
        let mut client: BookmarksClient = BookmarksClient {
            hosts: default_hosts,
            bookmarks_file: PathBuf::from(bookmarks_file),
            key,
            key_in_file,
            recents_size,
        };
        // If bookmark file doesn't exist, initialize it
        if !bookmarks_file.exists() {
            info!("Bookmarks file doesn't exist yet; creating it...");
            if let Err(err) = client.write_bookmarks() {
                error!("Failed to create bookmarks file: {}", err);
                return Err(err);
            }
        } else {
            // Load bookmarks from file
            if let Err(err) = client.read_bookmarks() {
                error!("Failed to load bookmarks: {}", err);
                return Err(err);
            }
            // Re-encrypt secrets stored with a legacy format
            if client.migrate_legacy_secrets() {
                // Keep a copy of the original file, since legacy CBC secrets are not
                // authenticated and a wrong key could go unnoticed
                match client.backup_legacy_bookmarks() {
                    Ok(()) => {
                        info!("Re-encrypted bookmarks secrets with the current format");
                        if let Err(err) = client.write_bookmarks() {
                            // Not fatal: the old file is left untouched and is still readable
                            error!("Failed to write migrated bookmarks: {}", err);
                        }
                    }
                    Err(err) => {
                        error!("Could not back up bookmarks; skipping migration: {}", err);
                        // Discard the migrated secrets, so they are never written without backup
                        client.read_bookmarks()?;
                    }
                }
            }
        }
        info!("Bookmarks client initialized");
        // Load key
        Ok(client)
    }

    /// Resolve the key used to encrypt bookmarks.
    ///
    /// The key is read from `storage`. If it has none, the key kept in `fallback` is reused.
    /// Otherwise a new key is generated and stored in `storage`, or in `fallback` when
    /// `storage` cannot be written.
    fn resolve_key(
        storage: &dyn KeyStorage,
        service_id: &str,
        fallback: Option<(&dyn KeyStorage, &str)>,
    ) -> Result<String, SerializerError> {
        match storage.get_key(service_id) {
            Ok(key) => {
                debug!("Key loaded with success");
                Ok(key)
            }
            Err(KeyStorageError::NoSuchKey) => {
                if let Some((fallback_storage, fallback_id)) = fallback {
                    match fallback_storage.get_key(fallback_id) {
                        Ok(key) => {
                            info!("Key not found in storage; reusing the key from file storage");
                            return Ok(key);
                        }
                        Err(KeyStorageError::NoSuchKey) => {}
                        // Generating a new key here would replace the existing file key
                        Err(e) => {
                            error!("Failed to get key from file storage: {}", e);
                            return Err(SerializerError::new_ex(
                                SerializerErrorKind::Io,
                                format!("Could not get key from storage: {e}"),
                            ));
                        }
                    }
                }
                // If no such key, generate key and set it into the storage
                let key: String = Self::generate_key();
                debug!("Key doesn't exist yet or could not be loaded; generated a new key");
                let mut write_err = match storage.set_key(service_id, key.as_str()) {
                    Ok(()) => return Ok(key),
                    Err(e) => e,
                };
                if let Some((fallback_storage, fallback_id)) = fallback {
                    warn!(
                        "Failed to set new key into storage: {write_err}; falling back to file storage"
                    );
                    match fallback_storage.set_key(fallback_id, key.as_str()) {
                        Ok(()) => return Ok(key),
                        Err(e) => write_err = e,
                    }
                }
                error!("Failed to set new key into storage: {}", write_err);
                Err(SerializerError::new_ex(
                    SerializerErrorKind::Io,
                    format!("Could not write key to storage: {write_err}"),
                ))
            }
            Err(e) => {
                error!("Failed to get key from storage: {}", e);
                Err(SerializerError::new_ex(
                    SerializerErrorKind::Io,
                    format!("Could not get key from storage: {e}"),
                ))
            }
        }
    }

    /// Get the key storage, the id of the key in it, and the file storage to fall back to
    /// when the keyring cannot store a new key
    fn keyring(
        storage_path: &Path,
        keyring: bool,
    ) -> (
        Box<dyn KeyStorage>,
        &'static str,
        Option<(FileStorage, &'static str)>,
    ) {
        if keyring && cfg!(feature = "keyring") {
            debug!("Setting up KeyStorage");
            let username = whoami::username().unwrap_or_default();
            let storage: KeyringStorage = KeyringStorage::new(username.as_str());
            // Check if keyring storage is supported
            #[cfg(not(test))]
            let app_name: &str = "termscp";
            #[cfg(test)] // NOTE: when running test, add -test
            let app_name: &str = "termscp-test";
            match storage.is_supported() {
                true => {
                    debug!("Using KeyringStorage");
                    let fallback = FileStorage::new(storage_path);
                    (Box::new(storage), app_name, Some((fallback, FILE_KEY_ID)))
                }
                false => {
                    warn!("KeyringStorage is not supported; using FileStorage");
                    (Box::new(FileStorage::new(storage_path)), FILE_KEY_ID, None)
                }
            }
        } else {
            debug!("Using FileStorage");
            (Box::new(FileStorage::new(storage_path)), FILE_KEY_ID, None)
        }
    }

    /// Iterate over bookmarks keys
    pub fn iter_bookmarks(&self) -> impl Iterator<Item = &String> + '_ {
        Box::new(self.hosts.bookmarks.keys())
    }

    /// Get bookmark associated to key
    pub fn get_bookmark(&self, key: &str) -> Option<FileTransferParams> {
        debug!("Getting bookmark {}", key);
        let mut entry: Bookmark = self.hosts.bookmarks.get(key).cloned()?;
        // Decrypt secrets; a secret which can't be decrypted is dropped (the user will be
        // asked for it), so that the encrypted value is never used as a credential
        entry.password = self.decrypt_secret(key, "password", entry.password.take());
        if let Some(s3) = entry.s3.as_mut() {
            s3.access_key = self.decrypt_secret(key, "access_key", s3.access_key.take());
            s3.secret_access_key =
                self.decrypt_secret(key, "secret_access_key", s3.secret_access_key.take());
        }
        // Then convert into
        Some(FileTransferParams::from(entry))
    }

    /// Decrypt the secret `field` of the bookmark `name`.
    /// Returns `None` if there is no secret or it can't be decrypted.
    fn decrypt_secret(&self, name: &str, field: &str, secret: Option<String>) -> Option<String> {
        let secret = secret?;
        match self.decrypt_str(secret.as_str()) {
            Ok(plain) => Some(plain),
            Err(_) => {
                // NOTE: never log the encrypted value
                error!(
                    "Failed to decrypt `{}` for bookmark {}: wrong key or corrupted data; the secret will be ignored",
                    field, name
                );
                None
            }
        }
    }

    /// Returns whether the key used to encrypt the secrets is stored in a file
    /// (with owner-only permissions) instead of the OS keyring
    pub fn key_stored_in_file(&self) -> bool {
        self.key_in_file
    }

    /// Returns whether the bookmark `name` has saved secrets (password or keys)
    pub fn bookmark_has_secrets(&self, name: &str) -> bool {
        self.hosts.bookmarks.get(name).is_some_and(|b| {
            b.password.is_some()
                || b.s3
                    .as_ref()
                    .is_some_and(|s3| s3.access_key.is_some() || s3.secret_access_key.is_some())
        })
    }

    /// Path of the backup of the bookmarks file taken before migrating secrets to `v2`
    fn legacy_backup_path(&self) -> PathBuf {
        let mut name = self
            .bookmarks_file
            .file_name()
            .map(std::ffi::OsStr::to_os_string)
            .unwrap_or_else(|| "bookmarks.toml".into());
        name.push(".pre-v2.bak");
        self.bookmarks_file.with_file_name(name)
    }

    /// Copy the bookmarks file to [`Self::legacy_backup_path`] (owner-only permissions),
    /// unless a backup already exists.
    fn backup_legacy_bookmarks(&self) -> std::io::Result<()> {
        let backup = self.legacy_backup_path();
        match std::fs::symlink_metadata(&backup) {
            Ok(m) if m.file_type().is_file() => {
                debug!("Bookmarks backup {} already exists", backup.display());
                return Ok(());
            }
            Ok(_) => {
                return Err(std::io::Error::other(format!(
                    "{} exists and is not a regular file",
                    backup.display()
                )));
            }
            Err(_) => {}
        }
        let mut src = std::fs::File::open(self.bookmarks_file.as_path())?;
        let mut dst = fs_secure::create_private_file(backup.as_path())?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
        info!("Saved a backup of the bookmarks to {}", backup.display());
        Ok(())
    }

    /// Returns all the secrets stored in bookmarks and recents as `(name, field, secret)`
    fn iter_secrets_mut(&mut self) -> Vec<(&str, &'static str, &mut Option<String>)> {
        let mut secrets = Vec::new();
        for (name, bookmark) in self
            .hosts
            .bookmarks
            .iter_mut()
            .chain(self.hosts.recents.iter_mut())
        {
            secrets.push((name.as_str(), "password", &mut bookmark.password));
            if let Some(s3) = bookmark.s3.as_mut() {
                secrets.push((name.as_str(), "access_key", &mut s3.access_key));
                secrets.push((
                    name.as_str(),
                    "secret_access_key",
                    &mut s3.secret_access_key,
                ));
            }
        }
        secrets
    }

    /// Re-encrypt with the current format every secret stored with a legacy format.
    /// Secrets which can't be decrypted are left untouched.
    ///
    /// Legacy CBC secrets are not authenticated: with a wrong key they may decrypt to
    /// garbage. They are migrated only if the key is confirmed (another secret was
    /// decrypted with an authenticated format) or the plaintext has no control characters.
    ///
    /// Returns whether any secret has been changed.
    fn migrate_legacy_secrets(&mut self) -> bool {
        let key = self.key.clone();
        let mut secrets = self.iter_secrets_mut();
        // The key is confirmed if any authenticated (GCM) secret decrypts with it
        let key_confirmed = secrets.iter().any(|(_, _, secret)| {
            secret.as_deref().is_some_and(|s| {
                crypto::decrypt(key.as_str(), s)
                    .is_ok_and(|(_, format)| format != crypto::SecretFormat::LegacyCbc)
            })
        });
        let mut changed = false;
        for (name, field, secret) in secrets.iter_mut() {
            let Some(value) = secret.as_mut() else {
                continue;
            };
            match crypto::decrypt(key.as_str(), value.as_str()) {
                Ok((plain, crypto::SecretFormat::LegacyCbc))
                    if !key_confirmed && plain.chars().any(char::is_control) =>
                {
                    warn!(
                        "`{}` for bookmark {} may have been decrypted with a wrong key; leaving it unchanged",
                        field, name
                    );
                }
                Ok((plain, format)) if format.is_legacy() => {
                    match crypto::encrypt(key.as_str(), plain.as_str()) {
                        Ok(encrypted) => {
                            debug!("Re-encrypted `{}` for bookmark {}", field, name);
                            *value = encrypted;
                            changed = true;
                        }
                        Err(err) => {
                            error!("Failed to re-encrypt `{}` for {}: {}", field, name, err)
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => warn!(
                    "Could not decrypt `{}` for bookmark {}; leaving it unchanged",
                    field, name
                ),
            }
        }
        changed
    }

    /// Add a new recent to bookmarks
    pub fn add_bookmark<S: AsRef<str>>(
        &mut self,
        name: S,
        params: FileTransferParams,
        save_password: bool,
    ) -> Result<(), SerializerError> {
        let name: String = name.as_ref().to_string();
        if name.is_empty() {
            error!("Bookmark name is empty; ignoring add_bookmark request");
            return Ok(());
        }
        // Make bookmark
        info!("Added bookmark {}", name);
        let mut host: Bookmark = self.make_bookmark(params)?;
        // If not save_password, set secrets to `None`
        if !save_password {
            host.password = None;
            if let Some(s3) = host.s3.as_mut() {
                s3.access_key = None;
                s3.secret_access_key = None;
            }
        }
        self.hosts.bookmarks.insert(name, host);
        Ok(())
    }

    /// Delete entry from bookmarks
    pub fn del_bookmark(&mut self, name: &str) {
        let _ = self.hosts.bookmarks.remove(name);
        info!("Removed bookmark {}", name);
    }
    /// Iterate over recents keys
    pub fn iter_recents(&self) -> impl Iterator<Item = &String> + '_ {
        Box::new(self.hosts.recents.keys())
    }

    /// Get recent associated to key
    pub fn get_recent(&self, key: &str) -> Option<FileTransferParams> {
        // NOTE: password is not decrypted; recents will never have password
        info!("Getting bookmark {}", key);
        let entry: Bookmark = self.hosts.recents.get(key).cloned()?;
        Some(FileTransferParams::from(entry))
    }

    /// Add a new recent to bookmarks
    pub fn add_recent(&mut self, params: FileTransferParams) -> Result<(), SerializerError> {
        // Make bookmark
        let mut host: Bookmark = self.make_bookmark(params)?;
        // Null password for recents
        host.password = None;
        if let Some(s3) = host.s3.as_mut() {
            s3.access_key = None;
            s3.secret_access_key = None;
        }
        // Check if duplicated
        for (key, value) in &self.hosts.recents {
            if *value == host {
                debug!("Discarding recent since duplicated ({})", key);
                // Don't save duplicates
                return Ok(());
            }
        }
        // If hosts size is bigger than self.recents_size; pop last
        if self.hosts.recents.len() >= self.recents_size {
            // Get keys
            let mut keys: Vec<String> = Vec::with_capacity(self.hosts.recents.len());
            for key in self.hosts.recents.keys() {
                keys.push(key.clone());
            }
            // Sort keys; NOTE: most recent is the last element
            keys.sort();
            // Delete keys starting from the last one
            for key in keys.iter() {
                let _ = self.hosts.recents.remove(key);
                debug!("Removed recent bookmark {}", key);
                // If length is < self.recents_size; break
                if self.hosts.recents.len() < self.recents_size {
                    break;
                }
            }
        }
        let name: String = fmt_time(SystemTime::now(), "ISO%Y%m%dT%H%M%S");
        info!("Saved recent host {}", name);
        self.hosts.recents.insert(name, host);
        Ok(())
    }

    /// Delete entry from recents
    pub fn del_recent(&mut self, name: &str) {
        let _ = self.hosts.recents.remove(name);
        info!("Removed recent host {}", name);
    }

    /// Write bookmarks to file
    pub fn write_bookmarks(&self) -> Result<(), SerializerError> {
        debug!("Writing bookmarks");
        // Write to a private temporary file and rename it over the bookmarks file,
        // so that bookmarks are never lost if writing fails halfway
        let mut ser_err: Option<SerializerError> = None;
        let res = fs_secure::write_private_file_atomic(self.bookmarks_file.as_path(), |file| {
            let writer = file.try_clone()?;
            serialize(&self.hosts, Box::new(writer)).map_err(|err| {
                let io_err = std::io::Error::other(err.to_string());
                ser_err = Some(err);
                io_err
            })
        });
        match (res, ser_err) {
            (Ok(()), _) => Ok(()),
            (Err(_), Some(err)) => {
                error!("Failed to serialize bookmarks: {}", err);
                Err(err)
            }
            (Err(err), None) => {
                error!("Failed to write bookmarks: {}", err);
                Err(SerializerError::new_ex(
                    SerializerErrorKind::Io,
                    err.to_string(),
                ))
            }
        }
    }

    /// Read bookmarks from file
    fn read_bookmarks(&mut self) -> Result<(), SerializerError> {
        // Open bookmarks file for read
        debug!("Reading bookmarks");
        match OpenOptions::new()
            .read(true)
            .open(self.bookmarks_file.as_path())
        {
            Ok(reader) => {
                // Deserialize
                match deserialize(Box::new(reader)) {
                    Ok(hosts) => {
                        self.hosts = hosts;
                        Ok(())
                    }
                    Err(err) => Err(err),
                }
            }
            Err(err) => {
                error!("Failed to read bookmarks: {}", err);
                Err(SerializerError::new_ex(
                    SerializerErrorKind::Io,
                    err.to_string(),
                ))
            }
        }
    }

    /// Generate a new AES key
    fn generate_key() -> String {
        // Generate 256 bytes (2048 bits) key
        random_alphanumeric_with_len(256)
    }

    /// Make bookmark from credentials
    fn make_bookmark(&self, params: FileTransferParams) -> Result<Bookmark, SerializerError> {
        let mut bookmark: Bookmark = Bookmark::from(params);
        // Encrypt password
        if let Some(pwd) = bookmark.password {
            bookmark.password = Some(self.encrypt_str(pwd.as_str())?);
        }
        // Encrypt aws s3 params
        if let Some(s3) = bookmark.s3.as_mut() {
            if let Some(access_key) = s3.access_key.as_mut() {
                *access_key = self.encrypt_str(access_key.as_str())?;
            }
            if let Some(secret_access_key) = s3.secret_access_key.as_mut() {
                *secret_access_key = self.encrypt_str(secret_access_key.as_str())?;
            }
        }
        Ok(bookmark)
    }

    /// Encrypt provided string with the current format (see [`crypto::encrypt`])
    fn encrypt_str(&self, txt: &str) -> Result<String, SerializerError> {
        crypto::encrypt(self.key.as_str(), txt).map_err(|err| {
            SerializerError::new_ex(SerializerErrorKind::Serialization, err.to_string())
        })
    }

    /// Decrypt provided string (any supported format, see [`crypto::decrypt`])
    fn decrypt_str(&self, secret: &str) -> Result<String, SerializerError> {
        match crypto::decrypt(self.key.as_str(), secret) {
            Ok((txt, _)) => Ok(txt),
            Err(err) => Err(SerializerError::new_ex(
                SerializerErrorKind::Syntax,
                err.to_string(),
            )),
        }
    }
}

#[cfg(test)]
#[cfg(not(target_os = "macos"))] // CI/CD blocks
mod tests {

    use std::thread::sleep;
    use std::time::Duration;

    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    use super::*;
    use crate::filetransfer::params::{
        AwsS3Params, DEFAULT_GCS_ENDPOINT, GenericProtocolParams, GoogleCloudStorageParams,
    };
    use crate::filetransfer::{FileTransferProtocol, ProtocolParams};

    #[test]

    fn test_system_bookmarks_new() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Verify client
        assert_eq!(client.hosts.bookmarks.len(), 0);
        assert_eq!(client.hosts.recents.len(), 0);
        assert_eq!(client.key.len(), 256);
        assert_eq!(client.bookmarks_file, cfg_path);
        assert_eq!(client.recents_size, 16);
    }

    #[test]

    fn test_system_bookmarks_new_from_existing() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add some bookmarks
        assert!(
            client
                .add_bookmark(
                    "raspberry",
                    make_generic_ftparams(
                        FileTransferProtocol::Sftp,
                        "192.168.1.31",
                        22,
                        "pi",
                        Some("mypassword"),
                    ),
                    true,
                )
                .is_ok()
        );
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.31",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        let recent_key: String = String::from(client.iter_recents().next().unwrap());
        assert!(client.write_bookmarks().is_ok());
        let key: String = client.key.clone();
        // Re-initialize a client
        let client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Verify it loaded parameters correctly
        assert_eq!(client.key, key);
        let bookmark = ftparams_to_tup(client.get_bookmark("raspberry").unwrap());
        assert_eq!(bookmark.0, String::from("192.168.1.31"));
        assert_eq!(bookmark.1, 22);
        assert_eq!(bookmark.2, FileTransferProtocol::Sftp);
        assert_eq!(bookmark.3, String::from("pi"));
        assert_eq!(*bookmark.4.as_ref().unwrap(), String::from("mypassword"));
        let bookmark = ftparams_to_tup(client.get_recent(&recent_key).unwrap());
        assert_eq!(bookmark.0, String::from("192.168.1.31"));
        assert_eq!(bookmark.1, 22);
        assert_eq!(bookmark.2, FileTransferProtocol::Sftp);
        assert_eq!(bookmark.3, String::from("pi"));
        assert_eq!(bookmark.4, None);
    }

    #[test]
    fn should_make_s3_bookmark_with_secrets() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add s3 bookmark
        assert!(
            client
                .add_bookmark("my-bucket", make_s3_ftparams(), true)
                .is_ok()
        );
        // Verify bookmark
        let bookmark = client.get_bookmark("my-bucket").unwrap();
        assert_eq!(bookmark.protocol, FileTransferProtocol::AwsS3);
        let params = bookmark.params.s3_params().unwrap();
        assert_eq!(params.access_key.as_deref().unwrap(), "pippo");
        assert_eq!(params.profile.as_deref().unwrap(), "test");
        assert_eq!(params.secret_access_key.as_deref().unwrap(), "pluto");
        assert_eq!(params.bucket_name.as_str(), "omar");
        assert_eq!(params.region.as_deref().unwrap(), "eu-west-1");
    }

    #[test]
    fn should_make_s3_bookmark_without_secrets() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add s3 bookmark
        assert!(
            client
                .add_bookmark("my-bucket", make_s3_ftparams(), false)
                .is_ok()
        );
        // Verify bookmark
        let bookmark = client.get_bookmark("my-bucket").unwrap();
        assert_eq!(bookmark.protocol, FileTransferProtocol::AwsS3);
        let params = bookmark.params.s3_params().unwrap();
        assert_eq!(params.profile.as_deref().unwrap(), "test");
        assert_eq!(params.bucket_name.as_str(), "omar");
        assert_eq!(params.region.as_deref().unwrap(), "eu-west-1");
        // secrets
        assert_eq!(params.access_key, None);
        assert_eq!(params.secret_access_key, None);
    }

    #[test]
    fn should_make_s3_recent() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add s3 bookmark
        assert!(client.add_recent(make_s3_ftparams()).is_ok());
        // Verify bookmark
        let bookmark = client.iter_recents().next().unwrap();
        let bookmark = client.get_recent(bookmark).unwrap();
        assert_eq!(bookmark.protocol, FileTransferProtocol::AwsS3);
        let params = bookmark.params.s3_params().unwrap();
        assert_eq!(params.profile.as_deref().unwrap(), "test");
        assert_eq!(params.bucket_name.as_str(), "omar");
        assert_eq!(params.region.as_deref().unwrap(), "eu-west-1");
        // secrets
        assert_eq!(params.access_key, None);
        assert_eq!(params.secret_access_key, None);
    }

    #[test]
    fn should_preserve_gcs_service_account_path_for_saved_bookmarks() {
        for save_password in [true, false] {
            let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
            let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
            let mut client =
                BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();

            client
                .add_bookmark(
                    "gcs-bucket",
                    make_gcs_ftparams(Some("/keys/archive.json")),
                    save_password,
                )
                .unwrap();

            let bookmark = client.get_bookmark("gcs-bucket").unwrap();
            let params = bookmark.params.gcs_params().unwrap();
            assert_eq!(params.bucket_name, "archive-bucket");
            assert_eq!(params.endpoint, DEFAULT_GCS_ENDPOINT);
            assert_eq!(
                params.service_account_key.as_deref(),
                Some("/keys/archive.json")
            );
            assert_eq!(bookmark.password_missing(), false);
        }
    }

    #[test]
    fn should_make_gcs_recent_without_password() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();

        client
            .add_recent(make_gcs_ftparams(Some("/keys/archive.json")).remote_path(Some("/backups")))
            .unwrap();

        let recent_key = client.iter_recents().next().unwrap().clone();
        let recent = client.get_recent(&recent_key).unwrap();
        let params = recent.params.gcs_params().unwrap();
        assert_eq!(params.bucket_name, "archive-bucket");
        assert_eq!(params.endpoint, DEFAULT_GCS_ENDPOINT);
        assert_eq!(
            params.service_account_key.as_deref(),
            Some("/keys/archive.json")
        );
        assert_eq!(recent.password_missing(), false);
        assert_eq!(recent.remote_path.as_deref(), Some(Path::new("/backups")));
    }

    #[test]

    fn test_system_bookmarks_manipulate_bookmarks() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add bookmark
        assert!(
            client
                .add_bookmark(
                    "raspberry",
                    make_generic_ftparams(
                        FileTransferProtocol::Sftp,
                        "192.168.1.31",
                        22,
                        "pi",
                        Some("mypassword"),
                    ),
                    true,
                )
                .is_ok()
        );
        assert!(
            client
                .add_bookmark(
                    "raspberry2",
                    make_generic_ftparams(
                        FileTransferProtocol::Sftp,
                        "192.168.1.31",
                        22,
                        "pi",
                        Some("mypassword2"),
                    ),
                    true,
                )
                .is_ok()
        );
        // Iter
        assert_eq!(client.iter_bookmarks().count(), 2);
        // Get bookmark
        let bookmark = ftparams_to_tup(client.get_bookmark(&String::from("raspberry")).unwrap());
        assert_eq!(bookmark.0, String::from("192.168.1.31"));
        assert_eq!(bookmark.1, 22);
        assert_eq!(bookmark.2, FileTransferProtocol::Sftp);
        assert_eq!(bookmark.3, String::from("pi"));
        assert_eq!(*bookmark.4.as_ref().unwrap(), String::from("mypassword"));
        // Write bookmarks
        assert!(client.write_bookmarks().is_ok());
        // Delete bookmark
        client.del_bookmark(&String::from("raspberry"));
        // Get unexisting bookmark
        assert!(client.get_bookmark(&String::from("raspberry")).is_none());
        // Write bookmarks
        assert!(client.write_bookmarks().is_ok());
    }

    #[test]
    fn test_system_bookmarks_bad_bookmark_name() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add bookmark with empty name should be silently ignored
        assert!(
            client
                .add_bookmark(
                    "",
                    make_generic_ftparams(
                        FileTransferProtocol::Sftp,
                        "192.168.1.31",
                        22,
                        "pi",
                        Some("mypassword"),
                    ),
                    true,
                )
                .is_ok()
        );
        // No bookmark should have been added
        assert_eq!(client.iter_bookmarks().count(), 0);
    }

    #[test]
    fn save_bookmark_wno_password() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add bookmark
        assert!(
            client
                .add_bookmark(
                    "raspberry",
                    make_generic_ftparams(
                        FileTransferProtocol::Sftp,
                        "192.168.1.31",
                        22,
                        "pi",
                        Some("mypassword"),
                    ),
                    false,
                )
                .is_ok()
        );
        let bookmark = ftparams_to_tup(client.get_bookmark(&String::from("raspberry")).unwrap());
        assert_eq!(bookmark.0, String::from("192.168.1.31"));
        assert_eq!(bookmark.1, 22);
        assert_eq!(bookmark.2, FileTransferProtocol::Sftp);
        assert_eq!(bookmark.3, String::from("pi"));
        assert_eq!(bookmark.4, None);
    }

    #[test]

    fn test_system_bookmarks_manipulate_recents() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add bookmark
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.31",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        // Iter
        assert_eq!(client.iter_recents().count(), 1);
        let key: String = String::from(client.iter_recents().next().unwrap());
        // Get bookmark
        let bookmark = ftparams_to_tup(client.get_recent(&key).unwrap());
        assert_eq!(bookmark.0, String::from("192.168.1.31"));
        assert_eq!(bookmark.1, 22);
        assert_eq!(bookmark.2, FileTransferProtocol::Sftp);
        assert_eq!(bookmark.3, String::from("pi"));
        assert_eq!(bookmark.4, None);
        // Write bookmarks
        assert!(client.write_bookmarks().is_ok());
        // Delete bookmark
        client.del_recent(&key);
        // Get unexisting bookmark
        assert!(client.get_bookmark(&key).is_none());
        // Write bookmarks
        assert!(client.write_bookmarks().is_ok());
    }

    #[test]

    fn test_system_bookmarks_dup_recent() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add bookmark
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.31",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.31",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        // There should be only one recent
        assert_eq!(client.iter_recents().count(), 1);
    }

    #[test]

    fn test_system_bookmarks_recents_more_than_limit() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 2, true).unwrap();
        // Add recent, wait 1 second for each one (cause the name depends on time)
        // 1
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.1",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        sleep(Duration::from_secs(1));
        // 2
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.2",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        sleep(Duration::from_secs(1));
        // 3
        assert!(
            client
                .add_recent(make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.3",
                    22,
                    "pi",
                    Some("mypassword"),
                ))
                .is_ok()
        );
        // Limit is 2
        assert_eq!(client.iter_recents().count(), 2);
        // Check that 192.168.1.1 has been removed
        let key: String = client.iter_recents().next().unwrap().clone();
        assert!(matches!(
            client
                .hosts
                .recents
                .get(&key)
                .unwrap()
                .address
                .as_ref()
                .cloned()
                .unwrap_or_default()
                .as_str(),
            "192.168.1.2" | "192.168.1.3"
        ));
        let key: String = client.iter_recents().nth(1).unwrap().clone();
        assert!(matches!(
            client
                .hosts
                .recents
                .get(&key)
                .unwrap()
                .address
                .as_ref()
                .cloned()
                .unwrap_or_default()
                .as_str(),
            "192.168.1.2" | "192.168.1.3"
        ));
    }

    #[test]
    fn test_system_bookmarks_add_bookmark_empty() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Add bookmark with empty name should be silently ignored
        assert!(
            client
                .add_bookmark(
                    "",
                    make_generic_ftparams(
                        FileTransferProtocol::Sftp,
                        "192.168.1.31",
                        22,
                        "pi",
                        Some("mypassword"),
                    ),
                    true,
                )
                .is_ok()
        );
        // No bookmark should have been added
        assert_eq!(client.iter_bookmarks().count(), 0);
    }

    #[test]
    fn test_system_bookmarks_decrypt_str() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Initialize a new bookmarks client
        let mut client: BookmarksClient =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        client.key = "MYSUPERSECRETKEY".to_string();
        assert_eq!(
            client.decrypt_str("z4Z6LpcpYqBW4+bkIok+5A==").ok().unwrap(),
            "Hello world!"
        );
        assert!(client.decrypt_str("bidoof").is_err());
    }

    #[test]
    fn should_return_bookmark_when_password_decryption_fails() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        let mut bookmark = Bookmark::from(make_generic_ftparams(
            FileTransferProtocol::Sftp,
            "192.168.1.31",
            22,
            "pi",
            Some("mypassword"),
        ));
        bookmark.password = Some(String::from("not-valid-base64"));
        client
            .hosts
            .bookmarks
            .insert(String::from("raspberry"), bookmark);

        let bookmark = ftparams_to_tup(client.get_bookmark("raspberry").unwrap());

        assert_eq!(bookmark.0, String::from("192.168.1.31"));
        assert_eq!(bookmark.1, 22);
        assert_eq!(bookmark.2, FileTransferProtocol::Sftp);
        assert_eq!(bookmark.3, String::from("pi"));
        // The encrypted value must never be used as password
        assert_eq!(bookmark.4, None);
    }

    #[test]
    fn should_return_s3_bookmark_when_secret_decryption_fails() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        let mut bookmark = Bookmark::from(make_s3_ftparams());
        let s3 = bookmark.s3.as_mut().unwrap();
        s3.access_key = Some(String::from("bad-access-key"));
        s3.secret_access_key = Some(String::from("bad-secret-key"));
        client
            .hosts
            .bookmarks
            .insert(String::from("my-bucket"), bookmark);

        let bookmark = client.get_bookmark("my-bucket").unwrap();
        let params = bookmark.params.s3_params().unwrap();

        assert_eq!(bookmark.protocol, FileTransferProtocol::AwsS3);
        assert_eq!(params.bucket_name.as_str(), "omar");
        assert_eq!(params.region.as_deref(), Some("eu-west-1"));
        assert_eq!(params.access_key, None);
        assert_eq!(params.secret_access_key, None);
    }

    #[test]
    fn should_drop_password_encrypted_with_another_key() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        let mut bookmark = Bookmark::from(make_generic_ftparams(
            FileTransferProtocol::Sftp,
            "192.168.1.31",
            22,
            "pi",
            None,
        ));
        bookmark.password = Some(crypto::encrypt("another-key", "mypassword").unwrap());
        client
            .hosts
            .bookmarks
            .insert(String::from("raspberry"), bookmark);
        let bookmark = ftparams_to_tup(client.get_bookmark("raspberry").unwrap());
        assert_eq!(bookmark.4, None);
    }

    #[test]
    fn should_save_new_secrets_with_v2_format() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        client
            .add_bookmark("my-bucket", make_s3_ftparams(), true)
            .unwrap();
        let stored = client.hosts.bookmarks.get("my-bucket").unwrap();
        let s3 = stored.s3.as_ref().unwrap();
        assert!(s3.access_key.as_deref().unwrap().starts_with("v2:"));
        assert!(s3.secret_access_key.as_deref().unwrap().starts_with("v2:"));
        assert!(client.bookmark_has_secrets("my-bucket"));
        client
            .add_bookmark("no-secrets", make_s3_ftparams(), false)
            .unwrap();
        assert!(!client.bookmark_has_secrets("no-secrets"));
        assert!(!client.bookmark_has_secrets("missing"));
    }

    #[test]
    fn should_migrate_legacy_secrets_to_v2() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Create the client to generate the key, then write a bookmarks file as created by
        // older versions of termscp: CBC (magic-crypt) and AES-128-GCM secrets
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        let key = client.key.clone();
        drop(client);
        let legacy_cbc = encrypt_legacy_cbc(&key, "mypassword");
        let legacy_gcm = crypto::test_utils::encrypt_legacy_gcm(&key, "pluto");
        let legacy_gcm_access = crypto::test_utils::encrypt_legacy_gcm(&key, "pippo");
        let undecryptable = crypto::encrypt("another-key", "lost").unwrap();
        let legacy_file = format!(
            r#"[bookmarks.raspberry]
address = "192.168.1.31"
port = 22
protocol = "SFTP"
username = "pi"
password = "{legacy_cbc}"

[bookmarks.broken]
address = "192.168.1.32"
port = 22
protocol = "SFTP"
username = "pi"
password = "{undecryptable}"

[bookmarks.my-bucket]
protocol = "S3"

[bookmarks.my-bucket.s3]
bucket = "omar"
region = "eu-west-1"
access_key = "{legacy_gcm_access}"
secret_access_key = "{legacy_gcm}"

[recents]
"#
        );
        std::fs::write(&cfg_path, legacy_file).unwrap();

        // Load: secrets are re-encrypted with v2 and the file is rewritten
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        assert_eq!(client.key, key);
        let content = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!content.contains(&legacy_cbc));
        assert!(!content.contains(&legacy_gcm));
        assert!(!content.contains(&legacy_gcm_access));
        // Secrets which can't be decrypted are kept as they are
        assert!(content.contains(&undecryptable));
        // A backup of the original file is kept
        let backup = tmp_dir.path().join("bookmarks.toml.pre-v2.bak");
        let backup_content = std::fs::read_to_string(&backup).unwrap();
        assert!(backup_content.contains(&legacy_cbc));
        assert!(backup_content.contains(&legacy_gcm));
        #[cfg(posix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let stored = client.hosts.bookmarks.get("raspberry").unwrap();
        assert!(stored.password.as_deref().unwrap().starts_with("v2:"));

        // Reload: no data lost
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        assert_eq!(client.iter_bookmarks().count(), 3);
        let raspberry = ftparams_to_tup(client.get_bookmark("raspberry").unwrap());
        assert_eq!(raspberry.0, "192.168.1.31");
        assert_eq!(raspberry.3, "pi");
        assert_eq!(raspberry.4.as_deref(), Some("mypassword"));
        let bucket = client.get_bookmark("my-bucket").unwrap();
        let s3 = bucket.params.s3_params().unwrap();
        assert_eq!(s3.bucket_name, "omar");
        assert_eq!(s3.access_key.as_deref(), Some("pippo"));
        assert_eq!(s3.secret_access_key.as_deref(), Some("pluto"));
        let broken = ftparams_to_tup(client.get_bookmark("broken").unwrap());
        assert_eq!(broken.0, "192.168.1.32");
        assert_eq!(broken.4, None);
    }

    /// Write a bookmarks file with the provided `(name, password)` entries
    fn write_bookmarks_file(path: &Path, entries: &[(&str, &str)]) {
        let mut content = String::new();
        for (name, password) in entries {
            content.push_str(&format!(
                "[bookmarks.{name}]\naddress = \"192.168.1.31\"\nport = 22\nprotocol = \"SFTP\"\nusername = \"pi\"\npassword = \"{password}\"\n\n"
            ));
        }
        content.push_str("[recents]\n");
        std::fs::write(path, content).unwrap();
    }

    fn make_key(cfg_path: &Path, key_path: &Path) -> String {
        BookmarksClient::new(cfg_path, key_path, 16, true)
            .unwrap()
            .key
    }

    #[test]
    fn should_not_migrate_unconfirmed_cbc_secret_with_control_chars() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let key = make_key(&cfg_path, &key_path);
        // Looks like garbage produced by a wrong key: must not be re-encrypted
        let suspicious = encrypt_legacy_cbc(&key, "pass\u{1}word");
        write_bookmarks_file(&cfg_path, &[("raspberry", &suspicious)]);
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        assert_eq!(
            client.hosts.bookmarks["raspberry"].password.as_deref(),
            Some(suspicious.as_str())
        );
        assert!(
            std::fs::read_to_string(&cfg_path)
                .unwrap()
                .contains(&suspicious)
        );
        assert!(!tmp_dir.path().join("bookmarks.toml.pre-v2.bak").exists());
    }

    #[test]
    fn should_migrate_cbc_secret_with_control_chars_when_key_is_confirmed() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let key = make_key(&cfg_path, &key_path);
        let cbc = encrypt_legacy_cbc(&key, "pass\u{1}word");
        // An authenticated secret confirms the key
        let gcm = crypto::test_utils::encrypt_legacy_gcm(&key, "other");
        write_bookmarks_file(&cfg_path, &[("raspberry", &cbc), ("other", &gcm)]);
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        let stored = client.hosts.bookmarks["raspberry"]
            .password
            .clone()
            .unwrap();
        assert!(stored.starts_with("v2:"));
        assert_eq!(
            ftparams_to_tup(client.get_bookmark("raspberry").unwrap())
                .4
                .as_deref(),
            Some("pass\u{1}word")
        );
    }

    #[test]
    fn should_not_overwrite_existing_backup() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let key = make_key(&cfg_path, &key_path);
        let backup = tmp_dir.path().join("bookmarks.toml.pre-v2.bak");
        std::fs::write(&backup, "first backup").unwrap();
        write_bookmarks_file(
            &cfg_path,
            &[("raspberry", &encrypt_legacy_cbc(&key, "mypassword"))],
        );
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        assert!(
            client.hosts.bookmarks["raspberry"]
                .password
                .as_deref()
                .unwrap()
                .starts_with("v2:")
        );
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "first backup");
    }

    #[test]
    fn should_not_migrate_when_backup_fails() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let key = make_key(&cfg_path, &key_path);
        let legacy = encrypt_legacy_cbc(&key, "mypassword");
        write_bookmarks_file(&cfg_path, &[("raspberry", &legacy)]);
        // The backup path is occupied by a directory: the backup can't be written
        std::fs::create_dir(tmp_dir.path().join("bookmarks.toml.pre-v2.bak")).unwrap();
        let client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        // Neither the file nor the loaded bookmarks are migrated
        assert!(
            std::fs::read_to_string(&cfg_path)
                .unwrap()
                .contains(&legacy)
        );
        assert_eq!(
            client.hosts.bookmarks["raspberry"].password.as_deref(),
            Some(legacy.as_str())
        );
        // The password still works
        assert_eq!(
            ftparams_to_tup(client.get_bookmark("raspberry").unwrap())
                .4
                .as_deref(),
            Some("mypassword")
        );
    }

    #[test]
    fn should_not_rewrite_bookmarks_without_legacy_secrets() {
        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        client
            .add_bookmark(
                "raspberry",
                make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.31",
                    22,
                    "pi",
                    Some("mypassword"),
                ),
                true,
            )
            .unwrap();
        client.write_bookmarks().unwrap();
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, true).unwrap();
        assert!(!client.migrate_legacy_secrets());
    }

    #[test]
    #[cfg(posix)]
    fn should_store_bookmarks_and_key_with_private_permissions_without_keyring() {
        use std::os::unix::fs::PermissionsExt;

        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        let tmp_dir: tempfile::TempDir = TempDir::new().ok().unwrap();
        let (cfg_path, key_path): (PathBuf, PathBuf) = get_paths(tmp_dir.path());
        // Old bookmarks file created with umask 022
        std::fs::write(&cfg_path, "[bookmarks]\n\n[recents]\n").unwrap();
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut client =
            BookmarksClient::new(cfg_path.as_path(), key_path.as_path(), 16, false).unwrap();
        assert!(client.key_stored_in_file());
        client
            .add_bookmark(
                "raspberry",
                make_generic_ftparams(
                    FileTransferProtocol::Sftp,
                    "192.168.1.31",
                    22,
                    "pi",
                    Some("mypassword"),
                ),
                true,
            )
            .unwrap();
        client.write_bookmarks().unwrap();
        assert_eq!(mode_of(&cfg_path) & 0o077, 0);
        let key_file = key_path.join(format!(".{FILE_KEY_ID}.key"));
        assert_eq!(mode_of(&key_file) & 0o077, 0);
    }

    /// Encrypt like `magic-crypt` v4 did (AES-128-CBC, MD5 key, zero IV)
    fn encrypt_legacy_cbc(key: &str, input: &str) -> String {
        use aes::cipher::block_padding::Pkcs7;
        use aes::cipher::{BlockModeEncrypt, KeyIvInit};
        use base64::Engine;
        use md5::{Digest, Md5};

        let key: [u8; 16] = Md5::digest(key.as_bytes()).into();
        let enc = cbc::Encryptor::<aes::Aes128>::new(&key.into(), &[0u8; 16].into());
        base64::engine::general_purpose::STANDARD
            .encode(enc.encrypt_padded_vec::<Pkcs7>(input.as_bytes()))
    }

    /// Get paths for configuration and key for bookmarks
    fn get_paths(dir: &Path) -> (PathBuf, PathBuf) {
        let k: PathBuf = PathBuf::from(dir);
        let mut c: PathBuf = k.clone();
        c.push("bookmarks.toml");
        (c, k)
    }

    fn make_generic_ftparams(
        protocol: FileTransferProtocol,
        address: &str,
        port: u16,
        username: &str,
        password: Option<&str>,
    ) -> FileTransferParams {
        let params = ProtocolParams::Generic(
            GenericProtocolParams::default()
                .address(address)
                .port(port)
                .username(Some(username))
                .password(password),
        );
        FileTransferParams::new(protocol, params)
    }

    fn make_s3_ftparams() -> FileTransferParams {
        FileTransferParams::new(
            FileTransferProtocol::AwsS3,
            ProtocolParams::AwsS3(
                AwsS3Params::new("omar", Some("eu-west-1"), Some("test"))
                    .endpoint(Some("http://localhost:9000"))
                    .new_path_style(false)
                    .access_key(Some("pippo"))
                    .secret_access_key(Some("pluto"))
                    .security_token(Some("omar"))
                    .session_token(Some("gerry-scotti")),
            ),
        )
    }

    fn make_gcs_ftparams(service_account_key: Option<&str>) -> FileTransferParams {
        FileTransferParams::new(
            FileTransferProtocol::GoogleCloudStorage,
            ProtocolParams::GoogleCloudStorage(
                GoogleCloudStorageParams::new("archive-bucket")
                    .service_account_key(service_account_key),
            ),
        )
    }

    fn ftparams_to_tup(
        params: FileTransferParams,
    ) -> (String, u16, FileTransferProtocol, String, Option<String>) {
        let protocol = params.protocol;
        let p = params.params.generic_params().unwrap();
        (
            p.address.clone(),
            p.port,
            protocol,
            p.username.as_ref().cloned().unwrap_or_default(),
            p.password.as_ref().cloned(),
        )
    }
}

#[cfg(test)]
mod key_resolution_tests {

    use std::cell::{Cell, RefCell};

    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    use super::*;

    /// In-memory key storage with switchable failures.
    #[derive(Default)]
    struct MockStorage {
        key: RefCell<Option<String>>,
        fail_get: bool,
        fail_set: bool,
        set_calls: Cell<usize>,
    }

    impl KeyStorage for MockStorage {
        fn get_key(&self, _storage_id: &str) -> Result<String, KeyStorageError> {
            if self.fail_get {
                return Err(KeyStorageError::ProviderError);
            }
            self.key.borrow().clone().ok_or(KeyStorageError::NoSuchKey)
        }

        fn set_key(&self, _storage_id: &str, key: &str) -> Result<(), KeyStorageError> {
            self.set_calls.set(self.set_calls.get() + 1);
            if self.fail_set {
                return Err(KeyStorageError::ProviderError);
            }
            *self.key.borrow_mut() = Some(key.to_string());
            Ok(())
        }

        fn is_supported(&self) -> bool {
            true
        }
    }

    #[test]
    fn test_resolve_key_should_return_existing_primary_key() {
        let primary = MockStorage {
            key: RefCell::new(Some("primary-key".to_string())),
            ..Default::default()
        };
        let fallback = MockStorage {
            key: RefCell::new(Some("file-key".to_string())),
            ..Default::default()
        };
        let key = BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "file"))).unwrap();
        assert_eq!(key, "primary-key");
        assert_eq!(fallback.set_calls.get(), 0);
    }

    #[test]
    fn test_resolve_key_should_store_new_key_in_primary() {
        let primary = MockStorage::default();
        let fallback = MockStorage::default();
        let key = BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "file"))).unwrap();
        assert_eq!(key.len(), 256);
        assert_eq!(primary.key.borrow().as_deref(), Some(key.as_str()));
        assert_eq!(fallback.set_calls.get(), 0);
    }

    /// Regression test for #344: keyring readable but not writable.
    #[test]
    fn test_resolve_key_should_fall_back_to_file_when_primary_write_fails() {
        let tmp_dir = TempDir::new().unwrap();
        let primary = MockStorage {
            fail_set: true,
            ..Default::default()
        };
        let fallback = FileStorage::new(tmp_dir.path());
        let key =
            BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "bookmarks-test")))
                .unwrap();
        assert_eq!(key.len(), 256);
        assert_eq!(fallback.get_key("bookmarks-test").unwrap(), key);
    }

    #[test]
    fn test_resolve_key_should_reuse_fallback_key_when_primary_has_none() {
        let primary = MockStorage::default();
        let fallback = MockStorage {
            key: RefCell::new(Some("file-key".to_string())),
            ..Default::default()
        };
        let key = BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "file"))).unwrap();
        assert_eq!(key, "file-key");
        assert_eq!(primary.set_calls.get(), 0);
    }

    #[test]
    fn test_resolve_key_should_fail_when_write_fails_without_fallback() {
        let primary = MockStorage {
            fail_set: true,
            ..Default::default()
        };
        let err = BookmarksClient::resolve_key(&primary, "svc", None).unwrap_err();
        assert!(err.to_string().contains("Could not write key to storage"));
    }

    #[test]
    fn test_resolve_key_should_fail_when_fallback_write_fails_too() {
        let primary = MockStorage {
            fail_set: true,
            ..Default::default()
        };
        let fallback = MockStorage {
            fail_set: true,
            ..Default::default()
        };
        let err =
            BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "file"))).unwrap_err();
        assert!(err.to_string().contains("Could not write key to storage"));
        assert_eq!(fallback.set_calls.get(), 1);
    }

    #[test]
    fn test_resolve_key_should_fail_on_primary_read_error_without_fallback() {
        let primary = MockStorage {
            fail_get: true,
            ..Default::default()
        };
        let fallback = MockStorage {
            key: RefCell::new(Some("file-key".to_string())),
            ..Default::default()
        };
        let err =
            BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "file"))).unwrap_err();
        assert!(err.to_string().contains("Could not get key from storage"));
        assert_eq!(primary.set_calls.get(), 0);
        assert_eq!(fallback.set_calls.get(), 0);
    }

    #[test]
    fn test_resolve_key_should_fail_on_fallback_read_error_instead_of_replacing_key() {
        let primary = MockStorage::default();
        let fallback = MockStorage {
            fail_get: true,
            ..Default::default()
        };
        let err =
            BookmarksClient::resolve_key(&primary, "svc", Some((&fallback, "file"))).unwrap_err();
        assert!(err.to_string().contains("Could not get key from storage"));
        assert_eq!(primary.set_calls.get(), 0);
        assert_eq!(fallback.set_calls.get(), 0);
    }
}
