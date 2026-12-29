# fix(security): private file permissions and stronger bookmark encryption

Fixes findings **F3**, **F4**, **F8** and the log file part of **F6** from the security review.

## Problem

- **F3** – SSH private keys stored by termscp (`<config>/.ssh/*.key`) and their directory were
  created with the default umask (usually `0644` / `0755`), so other local users could read them.
- **F4** – when the OS keyring is not available, the key that encrypts saved passwords is stored in
  `<config>/.bookmarks.key`, which ended up world readable (`0444`). `bookmarks.toml` and
  `config.toml` were `0644` as well.
- **F6 (log file)** – the log file (`<cache>/termscp.log`) was created with the default umask, while it
  may contain sensitive data at debug level.
- **F8** – saved secrets were encrypted with AES-128 using an MD5-derived key; an undecryptable
  secret was kept as-is and then used as the password; there was an unauthenticated legacy fallback
  with no way to move existing data to the new format.

## Changes

### New helper `src/utils/fs_secure.rs`

- `create_private_file(path)`: create/truncate with mode `0600` on Unix and always `chmod 0600`
  (the mode given to `open(2)` is not applied to files which already exist).
- `create_private_dir(path)`: `mkdir` with mode `0700`, `chmod 0700` if it already existed.
- `tighten_permissions(path, mode)`: removes every permission bit not in `mode` (never widens,
  never follows symlinks, ignores missing files). Between the symlink check and the `chmod` there is
  a small window; closing it would need `O_NOFOLLOW` + `fchmod` (a `libc` dependency), and using it
  requires write access to termscp's configuration directory, which already allows replacing the
  files themselves.
- `write_private_file_atomic(path, f)`: writes to a private temporary file in the same directory,
  `fsync`s it and renames it over `path` (if `path` is a symlink, its target is replaced).
- On non-Unix platforms these behave like the plain `std::fs` functions (the files live in the user
  profile, protected by ACLs).

### F3 – SSH keys

- `ConfigClient::new` creates the key directory with `create_private_dir` (`0700`).
- `ConfigClient::add_ssh_key` makes sure the key directory is `0700` and writes the key with
  `create_private_file` (`0600`).

### F4 – key file, bookmarks, configuration

- `FileStorage::set_key` writes `.bookmarks.key` with `create_private_file` and then sets it
  read-only for the owner (`0400`); it never has group/other permissions. An existing read-only key
  file can now be replaced (on Windows the read-only attribute is cleared first).
- `ConfigClient::write_config` uses `create_private_file`; `BookmarksClient::write_bookmarks` uses
  `write_private_file_atomic` (private and atomic).
- Migration at startup (`environment::init_config_dir`): the configuration directory and `.ssh/` are
  tightened to `0700`; `config.toml`, `bookmarks.toml`, `.bookmarks.key` and `.ssh/*.key` lose all
  group/other permissions. Only termscp's own files are touched; symlinks are not followed (a
  `.ssh` that links elsewhere, e.g. to `~/.ssh`, is left alone).
- UI: when a bookmark with a saved password/secret is saved and the encryption key is stored in a
  file instead of the keyring (`--wno-keyring`, keyring unavailable or not writable), an info popup
  tells the user that saved passwords are protected only by the permissions of that file.

### F6 – log file

- The log file is opened with `create_private_file` (`0600`, also when it already existed).
- `config::serialization` no longer logs (at trace level) the whole serialized/deserialized
  file content, which contained the encrypted secrets; only the size is logged.

### F8 – bookmark encryption

- New format `v2:` + Base64(`nonce || ciphertext`): AES-256-GCM with a 32-byte key derived from the
  stored base key with HKDF-SHA256 (fixed `info` label). New secrets are always written as `v2`.
- Decryption order: `v2` (only, for values with the `v2:` prefix) → legacy AES-128-GCM (MD5 key) →
  legacy AES-128-CBC (`magic-crypt`).
- When bookmarks are loaded, secrets in a legacy format are re-encrypted as `v2` and the file is
  rewritten atomically (temporary file + rename). Secrets which can't be decrypted are left untouched
  in the file.
- Safeguards for the migration, because legacy CBC is not authenticated and with a wrong key it can
  occasionally "decrypt" to garbage:
  - before the first migration the original file is copied to `bookmarks.toml.pre-v2.bak` (`0600`,
    never overwritten). If the backup can't be written, nothing is migrated;
  - a CBC secret is migrated only if the key is confirmed (another secret in an authenticated
    format, legacy GCM or `v2`, decrypts with it) or its plaintext has no control characters;
    otherwise it is left unchanged.
- A secret that can't be decrypted (wrong key, corrupted data) is returned as `None`, so termscp
  asks for it, instead of sending the encrypted value as the password. The log message does not
  contain the encrypted value.
- New dependencies: `hkdf 0.13` and `sha2 0.11`; both versions were already in `Cargo.lock`
  (pulled by other crates), so no new packages are added to the lock file.

### Tests

- Housekeeping: `test_should_import_ssh_hosts` and `test_system_logging_setup` are now
  `#[serial]`, since they share the test config/cache directory with the `environment` tests,
  which delete it (the race made them fail intermittently).

## Compatibility

- Existing `bookmarks.toml`, `config.toml` and saved passwords keep working: all old formats are
  still decrypted and are migrated transparently to `v2` on first load.
- **Downgrade**: after the migration, older termscp versions can't decrypt the saved passwords
  any more (they will ask for them); bookmarks themselves still load.
- No changes to the serialized structures.

## How to test

```sh
cargo test --no-default-features --features github-actions -- \
  utils::crypto utils::fs_secure utils::file system::bookmarks_client \
  system::config_client system::environment system::keys
```

Relevant new tests:

- `utils::crypto`: `v2` roundtrip, legacy `magic-crypt` vector `z4Z6LpcpYqBW4+bkIok+5A==`, legacy
  GCM, wrong key, tampered `v2`, no legacy fallback for `v2:` values;
- `system::bookmarks_client`: `should_migrate_legacy_secrets_to_v2` (legacy file → `v2` without data
  loss, backup kept), `should_not_migrate_unconfirmed_cbc_secret_with_control_chars`,
  `should_migrate_cbc_secret_with_control_chars_when_key_is_confirmed`,
  `should_not_overwrite_existing_backup`, `should_not_migrate_when_backup_fails`,
  `should_drop_password_encrypted_with_another_key`, decryption failures give `None`,
  `should_store_bookmarks_and_key_with_private_permissions_without_keyring` (Unix);
- `utils::fs_secure`, `system::config_client`, `system::environment`, `system::keys::filestorage`,
  `utils::file`: file and directory modes on Unix (`#[cfg(unix)]`), migration of existing files,
  symlinks not followed, atomic write keeps the old content on failure.

Manual check (Linux):

```sh
termscp --wno-keyring   # save a bookmark with password
stat -c '%a %n' ~/.config/termscp ~/.config/termscp/{bookmarks.toml,config.toml,.bookmarks.key} ~/.cache/termscp/termscp.log
# expected: 700, 600, 600, 400, 600
grep password ~/.config/termscp/bookmarks.toml   # value starts with "v2:"
```
