# fix(security): mask secrets in Debug output and warn about `-P`

## Problem

- **Secrets in the debug log (F6).** The connection parameter structs
  (`GenericProtocolParams`, `AwsS3Params`, `SmbParams`, `WebDAVProtocolParams`,
  ...) and the bookmark structs (`Bookmark`, `S3Params`) derived `Debug`.
  termscp logs them with `{:?}` (for example when the auth form is submitted, when
  bookmarks are read from disk, and when SSH hosts are imported). With `-D`
  (TRACE), passwords, S3 secret access keys, and security/session tokens were
  written in plaintext to `termscp.log`. The serializer also logged the raw
  TOML content of `bookmarks.toml` at TRACE level.
- **Passwords on the command line (F7).** `-P <password>` (and
  `user:password@host` addresses) put the password in the process list, where
  other local users can read it, and in the shell history. The help text only
  said the option was "discouraged".

## Changes

### F6: masking in `Debug`

- New module `src/filetransfer/params/redact.rs` with small helpers:
  - `redact_opt(&Option<T>)` → `Some("***")` / `None` (keeps "is it set?" visible),
  - `redact_str(&str)` → `"***"` / `""`,
  - `redact_url(&str)` / `redact_opt_url` → removes the userinfo part of an URL
    (`https://user:pass@host/x` → `https://***@host/x`).
- Hand-written `Debug` impls (using `f.debug_struct(..)` with every field, so a
  new field is a one-line addition) for:
  - `GenericProtocolParams` (`password`),
  - `AwsS3Params` (`secret_access_key`, `security_token`, `session_token`;
    `endpoint` URL credentials),
  - `SmbParams` (`password`; platform-specific fields kept under `cfg`),
  - `WebDAVProtocolParams` (`password`; credentials in `uri`),
  - `KubeProtocolParams`, `GoogleCloudStorageParams` (credentials in
    `cluster_url` / `endpoint`; `client_key` and `service_account_key` are file
    paths and stay visible),
  - `Bookmark` (`password`, credentials in `address`, which holds the WebDAV URI),
  - bookmark `S3Params` (`secret_access_key`; `endpoint`), `KubeParams`
    (`cluster_url`), `GcsParams` (`endpoint`).
  - Bookmark `SmbParams` has no secrets and keeps its derived `Debug`.
  - `FileTransferParams`, `ProtocolParams`, `HostBridgeParams`, `UserHosts`
    keep the derived `Debug`; they delegate to the impls above.
- Display strings and `INFO` log lines no longer show credentials embedded
  in URLs:
  - `ProtocolParams::host_name()` masks the WebDAV URI. The file transfer
    activity now uses it for `get_hostname`, so "Established connection with
    ...", pane titles, the "Disconnecting from ..." popup, and the CLI password
    prompt are all masked.
  - `get_connection_msg` masks the WebDAV URI and the S3/GCS endpoint, both in
    the log and in the "Connecting to ..." popup.
  - In the auth form, the bookmark/recent labels (`fmt_recent`) mask the
    WebDAV URI, the S3/GCS endpoint, and the Kube cluster URL.
- `config/serialization.rs`: TRACE logs now print only the size of the
  serialized or read data, not its content. The deserialized value is still
  logged through the masking `Debug` impls.
- Non-secret fields (host, port, user name, bucket, region, access key ID,
  paths) stay in the output so logs remain useful for bug reports.
- Docs (`docs/*/configuration/logging.md`) describe what is masked.

The log file permissions (0600) are handled in a separate branch.

### F7: `-P` warning

- `src/cli.rs`: the `-P` help text now says the option is insecure (visible in
  the process list, saved in shell history) and points to the prompt or bookmarks.
- `docs/en-US/cli/cli.md`, `docs/en-US/getting-started/connecting.md` and their
  `zh-CN` counterparts: explicit warning, also covering `user:password@host`
  addresses, plus safer alternatives (prompt, bookmark with saved password, SSH
  key).
- No option was removed or changed in behaviour.

## Possible follow-up (not implemented, needs a maintainer decision)

An environment variable as a non-interactive alternative to `-P`, e.g.:

```text
TERMSCP_PASSWORD=...   # used for the first remote when no -P is given
```

Sketch: in `main.rs`/`cli`, when `args.password` is empty, read
`std::env::var_os("TERMSCP_PASSWORD")`, then remove it from the process
environment before any thread is spawned (or just read it and leave it, since
`/proc/<pid>/environ` is readable only by the same user). Environment variables
are not visible to other users in `ps`, but they are inherited by child
processes (e.g. the text editor), so the value should be cleared or the
child processes started with `env_remove`. A `--password-file <path>` or
`--password-stdin` option would be alternatives.

## How to test

```sh
cargo test --no-default-features --features github-actions debug_should_mask
cargo test --no-default-features --features github-actions redact
cargo test --no-default-features --features github-actions bookmark_debug_should_mask_secrets
```

Manual: run `termscp -D`, connect with a password (or open an S3 bookmark with a
secret key), then check that `~/.cache/termscp/termscp.log` shows
`password: Some("***")` and no plaintext secret. `termscp --help` shows the new
`-P` warning.
