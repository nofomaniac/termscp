# fix(ssh,ftps): verify SSH host keys and validate FTPS certificates

## Problem

- **SSH (SCP/SFTP):** the server host key was never verified. Any host key was
  accepted, so an attacker able to intercept the network traffic could
  impersonate the server, obtain the password (and, with `ForwardAgent`, use the
  SSH agent) and read or modify the transferred files. In addition, every SSH
  agent identity was offered to the server, even when a key was configured for
  the host.
- **FTPS:** TLS was configured to accept invalid certificates and host names, so
  FTPS gave no protection against an attacker on the network.

## Changes

### SSH host key verification

- remotefs-ssh gets a `HostKeyVerifier` hook (`SshOpts::host_key_verifier`). It is
  called during the key exchange, before any credential is sent, with the real
  host name and port of every host of the connection chain (the destination and
  each `ProxyJump` host). A rejection aborts the connection and is never
  retried.
  - **Temporary:** until this is released upstream, termscp uses a patched
    remotefs 1.2.1 from https://github.com/nofomaniac/remotefs-rs/tree/feat/host-key-verifier
    (`[patch.crates-io]` in `Cargo.toml`, git source allowed in `deny.toml`
    `[sources]`). `remotefs` is patched together with `remotefs-ssh`, so that all
    the remotefs-* crates share one `remotefs`. Both sections must be removed
    once a remotefs-ssh release contains the verifier.
- New `src/system/known_hosts.rs`:
  - reads `UserKnownHostsFile` (default `~/.ssh/known_hosts{,2}`),
    `GlobalKnownHostsFile` (default `/etc/ssh/ssh_known_hosts{,2}`) and
    termscp's own `known_hosts` in the config directory (created with mode
    0600; only this file is ever written);
  - supports hashed hosts, `[host]:port`, wildcards and negations, `@revoked`
    and `@cert-authority`;
  - known host with matching key: accepted; changed key, key of another type
    than the recorded ones, or revoked key: always refused, whatever
    `StrictHostKeyChecking` is, with old/new SHA256 fingerprints and the
    file/line to remove; unknown host (no key at all recorded): depends on
    `StrictHostKeyChecking` (`ask` default, `yes`, `accept-new`, `no`);
  - `UserKnownHostsFile none` (or `/dev/null`): termscp's own file is neither
    read nor written for the host (the user doesn't want keys remembered);
  - global known hosts on Windows: `%ProgramData%\ssh\ssh_known_hosts`.
- UI: an unknown host stops the connection and shows a popup with the key type
  and SHA256 fingerprint ("Trust and connect" / "Disconnect", default
  Disconnect). When trusted, the key is stored in termscp's `known_hosts` and
  the connection is retried. This avoids blocking on the UI inside the async
  handshake.
- SSH agent: when a key is configured for the host (termscp key storage or
  `IdentityFile`), only that key is offered from the agent; all identities are
  tried only when no key is configured.
- Documentation: `docs/en-US/configuration/host-keys.md`,
  `docs/zh-CN/configuration/host-keys.md`, connection parameters pages.

### FTPS certificate validation

- Certificates and host names are validated by default.
- New per-host option "Accept invalid TLS certificates (DANGEROUS)" in the
  connection form, shown only for FTPS, disabled by default. Saved in bookmarks
  as `accept_invalid_certs` (`#[serde(default)]`, omitted when disabled), so
  existing bookmarks load unchanged and validate certificates.
- A TLS error on FTPS explains that the certificate could not be verified and
  points to the option.

## Limitations

- The SSH agent can be restricted to one key only (`SshAgentIdentity::Pubkey`);
  the same restriction applies to ProxyJump hosts, which may need a different
  key. If several `IdentityFile` entries exist, the first one is used.
- termscp does not restrict or reorder the negotiated host key algorithms to
  prefer the recorded key types as OpenSSH does. A host known only with keys of
  another type is refused like a changed key, so a legitimate server which
  negotiates another key type (e.g. ed25519 while only rsa is recorded) fails
  to connect. The error message explains it; the user can add the key of that
  type after verifying its fingerprint (e.g. `ssh-keyscan -p PORT HOST >>
  ~/.ssh/known_hosts`, then compare with `ssh-keygen -lf`). Documented in
  `host-keys.md`. A follow-up could let remotefs-ssh take preferred host key
  algorithms per host.
- Host certificates: accepted when signed by a `@cert-authority` for the host,
  of type host, with the host name among the principals and within the
  validity period. Certificates signed by an unknown CA are checked as plain
  keys (the certified public key). `HostKeyAlias`, `CheckHostIP`,
  `KnownHostsCommand` and `RevokedHostKeys` are not supported.
- The libssh2/libssh backends of remotefs-ssh (not used by termscp) refuse to
  connect when a verifier is set.
- `UserKnownHostsFile` tokens: `~`, `%d`, `%u`, `%h`, `%p`, `%%` are expanded;
  paths with other tokens are ignored.
- Pinning an FTPS certificate fingerprint (instead of disabling validation) is
  not implemented.
- `accept_invalid_certs` can't be set from the command line
  (`termscp ftps://...` always validates certificates); use the connection form
  or a bookmark. Like the other connection parameters, the flag is also saved in
  the recent connections (recents), so reconnecting from the recents list keeps
  it.

## How to test

- `cargo test --no-default-features --features github-actions known_hosts`:
  known/unknown/changed key, hashed entries, `[host]:2222`, wildcards,
  `StrictHostKeyChecking yes/no/accept-new`, revoked keys, host certificates,
  0600 permissions of termscp's file.
- remotefs-ssh fork: `cargo test -p remotefs-ssh --features russh host_key`
  runs in-process russh servers and checks that the verifier sees the real
  host/port of the destination and of every ProxyJump hop, and that no
  authentication request reaches the server when the key is rejected.
- Manual, SFTP: connect to a server not in `~/.ssh/known_hosts` → popup with
  the fingerprint; Disconnect → connection aborted; Trust → connected and the
  key is in `~/.config/termscp/known_hosts`. Change the recorded key → the
  connection is refused with the file/line to remove.
- Manual, FTPS: connect to a server with a self-signed certificate → error
  mentioning the option; enable "Accept invalid TLS certificates" → connects.
