# Security hardening: dependency updates, insecure-protocol warnings, vulnerability reporting, editor launch

Branch: `security/deps-f11-f12-f13`

This PR bundles the low-risk items of the security review. Each item is a separate commit.

## 1. Dependencies (`fix(deps)`)

`cargo deny check` failed on the base commit because of active RustSec advisories and yanked crates.
Only the affected packages were updated (`cargo update -p ...`), not the whole lock file:

| Crate | Before | After | Reason |
| --- | --- | --- | --- |
| serde_json | 1.0.154 | 1.0.157 | RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659 |
| p521 | 0.14.0 | 0.14.1 | RUSTSEC-2026-0662, yanked |
| curve25519-dalek | 5.0.0 | 5.1.1 | RUSTSEC-2026-0620 |
| curve25519-dalek | 4.1.3 | 4.1.4 | RUSTSEC-2026-0620 (patched backport) |
| ecdsa | 0.17.0 | 0.17.1 | yanked |
| pin-project-lite | 0.2.18 | 0.2.19 | yanked |
| serde, serde_core, serde_derive | 1.0.229 | 1.0.230 | yanked |
| sha2 | 0.11.2 | 0.11.3 | yanked |

`deny.toml`: the `chrono` exception (RUSTSEC-2026-0543, unmaintained) is kept and its review date moved from
2026-12-31 to 2027-06-30. `cargo tree -i chrono --target all` still shows it only through
`russh-util 0.52` ← `russh 0.65` ← `remotefs-ssh 1.2.1`, and `russh-util` declares it as a
`cfg(target_arch = "wasm32")` dependency, so it is never compiled for termscp's targets
(`cargo tree -i chrono --target x86_64-unknown-linux-gnu` prints nothing). It can be removed once
`remotefs-ssh` moves to a `russh` release whose `russh-util` no longer depends on chrono
(`russh` 0.67 / `russh-util` 0.66 exist, but upgrading needs a `remotefs-ssh` release).

Lock entries that are not in the normal build graph:

- `git2` 0.21 and `libgit2-sys` 0.18: build dependency of `pavao-src`, used only with the
  `smb-vendored` feature (`remotefs-smb/vendored` → `pavao/vendored` → `pavao-sys` → `pavao-src`), which
  some release builds enable (`aarch64-apple-darwin`, Windows, `cargo deb`). They are not compiled with the default
  features, which is why `cargo tree -i git2` without features prints nothing. No advisory applies to the
  locked versions (`cargo deny check` runs with `all-features = true`). They cannot be removed without
  dropping the vendored Samba build.
- `curve25519-dalek` 4.x: `self_update` → `zipsign-api` (optional, `signatures` feature) →
  `ed25519-dalek` 2.2 → `curve25519-dalek` 4. Cargo records optional dependencies of dependencies in the lock
  file even when the feature is off, so it is not compiled today. It was still bumped to the patched 4.1.4,
  because enabling `signatures` is part of the release-signing proposal below.

`cargo deny check`: `advisories ok, bans ok, licenses ok, sources ok` (only the existing
`duplicate` warnings remain).

## 2. Release signing proposal (`docs(security)`, F9)

`docs/security/release-signing-proposal.md`: no code changes, because signing needs a key held by the
maintainer. It proposes zipsign-signed archives verified by `self_update`'s `signatures` feature, a
`SHA256SUMS` release asset checked by `install.sh` (before `dpkg -i`) and `install.ps1`, where to keep the
key (protected environment secret, public key committed and embedded), rotation, the `release.yml` steps
and a transition order that does not break `--update`.

## 3. Warn about unencrypted FTP and `http://` WebDAV (`feat(auth)`, F11)

FTP without TLS and WebDAV over `http://` send the password and the files in clear text. The connection
form now shows a one-line warning above the fields (like the existing SMB1 warning) when FTP (not FTPS) is
selected, or when the WebDAV URL starts with `http://` (case-insensitive, re-evaluated while typing). The
Generic and WebDAV input masks reserve one more line for it.

## 4. Private vulnerability reporting (`docs(security)`, F12)

`SECURITY.md` asked reporters to open a public issue. It now points to GitHub Private Vulnerability
Reporting (<https://github.com/veeso/termscp/security/advisories/new>) and lists what to include. The
public `Security report` issue template is replaced by a contact link to the same form
(`.github/ISSUE_TEMPLATE/config.yml`). Typo "latst" fixed.

> **Maintainer action required:** enable *Private vulnerability reporting* in the repository settings
> (Settings → Code security → Private vulnerability reporting). Until then the link shows an error page.

## 5. Run the editor without `env::set_var` (`fix(editor)`, F13)

The configured editor was passed to the `edit` crate by calling `env::set_var("EDITOR", ...)` in
`unsafe` blocks while tokio worker threads were running, which is unsound in a multi-threaded process.

New module `src/utils/editor.rs` starts the editor with `std::process::Command`:

- The configured value is a command line: program plus optional arguments (`code --wait`). Words are split
  on whitespace, as the `edit` crate does (its default build has no quote support); in addition, single or
  double quotes can group a path containing spaces. A value that is the path of an existing file is used as
  is, even with spaces (previously such a path, e.g. under `C:\Program Files`, was split and failed).
- The program is resolved with `which` (already in the dependency tree via `edit`; added as a direct
  dependency with the same major version), so `code` resolves to `code.cmd` on Windows as before.
- If no editor is configured or it cannot be found, the `edit` crate's selection is used as before
  (`$VISUAL`, `$EDITOR`, then well-known editors).
- The terminal is suspended and restored around the editor as before; editing a local file in the explorer
  now also restores the terminal when the editor fails to start (previously it returned early).

Behavior change: the configured editor now always wins over `$VISUAL` (before, a set `$VISUAL` silently
overrode the configured editor, because the `edit` crate checks `$VISUAL` before `$EDITOR`).

Callers updated: SSH key creation and editing in the setup activity, file editing in the explorer. The
`setup_text_editor` call at explorer start-up is removed.

## How to test

```sh
cargo fmt --all -- --check
cargo build --workspace
cargo test --workspace --no-default-features --features github-actions --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
```

New unit tests:

- `ui::activities::auth::view::test::should_warn_about_*` / `should_not_warn_about_encrypted_protocols`
- `utils::editor::tests::*` (command-line splitting, quoted paths, unquoted paths with spaces, missing
  editor, running a script as editor and reading the edited text, editor failure)

Manual checks:

1. Auth form: select FTP → warning visible; FTPS/SFTP → no warning. Select WebDAV and type `http://…` →
   warning; change to `https://…` → warning disappears.
2. Setup → Text editor `code --wait` (or `"/path with spaces/editor" -w`): press `<O>` on a local text file
   in the explorer; the editor opens with the file and termscp resumes after it exits.
3. Setup → SSH keys → new key: the editor opens with the placeholder.
4. Set `VISUAL=nano` and configure `vim`: `vim` is used.
