# Proposal: signed releases and verified installers

Status: proposal (no code changes yet). Signing needs a key held by the maintainer, so this document only
describes the steps; it does not change the auto-updater, the installers or the release workflow.

## Problem

- `termscp --update` (`src/system/auto_update.rs`) uses `self_update` without the `signatures` or `checksums`
  features. The downloaded archive is trusted only because it comes from a GitHub release over HTTPS.
- `install.sh` downloads `termscp_<version>-1_<arch>.deb` and installs it with `sudo dpkg -i` without any
  checksum or signature check. `install.ps1` downloads `termscp-v<version>-<target>.zip` and extracts it
  without a check.
- The release workflow (`.github/workflows/release.yml`) already computes a SHA-256 for each `.tar.gz`/`.zip`
  (`<target>.sha256`), but only uses it for the Homebrew formula and Chocolatey package; the digests are not
  published as a release asset and the `.deb` files have no published digest at all.

Anyone who can replace a release asset (a compromised maintainer token or CI secret, a compromised
GitHub account) can therefore ship a modified binary to every user of `--update` and the install scripts.

## Goals

1. **Authenticity** for the auto-updater: only archives signed with the termscp release key are installed.
2. **Integrity** for the install scripts: the downloaded file matches a digest published with the release.
3. No change for users who install from crates.io, Homebrew, Chocolatey or distribution packages.

## Design

### 1. Signing key

- Generate an ed25519 key pair with [zipsign](https://github.com/Kijewski/zipsign) (the format that
  `self_update`'s `signatures` feature verifies):

  ```sh
  cargo install zipsign --locked
  zipsign gen-key termscp-release.priv termscp-release.pub
  ```

- **Private key**: stored only as a GitHub Actions secret (e.g. `ZIPSIGN_PRIVATE_KEY`, base64 of the
  key file) in a protected GitHub **environment** (e.g. `release`) that requires the maintainer's approval and
  is only available to `release.yml` on `main`. Keep an offline backup (password manager or hardware-backed
  vault). The key must never be committed or printed in logs.
- **Public key**: committed to the repository (e.g. `dist/release/termscp-release.pub`) and embedded into the
  binary with `include_bytes!`. Also published in `SECURITY.md` / the website so the install scripts and users
  can pin it.
- **Rotation**: `self_update` accepts several verifying keys (`verifying_keys([...])`). Ship the new public key
  in one release while still signing with the old one, then switch signing to the new key in a later release.
  If the private key leaks, ship a release (signed with the old key) that only trusts the new key, and
  announce it in a security advisory.

### 2. Release workflow (`release.yml`)

In the `build` job, after "Package (posix)" / "Package (windows)" and before uploading artifacts:

```yaml
      - name: Install zipsign
        uses: taiki-e/install-action@<pinned-sha> # vX
        with:
          tool: zipsign

      - name: Sign archive
        shell: bash
        env:
          ZIPSIGN_PRIVATE_KEY: ${{ secrets.ZIPSIGN_PRIVATE_KEY }}
        run: |
          umask 077
          key="$RUNNER_TEMP/termscp-release.priv"
          printf '%s' "$ZIPSIGN_PRIVATE_KEY" | base64 -d > "$key"
          for f in artifact/*.tar.gz; do [ -e "$f" ] && zipsign sign tar "$f" "$key"; done
          for f in artifact/*.zip;    do [ -e "$f" ] && zipsign sign zip "$f" "$key"; done
          rm -f "$key"
```

`zipsign sign` embeds the signature in the archive itself (gzip header comment for `.tar.gz`, zip comment for
`.zip`), so asset names and the Homebrew/Chocolatey/`install.ps1` flows do not change. The digests in
`<target>.sha256` must be computed **after** signing, so move the `shasum`/`Get-FileHash` lines after this step.
The signing job should run in the protected `release` environment so the secret is only exposed to approved
release runs.

In the `release` job, before "Create GitHub release":

```yaml
      - name: Generate SHA256SUMS
        run: |
          cd out
          sha256sum -- *.tar.gz *.zip *.deb *.nupkg > SHA256SUMS
          cat SHA256SUMS
```

Optionally sign `SHA256SUMS` too (e.g. `minisign`/`ssh-keygen -Y sign` or a GitHub artifact attestation with
`actions/attest-build-provenance`), so the install scripts can check the digests' origin and not only that
they match the release page.

Add a dry-run check: verify every archive with the public key from the repository
(`zipsign verify tar|zip <file> dist/release/termscp-release.pub`) before publishing, so a mis-configured key
fails the release instead of breaking `--update` for users.

### 3. Auto-updater (`src/system/auto_update.rs`, `Cargo.toml`)

- Enable the `signatures` feature of `self_update` (and optionally `checksums`):

  ```toml
  self_update = { version = "1", default-features = false, features = [
    "archive-tar", "archive-zip", "compression-tar-gz", "compression-zip-deflate",
    "github", "progress-bar", "reqwest", "rustls", "signatures", "checksums",
  ] }
  ```

- In `Update::upgrade`:

  ```rust
  const RELEASE_PUBLIC_KEY: [u8; 32] = *include_bytes!("../../dist/release/termscp-release.pub");

  GithubUpdater::configure()
      // ...existing options...
      .verifying_keys([RELEASE_PUBLIC_KEY])
      .checksum_from_asset("SHA256SUMS") // with `checksums`
      .build()?
      .update()
  ```

  With `verifying_keys` set, `self_update` refuses an archive without a valid signature before extracting it.
- **Transition**: releases published before signing have no signature, so a signing-enabled termscp cannot
  install them. That is fine (the updater only installs newer versions), but the first signed release must be
  fully signed before the first termscp that requires signatures ships. The order is therefore:
  1. release N: CI signs archives and publishes `SHA256SUMS`; the updater is unchanged;
  2. release N+1: the updater requires signatures.
- Error message: map a signature failure to a clear message ("the downloaded update is not signed with the
  termscp release key; the update was not installed") instead of a generic update error.
- Note: `signatures` pulls `zipsign-api` → `ed25519-dalek` 2 → `curve25519-dalek` 4.x; keep it on a patched
  release (≥ 4.1.4, RUSTSEC-2026-0620) and covered by `cargo deny`.

### 4. `install.sh`

For the `.deb` path (and any other downloaded artifact):

1. Download `SHA256SUMS` from the same release URL as the package.
2. Compute the digest with `sha256sum` (Linux) or `shasum -a 256` (macOS/BSD) and compare it with the entry for
   the downloaded file name. Abort with a clear error **before** `sudo dpkg -i` if the entry is missing or does
   not match.
3. If neither `sha256sum` nor `shasum` is available, abort unless the user explicitly opts out (e.g.
   `TERMSCP_SKIP_CHECKSUM=1`), and print a warning in that case.

Sketch:

```sh
verify_sha256() { # $1 file, $2 asset name, $3 SHA256SUMS
    expected=$(awk -v n="$2" '$2 == n || $2 == "*"n {print $1}' "$3")
    [ -n "$expected" ] || error "no checksum for $2 in SHA256SUMS"
    if has sha256sum; then actual=$(sha256sum "$1" | cut -d' ' -f1)
    elif has shasum; then actual=$(shasum -a 256 "$1" | cut -d' ' -f1)
    else error "sha256sum/shasum not found"; fi
    [ "$expected" = "$actual" ] || error "checksum mismatch for $2"
}
```

If `SHA256SUMS` is signed, verify that signature first with the pinned public key (requires the signing tool
on the user's machine, so keep it optional and fall back to the checksum check with a warning).

### 5. `install.ps1`

1. Download `SHA256SUMS` next to the zip.
2. `(Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()` and compare with the entry for `$asset`.
3. Abort before `Expand-Archive` on a missing entry or mismatch.

Optionally also check the embedded zipsign signature when `zipsign` is installed.

## Limitations

- Checksums published in the same GitHub release only protect against corrupted or truncated downloads and
  mirrors; an attacker who can replace release assets can also replace `SHA256SUMS`. Only the signature check
  (with a key that is not stored in the same place as the assets) protects against that, which is why the
  auto-updater should verify signatures and not only checksums.
- The install scripts are themselves downloaded over HTTPS from GitHub (`curl … | sh`); their integrity relies
  on the repository and termscp.rs. Users who need more can download the script, review it and verify the
  package signature manually.
- crates.io, Homebrew, Chocolatey and distribution packages keep their own integrity mechanisms and are not
  affected.

## Work items for the maintainer

1. Generate the zipsign key pair, store the private key in a protected environment secret, commit the public key.
2. Add signing and `SHA256SUMS` to `release.yml` (sections 2) and release once.
3. Enable `signatures`/`checksums` in `self_update` and pin the public key (section 3) in the next release.
4. Add checksum verification to `install.sh` and `install.ps1` (sections 4–5).
5. Document the public key and manual verification steps in `SECURITY.md` and on the website.
