# fix(filetransfer): validate remote file names and drop group/other write on download

Branch: `security/f5-f10-remote-file-names`

## Problem

**F5 – file names received from a server were trusted when building local paths.**
When downloading, termscp builds the local destination by joining the name of each
remote entry to the local target directory (`Path::join`). The name comes from the
server's listing and is only split on `/`, so on Windows a name containing `\` or a
drive prefix could resolve outside the chosen directory, or replace it entirely.
The same applies to the cache files used to open/edit remote files and to the
destinations computed when marking entries for transfer. Found by code review; not
reproduced on Windows.

**F10 – downloaded files kept the permissions chosen by the server.** After a
download the server's mode is applied locally, so a server could make a downloaded
file or directory world/group writable.

## Changes

### F5

- `src/utils/path.rs`
  - `sanitize_remote_entry_name(name) -> Result<&str, InvalidName>`: rejects an
    empty name, `.`, `..`, and names containing `/`, `\`, `:` or control characters
    (NUL, C0, DEL, C1) on every platform.
  - `check_windows_name(name)`: device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0-9`,
    `LPT0-9`, `COM¹²³`/`LPT¹²³`, with or without extension, case-insensitive), names
    ending with a dot or space, and `<>"|?*`. Always compiled and tested, **enforced
    only on Windows** by `sanitize_remote_entry_name` (see "Decisions" below).
  - `join_local_entry(base, name)`: sanitizes the name, joins it, then checks
    lexically (`normalize`) that the result lies strictly inside `base`
    (`is_within`) – the second line of defence.
  - `join_entry_path(base, name, remote)`: remote destinations are joined with
    `join_remote` exactly as before (names go to the remote side unchanged, forward
    slashes preserved); local destinations use `join_local_entry`.
  - `join_path` is unchanged: it is used for names typed by the user (`save as`),
    which may legitimately contain a sub-path. Its doc now says so.
- `src/ui/activities/filetransfer/session/transfer.rs`
  - `transfer_destination` returns `Result`; without a `save_as` name it uses
    `join_entry_path`.
  - New pure `plan_children` used by the pre-scan (`scan_worklist`) and the test
    mirror `flatten_worklist`: a child with an unsafe name is left out of the work
    queue, logged as an error in the transfer log (`Skipped "<path>": <reason>`),
    and the rest of the transfer continues. A skipped directory's subtree is not
    listed at all.
- Other places that built a local path from a server name:
  - marking an entry / "mark all" (`src/ui/activities/filetransfer.rs`,
    `src/explorer.rs::enqueue_all`): unsafe entries are not enqueued and an error is
    logged;
  - typed destination for a marked selection (`retarget_transfer_queue` in
    `actions.rs`, used by `save.rs` and `find.rs` for downloads): unsafe entries are
    skipped and logged. `retarget_queue` (same-pane copy/move/symlink) is unchanged;
  - `get_cache_tmp_name` (`open.rs`, `edit.rs`): the name is validated
    (`cache_tmp_name`), otherwise the open/edit fails with an error in the log;
  - `download_file_as_temp` (`session/navigation.rs`) and the temporary directory
    used by remote copy (`actions/copy.rs`) use `join_local_entry`.
- Upload (local name → server) is not affected.

### F10

- `transfer.rs`: `local_download_metadata` clears `0o022` from the mode before
  `setstat`, for both downloaded files and directories created by a download, only
  when the destination is the local host (`download_target_metadata`). Transfers to a
  remote host bridge, uploads and the user-invoked `chmod` are unchanged.
  `src/host/localhost.rs` did not need changes.

## Behaviour changes / decisions for the maintainer

1. **`:` is rejected on every platform**, as required by the spec. Consequence: a
   remote file such as `12:30.log` or a Maildir message (`…:2,S`) is no longer
   downloaded to Linux/macOS; it is skipped with an error in the log (it can still be
   downloaded one at a time with "save as" under another name). Alternative, if this
   is too strict: reject `:` only on Windows (move the check into
   `check_windows_name`), where it is a drive prefix / alternate data stream. On
   Unix `:` has no path meaning.
2. `\` is likewise rejected everywhere (harmless on Unix, but consistent and it keeps
   the function platform-independent).
3. Windows device names / trailing dot or space are enforced only on Windows: on
   Unix `aux.c`, `con.h` etc. are ordinary files and rejecting them would break
   legitimate downloads without any security benefit.
4. The top-level entry of a single download with a user-typed name (`save as`) is
   not validated: the user chose the name.

## Tests

- `utils::path`: accepted names (spaces, Unicode, emoji, dotfiles, `...`), rejected
  names (`..\..\x.bat`, `C:\x`, `a/b`, `..`, `x\0y`, control chars, `file:stream`),
  Windows rules (`con.txt`, `NUL .txt`, `COM1`, `lpt9.log`, `com¹`, trailing
  dot/space; `console.txt`, `COM10` accepted), Windows rules not applied on Unix,
  `join_local_entry`, `join_entry_path` keeps remote names unchanged, `is_within`.
- `transfer.rs` (planning level): `plan_destination_rejects_unsafe_names_for_local_targets`,
  `plan_children_skips_unsafe_names_for_local_targets`,
  `plan_worklist_leaves_out_entries_with_unsafe_names` (an unsafe file and an unsafe
  directory never reach the work queue, the rest does);
  F10: `download_drops_group_and_other_write_permission` (`#[cfg(posix)]`, server mode
  0777 → local 0755 for a file and a directory, 0640 kept),
  `local_download_metadata_masks_only_the_mode`.
- `actions.rs`: `plan_retargeted_download_skips_unsafe_names`;
  `explorer.rs`: `test_should_not_enqueue_unsafe_names_into_local_dir`;
  `filetransfer.rs`: `cache_tmp_name_*`.

Windows-only branches (`cfg(windows)`) were not compiled or run in this environment
(Linux only); the Windows rules themselves are tested on Linux through
`check_windows_name`.

## How to test manually

1. On an SFTP server create, in a directory `d`: `ok.txt`, `a:b`, a file whose name
   contains a backslash, and a file with mode 0777 (`chmod 777 x.sh`).
2. Download `d` with termscp to the local host: `ok.txt` and `x.sh` are saved,
   the other two are skipped with `Skipped "...": ...` in the log, `x.sh` is 0755.
3. Uploading and remote-to-remote (bridged) transfers behave as before.
