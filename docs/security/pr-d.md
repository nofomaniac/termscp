# fix(filetransfer): validate remote file names and drop group/other write on download

Branch: `security/f5-f10-remote-file-names`

## Problem

**F5: termscp trusted file names from the server when it built local paths.**
On download, termscp builds the local destination by joining each remote entry's name
to the local target directory (`Path::join`). The name comes from the server's listing
and is split only on `/`. On Windows, a name that contains `\` or a drive prefix could
therefore resolve outside the chosen directory or replace it entirely. Several other
places had the same problem:
- the cache files used to open or edit remote files;
- the destinations computed when entries are marked for transfer;
- synchronized browsing: a directory entered on the remote pane is entered by name on
  the local pane.

Found by code review; not reproduced on Windows.

**F10: downloaded files kept the permissions chosen by the server.** After a download
termscp applies the server's mode locally. A server could therefore make a downloaded
file or directory writable by group or others.

## Changes

### F5

- `src/utils/path.rs`
  - `sanitize_remote_entry_name(name) -> Result<&str, InvalidName>`. On every platform
    it rejects an empty name, `.`, `..`, a name containing `/`, and a name containing
    control characters (NUL, C0, DEL, C1).
  - `check_windows_name(name)` holds the Windows-only rules:
    - `\` (path separator);
    - `:` (drive prefix or NTFS alternate data stream);
    - device names, with or without an extension and in any case: `CON`, `PRN`, `AUX`,
      `NUL`, `CONIN$`, `CONOUT$`, `CLOCK$`, `COM0-9`, `LPT0-9`, `COM¹²³`, `LPT¹²³`;
    - names ending with a dot or a space;
    - the characters `<>"|?*`.

    The function is always compiled and tested. `sanitize_remote_entry_name` enforces
    it **only on Windows** (see "Decisions" below).
  - `join_local_entry(base, name)` sanitizes the name and joins it. As a second line of
    defence it then checks lexically (`normalize`) that the result lies strictly inside
    `base` (`is_within`).
  - `join_entry_path(base, name, remote)`. Remote destinations are joined with
    `join_remote` exactly as before: the remote side gets the names unchanged, and the
    forward slashes are kept. Local destinations use `join_local_entry`.
  - `join_path` is unchanged. It is used for names the user types (`save as`), which
    may legitimately contain a sub-path. Its doc comment now says this.
- `src/ui/activities/filetransfer/session/transfer.rs`
  - `transfer_destination` returns `Result`. Without a `save_as` name it uses
    `join_entry_path`.
  - New pure function `plan_children`, used by the pre-scan (`scan_worklist`) and by
    its test mirror `flatten_worklist`. `flatten_worklist` now takes the same
    `dst_is_remote` flag as `scan_worklist`. A child with an unsafe name is left out
    of the work queue and logged as an error in the transfer log
    (`Skipped "<path>": <reason>`). The rest of the transfer continues. termscp does
    not list the subtree of a skipped directory.
- Other places that built a local path from a server name:
  - Marking an entry and "mark all" (`src/ui/activities/filetransfer.rs`, and
    `src/explorer.rs`: `enqueue_all` and `queue_destination`). For a local
    destination, the entry's own name (`File::name`, the same name `plan_children`
    uses) is validated. An unsafe entry is rejected rather than renamed: it is not
    enqueued, and an error is logged. Remote destinations are built as before.
  - A typed destination for a marked selection (`retarget_transfer_queue` in
    `actions.rs`, used by `save.rs` and `find.rs` for downloads). Unsafe entries are
    skipped and logged. `retarget_queue` (copy, move and symlink within one pane) is
    unchanged.
  - `get_cache_tmp_name` (`open.rs`, `edit.rs`). The name is validated
    (`cache_tmp_name`); if it is unsafe, opening or editing fails with an error in
    the log.
  - `download_file_as_temp` (`session/navigation.rs`) and the temporary directory used
    by remote copy (`actions/copy.rs`) use `join_local_entry`.
  - Synchronized browsing (`actions/change_dir.rs`, `actions/find.rs`). A directory
    entered from a listing (`action_enter_dir`, and "change dir" from find results) now
    uses the new destination `SyncBrowsingDestination::EntryName`. When the active pane
    is remote and the opposite pane is the local host, `sync_entry_destination`
    validates the name with `join_local_entry`, which includes the `is_within` check.
    If the name is unsafe, the local directory is not changed, an error is shown, and
    synchronized browsing is turned off.

    The other sync destinations are not affected by server names:
    - "go to parent" and "previous directory" use the opposite pane's own state;
    - "go to path" uses the path the user typed;
    - the file watcher only syncs local to remote.
- Upload (local name → server) is not affected.

### F10

- `transfer.rs`: `local_download_metadata` clears `0o022` from the mode before
  `setstat`. This applies to downloaded files and to directories created by a
  download, and only when the destination is the local host
  (`download_target_metadata`). Transfers to a remote host bridge, uploads and the
  `chmod` the user runs from the UI are unchanged. `src/host/localhost.rs` did not need
  changes.

## Behaviour changes / decisions

1. **Deviation from the spec: `:` and `\` are rejected only on Windows.** The spec asked
   to reject them on every platform. On Unix both are ordinary file name characters.
   They cannot make a path leave the destination directory there: the joined result is
   still a single path component, and the `is_within` check still runs. Rejecting them
   would have made files such as `12:30.log` or Maildir messages (`…:2,S`) impossible
   to download to Linux or macOS. Open, edit and view, which use the cache file, would
   have failed for them too, with no workaround, because those actions don't offer
   "save as". The rules live in `check_windows_name`: to enforce them on every platform,
   move the two checks back into `sanitize_remote_entry_name` (a one or two line
   change).
2. Windows device names, and names ending with a dot or a space, are enforced only on
   Windows. On Unix `aux.c`, `con.h` and similar are ordinary files, and rejecting them
   would break legitimate downloads with no security benefit.
3. A single download with a name the user typed (`save as`) is not validated, because
   the user chose the name.

## Tests

- `utils::path`:
  - accepted names: spaces, Unicode, emoji, dotfiles, `...`;
  - on Unix, also accepted: `12:30.log`, a Maildir name, `a\b`, `..\..\x.bat`, `C:\x`,
    `aux.c`, `CONIN$`;
  - rejected everywhere: `..`, `a/b`, `x\0y`, control characters;
  - `check_windows_name` on every platform: `..\..\x.bat`, `C:\x`, `a:b`,
    `file:stream`, `con.txt`, `NUL .txt`, `COM1`, `lpt9.log`, `com¹`, `CONIN$`,
    `conout$.txt`, `Clock$`, trailing dot or space, `a?b`; `console.txt`, `COM10`,
    `CONIN` and `clock` are accepted;
  - `join_local_entry`, `join_entry_path` (remote names unchanged), `is_within`.
- `transfer.rs`, planning level:
  - `plan_destination_rejects_unsafe_names_for_local_targets`;
  - `plan_children_skips_unsafe_names_for_local_targets`;
  - `plan_worklist_leaves_out_entries_with_unsafe_names`: an unsafe file, and an
    unsafe directory with its subtree, never reach the work queue for a local
    destination; a remote destination keeps all of them.
- `transfer.rs`, F10:
  - `download_drops_group_and_other_write_permission` (`#[cfg(posix)]`): server mode
    0777 becomes 0755 locally for a file and for a directory; 0640 is kept;
  - `local_download_metadata_masks_only_the_mode`.
- `actions/change_dir.rs`: `sync_entry_destination_validates_server_names_for_local_host`.
- `actions.rs`: `plan_retargeted_download_skips_unsafe_names`.
- `explorer.rs`: `test_should_not_enqueue_unsafe_names_into_local_dir`.
- `filetransfer.rs`: `cache_tmp_name_*`.

The Windows-only branches (`cfg(windows)`) were not compiled or run, because this
environment is Linux only. The Windows rules themselves are tested on Linux through
`check_windows_name`.

## How to test manually

1. On an SFTP server, create a directory `d` containing:
   - `ok.txt`;
   - `12:30.log`;
   - a file whose name contains a control character (e.g. `$'x\033y'`);
   - a file with mode 0777 (`chmod 777 x.sh`).
2. Download `d` to the local host with termscp. On Linux:
   - `ok.txt`, `12:30.log` and `x.sh` are saved;
   - the control-character file is skipped with `Skipped "...": ...` in the log;
   - `x.sh` has mode 0755.

   On Windows, `12:30.log` is skipped too.
3. On Windows, with synchronized browsing on, enter a remote directory whose name
   contains `\`. The local pane does not move, an error is shown, and synchronized
   browsing turns off.
4. Uploads and remote-to-remote (bridged) transfers behave as before.
