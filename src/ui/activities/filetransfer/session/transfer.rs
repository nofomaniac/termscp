//! ## FileTransferActivity
//!
//! `filetransfer_activity` is the module which implements the Filetransfer activity, which is the main activity afterall

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use bytesize::ByteSize;
use remotefs::fs::{File, Metadata, UnixPex};
use thiserror::Error;

use crate::host::{HostError, HostReader, HostWriter};
use crate::ui::activities::filetransfer::{FileTransferActivity, LogLevel};
use crate::utils::fmt::fmt_millis;
use crate::utils::path::{InvalidName, join_entry_path, join_path};

/// Buffer size for remote I/O
const BUFSIZE: usize = 65535;

/// Describes the reason that caused an error during a file transfer
#[derive(Error, Debug)]
enum TransferErrorReason {
    #[error("File transfer aborted")]
    Abrupted,
    #[error("I/O error on host_bridge: {0}")]
    HostIoError(std::io::Error),
    #[error("Host error: {0}")]
    HostError(HostError),
    #[error("I/O error on remote: {0}")]
    RemoteIoError(std::io::Error),
    #[error("Remote error: {0}")]
    RemoteHostError(HostError),
}

fn handle_remote_finalize_result(result: Result<(), HostError>) -> Result<(), TransferErrorReason> {
    result.map_err(TransferErrorReason::RemoteHostError)
}

/// Represents the entity to send or receive during a transfer.
/// - File: describes an individual `File` to send
/// - Any: Can be any kind of `File`, but just one
/// - Many: a list of `File`
#[derive(Debug)]
pub(in crate::ui::activities::filetransfer) enum TransferPayload {
    File(File),
    Any(File),
    /// List of file with their destination name
    TransferQueue(Vec<(File, PathBuf)>),
}

/// A single planned transfer action produced by the pre-scan.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::ui::activities::filetransfer) enum WorkItem {
    /// Create a directory at the destination path. No progress weight.
    /// `src` carries the source `File` so its metadata can be mirrored onto the
    /// created directory (used by downloads to restore mode/timestamps).
    Mkdir { src: File, dst: PathBuf },
    /// Copy one file from `src` to `dst`. Weighted as one file.
    CopyFile { src: File, dst: PathBuf },
}

/// Recursively flatten `entries` into an ordered work-queue.
///
/// `list_dir` lists the children of a directory `File`. `on_progress` is called
/// after each item is appended with `(dirs_seen, files_seen)` and returns `false`
/// to abort the walk early.
///
/// Pure over its closures so it can be unit-tested without a real filesystem.
///
/// The production scan lives in [`FileTransferActivity::scan_worklist`], which
/// inlines the same stack-walk to avoid a double `&mut self` borrow; this pure
/// version exists to validate the flattening algorithm in isolation.
/// `dst_is_remote` has the same meaning as in `scan_worklist`: children are planned
/// with [`plan_children`], which leaves out unsafe names for local destinations.
#[cfg(test)]
fn flatten_worklist<L, P>(
    entries: &[(File, PathBuf)],
    list_dir: &mut L,
    on_progress: &mut P,
    dst_is_remote: bool,
) -> Result<Vec<WorkItem>, String>
where
    L: FnMut(&Path) -> Result<Vec<File>, String>,
    P: FnMut(usize, usize) -> bool,
{
    let mut out: Vec<WorkItem> = Vec::new();
    let mut dirs = 0usize;
    let mut files = 0usize;
    let mut stack: Vec<(File, PathBuf)> = entries.iter().rev().cloned().collect();
    while let Some((entry, dst)) = stack.pop() {
        if entry.is_dir() {
            out.push(WorkItem::Mkdir {
                src: entry.clone(),
                dst: dst.clone(),
            });
            dirs += 1;
            if !on_progress(dirs, files) {
                return Err("aborted".to_string());
            }
            let children = list_dir(entry.path())?;
            let (planned, _skipped) = plan_children(&dst, children, dst_is_remote);
            stack.extend(planned.into_iter().rev());
        } else {
            out.push(WorkItem::CopyFile {
                src: entry.clone(),
                dst: dst.clone(),
            });
            files += 1;
            if !on_progress(dirs, files) {
                return Err("aborted".to_string());
            }
        }
    }
    Ok(out)
}

/// Returns whether `entries` contains at least one directory, in which case a
/// pre-scan is required to build the work-queue.
fn selection_has_dirs(entries: &[(File, PathBuf)]) -> bool {
    entries.iter().any(|(f, _)| f.is_dir())
}

/// Entries whose destination could not be planned, with the reason.
type SkippedEntries = Vec<(File, InvalidName)>;

/// Plans the destination of each child of a scanned directory inside `dst`.
///
/// Children are returned in listing order. When `dst_is_remote` is false (a download to
/// the local host) a child whose name is not a safe local file name is left out and
/// returned in the second list, so the caller can log it and go on with the rest.
fn plan_children(
    dst: &Path,
    children: Vec<File>,
    dst_is_remote: bool,
) -> (Vec<(File, PathBuf)>, SkippedEntries) {
    let mut planned = Vec::with_capacity(children.len());
    let mut skipped = Vec::new();
    for child in children {
        match join_entry_path(dst, &child.name(), dst_is_remote) {
            Ok(child_dst) => planned.push((child, child_dst)),
            Err(err) => skipped.push((child, err)),
        }
    }
    (planned, skipped)
}

/// Metadata to apply to a file or directory created on the local host by a download:
/// the server's metadata without write permission for group and others.
fn local_download_metadata(metadata: &Metadata) -> Metadata {
    let mut metadata = metadata.clone();
    metadata.mode = metadata
        .mode
        .map(|mode| UnixPex::from(u32::from(mode) & !0o022));
    metadata
}

impl FileTransferActivity {
    /// Builds the full target for a transfer or its overwrite check.
    ///
    /// A name typed by the user (`save_as`) is used as-is. Otherwise the entry's own name
    /// is used, which must be a safe file name when the destination is local
    /// (see [`join_entry_path`]).
    pub(in crate::ui::activities::filetransfer) fn transfer_destination(
        directory: &Path,
        entry: &File,
        save_as: Option<&str>,
        remote: bool,
    ) -> Result<PathBuf, InvalidName> {
        match save_as {
            Some(name) => Ok(join_path(directory, name, remote)),
            None => join_entry_path(directory, &entry.name(), remote),
        }
    }

    /// Logs the entries left out of a download because of their name.
    pub(in crate::ui::activities::filetransfer) fn log_skipped_entries(
        &mut self,
        skipped: &[(File, InvalidName)],
    ) {
        for (entry, err) in skipped {
            self.log(
                LogLevel::Error,
                format!("Skipped \"{}\": {err}", entry.path().display()),
            );
        }
    }

    /// Metadata to apply to a downloaded entry at its destination. Downloads to the local
    /// host drop write permission for group and others; see [`local_download_metadata`].
    fn download_target_metadata(&self, metadata: &Metadata) -> Metadata {
        if self.host_bridge_is_remote() {
            metadata.clone()
        } else {
            local_download_metadata(metadata)
        }
    }

    /// Send fs entry to remote.
    /// If dst_name is Some, entry will be saved with a different name.
    /// If entry is a directory, this applies to directory only
    pub(in crate::ui::activities::filetransfer) fn filetransfer_send(
        &mut self,
        payload: TransferPayload,
        curr_remote_path: &Path,
        dst_name: Option<String>,
    ) -> Result<(), String> {
        // Use different method based on payload
        let result = match payload {
            TransferPayload::Any(ref entry) => {
                self.filetransfer_send_any(entry, curr_remote_path, dst_name)
            }
            TransferPayload::File(ref file) => {
                self.filetransfer_send_file(file, curr_remote_path, dst_name)
            }
            TransferPayload::TransferQueue(ref entries) => {
                self.filetransfer_send_transfer_queue(entries)
            }
        };
        // Notify
        match &result {
            Ok(_) => {
                self.notify_transfer_completed(&payload);
            }
            Err(e) => {
                self.notify_transfer_error(e.as_str());
            }
        }
        result
    }

    /// Send one file to remote at specified path.
    fn filetransfer_send_file(
        &mut self,
        file: &File,
        curr_remote_path: &Path,
        dst_name: Option<String>,
    ) -> Result<(), String> {
        // Reset states
        self.transfer.reset();
        // Single file = 1 entry
        self.transfer.progress.init(1);
        // Mount progress bar
        self.mount_progress_bar(format!("Uploading {}…", file.path.display()));
        self.view();
        // Get remote path
        let file_name: String = file.name();
        let result =
            match Self::transfer_destination(curr_remote_path, file, dst_name.as_deref(), true) {
                // Send (counting is owned by `filetransfer_send_one` / `_with_stream`)
                Ok(remote_path) => self
                    .filetransfer_send_one(file, remote_path.as_path(), file_name)
                    .map_err(|x| x.to_string()),
                Err(err) => Err(err.to_string()),
            };
        // Umount progress bar
        self.umount_progress_bar();
        // Return result
        result
    }

    /// Send a `TransferPayload` of type `Any` by delegating to the work-queue.
    fn filetransfer_send_any(
        &mut self,
        entry: &File,
        curr_remote_path: &Path,
        dst_name: Option<String>,
    ) -> Result<(), String> {
        let dst = Self::transfer_destination(curr_remote_path, entry, dst_name.as_deref(), true)
            .map_err(|err| err.to_string())?;
        self.filetransfer_send_transfer_queue(&[(entry.clone(), dst)])
    }

    /// Build the upload work-queue by scanning the local selection.
    fn build_send_worklist(
        &mut self,
        entries: &[(File, PathBuf)],
    ) -> Result<Vec<WorkItem>, String> {
        self.scan_worklist(entries, false)
    }

    /// Build the download work-queue by scanning the remote selection.
    fn build_recv_worklist(
        &mut self,
        entries: &[(File, PathBuf)],
    ) -> Result<Vec<WorkItem>, String> {
        self.scan_worklist(entries, true)
    }

    /// Shared scan walk. `remote_side` selects which pane lists directories
    /// (remote for downloads, local for uploads).
    ///
    /// The walk is abortable via
    /// [`TransferStates::aborted`](crate::ui::activities::filetransfer::lib::transfer::TransferStates::aborted)
    /// and periodically redraws a "Scanning…" popup to keep the UI responsive.
    fn scan_worklist(
        &mut self,
        entries: &[(File, PathBuf)],
        remote_side: bool,
    ) -> Result<Vec<WorkItem>, String> {
        let mut out: Vec<WorkItem> = Vec::new();
        let mut dirs = 0usize;
        let mut files = 0usize;
        let mut last_redraw = Instant::now();
        // Uploads always write to the remote pane; downloads write to the host-bridge pane,
        // which is a remote filesystem too unless it's the local host.
        let dst_is_remote = !remote_side || self.host_bridge_is_remote();
        let mut stack: Vec<(File, PathBuf)> = entries.iter().rev().cloned().collect();
        while let Some((entry, dst)) = stack.pop() {
            if self.transfer.aborted() {
                return Err("Scan aborted".to_string());
            }
            if entry.is_dir() {
                out.push(WorkItem::Mkdir {
                    src: entry.clone(),
                    dst: dst.clone(),
                });
                dirs += 1;
                let listed = if remote_side {
                    self.browser.remote_pane_mut().fs.list_dir(entry.path())
                } else {
                    self.browser.local_pane_mut().fs.list_dir(entry.path())
                };
                match listed {
                    Ok(children) => {
                        let (planned, skipped) = plan_children(&dst, children, dst_is_remote);
                        self.log_skipped_entries(&skipped);
                        stack.extend(planned.into_iter().rev());
                    }
                    Err(err) => {
                        self.log_and_alert(
                            LogLevel::Error,
                            format!("Could not scan \"{}\": {err}", entry.path().display()),
                        );
                        return Err(err.to_string());
                    }
                }
            } else {
                out.push(WorkItem::CopyFile {
                    src: entry.clone(),
                    dst: dst.clone(),
                });
                files += 1;
            }
            // Redraw at most every 100ms to keep the UI responsive while scanning.
            if last_redraw.elapsed().as_millis() >= 100 {
                self.tick();
                self.update_scan_progress(dirs, files);
                self.view();
                last_redraw = Instant::now();
            }
        }
        Ok(out)
    }

    /// Send transfer queue entries to remote.
    ///
    /// When the selection contains directories the tree is scanned first to build
    /// an ordered work-queue, giving an exact file count up front; otherwise the
    /// flat file selection is mapped directly without scanning.
    fn filetransfer_send_transfer_queue(
        &mut self,
        entries: &[(File, PathBuf)],
    ) -> Result<(), String> {
        // Reset states
        self.transfer.reset();
        // Zero the counters so that during the pre-scan `files_total == 0`, making
        // `is_single_file()` deterministically true. This forces the layout to render
        // the single (partial) bar during the "Preparing/Scanning" phase, where the
        // scan text is written. The real `init(total_files)` runs after the scan.
        self.transfer.progress.init(0);
        // Build the work-queue: scan the tree only when directories are involved.
        let worklist = if selection_has_dirs(entries) {
            self.mount_progress_bar(String::from("Preparing transfer…"));
            self.view();
            match self.build_send_worklist(entries) {
                Ok(worklist) => worklist,
                Err(err) => {
                    self.umount_progress_bar();
                    return Err(err);
                }
            }
        } else {
            entries
                .iter()
                .map(|(src, dst)| WorkItem::CopyFile {
                    src: src.clone(),
                    dst: dst.clone(),
                })
                .collect()
        };
        // Total = number of files to copy
        let total_files = worklist
            .iter()
            .filter(|item| matches!(item, WorkItem::CopyFile { .. }))
            .count();
        self.transfer.progress.init(total_files);
        // Mount progress bar
        self.mount_progress_bar(format!("Uploading {total_files} files…"));
        self.view();
        // Iterate the work-queue
        let mut result = Ok(());
        for item in &worklist {
            if self.transfer.aborted() {
                self.log_and_alert(LogLevel::Warn, "Upload aborted!".to_string());
                break;
            }
            match item {
                WorkItem::Mkdir { src: _, dst } => {
                    match self
                        .browser
                        .remote_pane_mut()
                        .fs
                        .mkdir_ex(dst.as_path(), true)
                    {
                        Ok(_) => {
                            self.log(
                                LogLevel::Info,
                                format!("Created directory \"{}\"", dst.display()),
                            );
                            self.reload_remote_dir();
                        }
                        Err(err) => {
                            self.log_and_alert(
                                LogLevel::Error,
                                format!("Failed to create directory \"{}\": {err}", dst.display()),
                            );
                            result = Err(err.to_string());
                            break;
                        }
                    }
                }
                WorkItem::CopyFile { src, dst } => {
                    if let Err(err) = self.filetransfer_send_one(src, dst.as_path(), src.name()) {
                        // If transfer was abrupted or there was an IO error on remote, remove file
                        if matches!(
                            err,
                            TransferErrorReason::Abrupted | TransferErrorReason::RemoteIoError(_)
                        ) {
                            // Stat file on remote and remove it if exists
                            match self.browser.remote_pane_mut().fs.stat(dst.as_path()) {
                                Err(err) => self.log(
                                    LogLevel::Error,
                                    format!(
                                        "Could not remove created file {}: {}",
                                        dst.display(),
                                        err
                                    ),
                                ),
                                Ok(entry) => {
                                    if let Err(err) =
                                        self.browser.remote_pane_mut().fs.remove(&entry)
                                    {
                                        self.log(
                                            LogLevel::Error,
                                            format!(
                                                "Could not remove created file {}: {}",
                                                dst.display(),
                                                err
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        result = Err(err.to_string());
                        break;
                    }
                    // Counting is owned by `filetransfer_send_one` / `_with_stream`.
                    self.reload_remote_dir();
                    // Redraw on the file boundary so the full bar's (N/total) counter
                    // advances after every completed file, including small files that
                    // finish within a single in-loop redraw interval.
                    self.update_progress_bar(format!("Uploaded \"{}\"", src.name()));
                    self.view();
                }
            }
        }
        // Umount progress bar
        self.umount_progress_bar();
        result
    }

    /// Send host_bridge file and write it to remote path
    fn filetransfer_send_one(
        &mut self,
        host_bridge: &File,
        remote: &Path,
        file_name: String,
    ) -> Result<(), TransferErrorReason> {
        // Sync file size and attributes before transfer
        let metadata = self
            .browser
            .local_pane_mut()
            .fs
            .stat(host_bridge.path.as_path())
            .map_err(TransferErrorReason::HostError)
            .map(|x| x.metadata().clone())?;

        if !self.has_file_changed(remote, &metadata, false) {
            self.log(
                LogLevel::Info,
                format!(
                    "file {} won't be transferred since hasn't changed",
                    host_bridge.path().display()
                ),
            );
            self.transfer.progress.skip_file();
            return Ok(());
        }
        // Upload file
        // Open host_bridge file for reading
        let reader = self
            .browser
            .local_pane_mut()
            .fs
            .open_file(host_bridge.path.as_path())
            .map_err(TransferErrorReason::HostError)?;
        // Open remote file for writing
        let writer = self
            .browser
            .remote_pane_mut()
            .fs
            .create_file(remote, &metadata)
            .map_err(TransferErrorReason::RemoteHostError)?;

        self.filetransfer_send_one_with_stream(host_bridge, remote, file_name, reader, writer)
    }

    /// Send file to remote using stream
    fn filetransfer_send_one_with_stream(
        &mut self,
        host: &File,
        remote: &Path,
        file_name: String,
        mut reader: HostReader,
        mut writer: HostWriter,
    ) -> Result<(), TransferErrorReason> {
        // Write file
        let file_size = self
            .browser
            .local_pane_mut()
            .fs
            .stat(host.path())
            .map_err(TransferErrorReason::HostError)
            .map(|x| x.metadata().size)?;
        // Init transfer
        self.transfer.progress.start_file(file_size);
        let file_started = Instant::now();

        // Write remote file
        let mut last_redraw: Instant = Instant::now();
        let mut last_input_event_fetch: Option<Instant> = None;
        // Read until EOF or until the transfer is aborted.
        while !self.transfer.aborted() {
            // Handle input events (each 500ms) or if never fetched before
            if last_input_event_fetch.is_none()
                || last_input_event_fetch
                    .unwrap_or_else(Instant::now)
                    .elapsed()
                    .as_millis()
                    >= 500
            {
                // Read events
                self.tick();
                // Reset instant
                last_input_event_fetch = Some(Instant::now());
            }
            // Read till you can
            let mut buffer: [u8; BUFSIZE] = [0; BUFSIZE];
            let bytes_read = reader
                .read(&mut buffer)
                .map_err(TransferErrorReason::HostIoError)?;
            if bytes_read == 0 {
                break;
            }
            writer
                .write_all(&buffer[..bytes_read])
                .map_err(TransferErrorReason::RemoteIoError)?;
            // Increase progress
            self.transfer.progress.add_bytes(bytes_read);
            // Redraw at most every 100ms to keep UI responsive for large files
            if last_redraw.elapsed().as_millis() >= 100 {
                self.update_progress_bar(format!("Uploading \"{file_name}\"…"));
                self.view();
                last_redraw = Instant::now();
            }
        }
        // if upload was abrupted, return error
        if self.transfer.aborted() {
            return Err(TransferErrorReason::Abrupted);
        }
        writer.flush().map_err(TransferErrorReason::RemoteIoError)?;
        reader.finish().map_err(TransferErrorReason::HostError)?;
        // Finalize stream
        handle_remote_finalize_result(self.browser.remote_pane_mut().fs.finalize_write(writer))?;
        // set stat
        if let Err(err) = self
            .browser
            .remote_pane_mut()
            .fs
            .setstat(remote, host.metadata())
        {
            error!("failed to set stat for {}: {}", remote.display(), err);
        }
        self.log(
            LogLevel::Info,
            format!(
                "Saved file \"{}\" to \"{}\" (took {} seconds; at {}/s)",
                host.path.display(),
                remote.display(),
                fmt_millis(file_started.elapsed()),
                ByteSize(self.transfer.progress.calc_bytes_per_second()),
            ),
        );
        // Count this file as completed (owns the per-file count for the success path).
        self.transfer.progress.finish_file();
        Ok(())
    }

    /// Recv fs entry from remote.
    /// If dst_name is Some, entry will be saved with a different name.
    /// If entry is a directory, this applies to directory only
    pub(in crate::ui::activities::filetransfer) fn filetransfer_recv(
        &mut self,
        payload: TransferPayload,
        host_bridge_path: &Path,
        dst_name: Option<String>,
    ) -> Result<(), String> {
        let result = match payload {
            TransferPayload::Any(ref entry) => {
                self.filetransfer_recv_any(entry, host_bridge_path, dst_name)
            }
            TransferPayload::File(ref file) => self.filetransfer_recv_file(file, host_bridge_path),
            TransferPayload::TransferQueue(ref entries) => {
                self.filetransfer_recv_transfer_queue(entries)
            }
        };
        // Notify
        match &result {
            Ok(_) => {
                self.notify_transfer_completed(&payload);
            }
            Err(e) => {
                self.notify_transfer_error(e.as_str());
            }
        }
        result
    }

    /// Recv fs entry from remote.
    /// If dst_name is Some, entry will be saved with a different name.
    /// If entry is a directory, this applies to directory only.
    fn filetransfer_recv_any(
        &mut self,
        entry: &File,
        host_path: &Path,
        dst_name: Option<String>,
    ) -> Result<(), String> {
        let dst = Self::transfer_destination(
            host_path,
            entry,
            dst_name.as_deref(),
            self.host_bridge_is_remote(),
        )
        .map_err(|err| format!("\"{}\": {err}", entry.path().display()))?;
        self.filetransfer_recv_transfer_queue(&[(entry.clone(), dst)])
    }

    /// Receive a single file from remote.
    fn filetransfer_recv_file(
        &mut self,
        entry: &File,
        host_bridge_path: &Path,
    ) -> Result<(), String> {
        // Reset states
        self.transfer.reset();
        // Single file = 1 entry
        self.transfer.progress.init(1);
        // Mount progress bar
        self.mount_progress_bar(format!("Downloading {}…", entry.path.display()));
        self.view();
        // Receive (counting is owned by `filetransfer_recv_one` / `_with_stream`)
        let result = self.filetransfer_recv_one(host_bridge_path, entry, entry.name());
        // Umount progress bar
        self.umount_progress_bar();
        // Return result
        result.map_err(|x| x.to_string())
    }

    /// Receive transfer queue from remote.
    ///
    /// When the selection contains directories the tree is scanned first to build
    /// an ordered work-queue, giving an exact file count up front; otherwise the
    /// flat file selection is mapped directly without scanning.
    fn filetransfer_recv_transfer_queue(
        &mut self,
        entries: &[(File, PathBuf)],
    ) -> Result<(), String> {
        // Reset states
        self.transfer.reset();
        // Zero the counters so that during the pre-scan `files_total == 0`, making
        // `is_single_file()` deterministically true. This forces the layout to render
        // the single (partial) bar during the "Preparing/Scanning" phase, where the
        // scan text is written. The real `init(total_files)` runs after the scan.
        self.transfer.progress.init(0);
        // Build the work-queue: scan the tree only when directories are involved.
        let worklist = if selection_has_dirs(entries) {
            self.mount_progress_bar(String::from("Preparing transfer…"));
            self.view();
            match self.build_recv_worklist(entries) {
                Ok(worklist) => worklist,
                Err(err) => {
                    self.umount_progress_bar();
                    return Err(err);
                }
            }
        } else {
            entries
                .iter()
                .map(|(src, dst)| WorkItem::CopyFile {
                    src: src.clone(),
                    dst: dst.clone(),
                })
                .collect()
        };
        // Total = number of files to copy
        let total_files = worklist
            .iter()
            .filter(|item| matches!(item, WorkItem::CopyFile { .. }))
            .count();
        self.transfer.progress.init(total_files);
        // Mount progress bar
        self.mount_progress_bar(format!("Downloading {total_files} files…"));
        self.view();
        // Iterate the work-queue
        let mut result = Ok(());
        for item in &worklist {
            if self.transfer.aborted() {
                self.log_and_alert(LogLevel::Warn, "Download aborted!".to_string());
                break;
            }
            match item {
                WorkItem::Mkdir { src, dst } => {
                    match self
                        .browser
                        .local_pane_mut()
                        .fs
                        .mkdir_ex(dst.as_path(), true)
                    {
                        Ok(_) => {
                            // Apply remote dir mode/timestamps to the created local dir
                            let metadata = self.download_target_metadata(src.metadata());
                            if let Err(err) = self
                                .browser
                                .local_pane_mut()
                                .fs
                                .setstat(dst.as_path(), &metadata)
                            {
                                self.log(
                                    LogLevel::Error,
                                    format!(
                                        "Could not set stat to directory {:?} to \"{}\": {}",
                                        src.metadata(),
                                        dst.display(),
                                        err
                                    ),
                                );
                            }
                            self.log(
                                LogLevel::Info,
                                format!("Created directory \"{}\"", dst.display()),
                            );
                            self.reload_host_bridge_dir();
                        }
                        Err(err) => {
                            self.log_and_alert(
                                LogLevel::Error,
                                format!("Failed to create directory \"{}\": {err}", dst.display()),
                            );
                            result = Err(err.to_string());
                            break;
                        }
                    }
                }
                WorkItem::CopyFile { src, dst } => {
                    if let Err(err) = self.filetransfer_recv_one(dst.as_path(), src, src.name()) {
                        // If transfer was abrupted or there was an IO error on host, remove file
                        if matches!(
                            err,
                            TransferErrorReason::Abrupted | TransferErrorReason::HostIoError(_)
                        ) {
                            // Stat file and remove it if exists
                            match self.browser.local_pane_mut().fs.stat(dst.as_path()) {
                                Err(err) => self.log(
                                    LogLevel::Error,
                                    format!(
                                        "Could not remove created file {}: {}",
                                        dst.display(),
                                        err
                                    ),
                                ),
                                Ok(entry) => {
                                    if let Err(err) =
                                        self.browser.local_pane_mut().fs.remove(&entry)
                                    {
                                        self.log(
                                            LogLevel::Error,
                                            format!(
                                                "Could not remove created file {}: {}",
                                                dst.display(),
                                                err
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        result = Err(err.to_string());
                        break;
                    }
                    // Counting is owned by `filetransfer_recv_one` / `_with_stream`.
                    self.reload_host_bridge_dir();
                    // Redraw on the file boundary so the full bar's (N/total) counter
                    // advances after every completed file, including small files that
                    // finish within a single in-loop redraw interval.
                    self.update_progress_bar(format!("Downloaded \"{}\"", src.name()));
                    self.view();
                }
            }
        }
        // Umount progress bar
        self.umount_progress_bar();
        result
    }

    /// Receive file from remote and write it to host_bridge path
    fn filetransfer_recv_one(
        &mut self,
        host_bridge: &Path,
        remote: &File,
        file_name: String,
    ) -> Result<(), TransferErrorReason> {
        // check if files are equal (in case, don't transfer)
        if !self.has_file_changed(host_bridge, remote.metadata(), true) {
            self.log(
                LogLevel::Info,
                format!(
                    "file {} won't be transferred since hasn't changed",
                    remote.path().display()
                ),
            );
            self.transfer.progress.skip_file();
            return Ok(());
        }

        // Open host_bridge file for writing
        let writer = self
            .browser
            .local_pane_mut()
            .fs
            .create_file(host_bridge, &remote.metadata)
            .map_err(TransferErrorReason::HostError)?;
        // Open remote file for reading
        let reader = self
            .browser
            .remote_pane_mut()
            .fs
            .open_file(remote.path.as_path())
            .map_err(TransferErrorReason::RemoteHostError)?;

        self.filetransfer_recv_one_with_stream(host_bridge, remote, file_name, reader, writer)
    }

    /// Receive an `File` from remote using stream
    fn filetransfer_recv_one_with_stream(
        &mut self,
        host_bridge: &Path,
        remote: &File,
        file_name: String,
        mut reader: HostReader,
        mut writer: HostWriter,
    ) -> Result<(), TransferErrorReason> {
        // Init transfer
        self.transfer.progress.start_file(remote.metadata.size);
        let file_started = Instant::now();
        // Write host_bridge file
        let mut last_redraw: Instant = Instant::now();
        let mut last_input_event_fetch: Option<Instant> = None;
        // Read until EOF or until the transfer is aborted.
        while !self.transfer.aborted() {
            // Handle input events (each 500 ms) or is None
            if last_input_event_fetch.is_none()
                || last_input_event_fetch
                    .unwrap_or_else(Instant::now)
                    .elapsed()
                    .as_millis()
                    >= 500
            {
                // Read events
                self.tick();
                // Reset instant
                last_input_event_fetch = Some(Instant::now());
            }
            // Read till you can
            let mut buffer: [u8; BUFSIZE] = [0; BUFSIZE];
            let bytes_read = reader
                .read(&mut buffer)
                .map_err(TransferErrorReason::RemoteIoError)?;
            if bytes_read == 0 {
                break;
            }
            writer
                .write_all(&buffer[..bytes_read])
                .map_err(TransferErrorReason::HostIoError)?;
            // Set progress
            self.transfer.progress.add_bytes(bytes_read);
            // Redraw at most every 100ms to keep UI responsive for large files
            if last_redraw.elapsed().as_millis() >= 100 {
                self.update_progress_bar(format!("Downloading \"{file_name}\""));
                self.view();
                last_redraw = Instant::now();
            }
        }
        // If download was abrupted, return Error
        if self.transfer.aborted() {
            return Err(TransferErrorReason::Abrupted);
        }

        writer.flush().map_err(TransferErrorReason::HostIoError)?;
        reader
            .finish()
            .map_err(TransferErrorReason::RemoteHostError)?;
        // Finalize write
        self.browser
            .local_pane_mut()
            .fs
            .finalize_write(writer)
            .map_err(TransferErrorReason::HostError)?;

        // Apply file mode to file
        let metadata = self.download_target_metadata(remote.metadata());
        if let Err(err) = self
            .browser
            .local_pane_mut()
            .fs
            .setstat(host_bridge, &metadata)
        {
            self.log(
                LogLevel::Error,
                format!(
                    "Could not set stat to file {:?} to \"{}\": {}",
                    remote.metadata(),
                    host_bridge.display(),
                    err
                ),
            );
        }
        // Log
        self.log(
            LogLevel::Info,
            format!(
                "Saved file \"{}\" to \"{}\" (took {} seconds; at {}/s)",
                remote.path.display(),
                host_bridge.display(),
                fmt_millis(file_started.elapsed()),
                ByteSize(self.transfer.progress.calc_bytes_per_second()),
            ),
        );

        // Count this file as completed (owns the per-file count for the success path).
        self.transfer.progress.finish_file();
        Ok(())
    }
}

#[cfg(test)]
mod finalize_test {
    use super::*;
    use crate::host::HostErrorType;

    #[test]
    fn should_propagate_remote_finalize_error() {
        let error = HostError::from(HostErrorType::CouldNotCreateFile);

        let result = handle_remote_finalize_result(Err(error));

        assert!(matches!(
            result,
            Err(TransferErrorReason::RemoteHostError(_))
        ));
    }
}

#[cfg(test)]
mod worklist_test {
    use std::time::SystemTime;

    use pretty_assertions::assert_eq;
    use remotefs::fs::{FileType, Metadata, UnixPex};

    use super::*;

    fn make_entry(path: &str, is_dir: bool) -> File {
        // Use a fixed timestamp so two entries built for the same path compare
        // equal (`File` derives `PartialEq` over its full metadata, timestamps
        // included), allowing direct equality assertions against the worklist.
        let t = SystemTime::UNIX_EPOCH;
        let metadata = Metadata::default()
            .accessed(t)
            .created(t)
            .modified(t)
            .file_type(if is_dir {
                FileType::Directory
            } else {
                FileType::File
            })
            .gid(0)
            .uid(0)
            .mode(UnixPex::from(if is_dir { 0o755 } else { 0o644 }))
            .size(64);
        File::new(path, metadata)
    }

    #[test]
    fn single_file_destination_uses_the_receiving_filesystem_separator() {
        let entry = make_entry("file.txt", false);
        let remote = FileTransferActivity::transfer_destination(
            Path::new("/home/user/tmp"),
            &entry,
            None,
            true,
        )
        .unwrap();
        assert_eq!(remote.as_os_str(), "/home/user/tmp/file.txt");

        let local_dir = Path::new("downloads").join("tmp");
        let local =
            FileTransferActivity::transfer_destination(&local_dir, &entry, None, false).unwrap();
        assert_eq!(local.as_os_str(), local_dir.join("file.txt").as_os_str());
    }

    #[test]
    fn plan_destination_rejects_unsafe_names_for_local_targets() {
        let local_dir = Path::new("downloads").join("tmp");
        for (name, rejected_everywhere) in [
            ("x\u{0}y", true),
            ("evil\u{1b}[2J", true),
            (r"..\..\x.bat", false),
            (r"C:\x", false),
            ("a:b", false),
        ] {
            let entry = make_entry(&format!("/remote/{name}"), false);
            assert_eq!(entry.name(), name);
            let local = FileTransferActivity::transfer_destination(&local_dir, &entry, None, false);
            if rejected_everywhere || cfg!(windows) {
                assert!(local.is_err(), "{name:?}");
            } else {
                // `\` and `:` are ordinary characters on Unix
                assert_eq!(local, Ok(local_dir.join(name)), "{name:?}");
            }
            // remote destinations are joined as before
            assert_eq!(
                FileTransferActivity::transfer_destination(
                    Path::new("/home/user"),
                    &entry,
                    None,
                    true
                )
                .unwrap()
                .as_os_str(),
                crate::utils::path::join_remote(Path::new("/home/user"), name).as_os_str()
            );
        }
        // a name typed by the user is not a server name
        let entry = make_entry("/remote/x\u{0}y", false);
        assert_eq!(
            FileTransferActivity::transfer_destination(&local_dir, &entry, Some("ab"), false)
                .unwrap(),
            local_dir.join("ab")
        );
    }

    #[test]
    fn plan_children_skips_unsafe_names_for_local_targets() {
        let dst = Path::new("/dst").join("dir");
        let children = vec![
            make_entry("/src/dir/ok.txt", false),
            make_entry(r"/src/dir/..\..\x.bat", false),
            make_entry(r"/src/dir/C:\x", false),
            make_entry("/src/dir/con.txt", false),
            make_entry("/src/dir/x\u{0}y", false),
            make_entry("/src/dir/zażółć gęślą.txt", false),
            make_entry("/src/dir/sub dir", true),
        ];

        let (planned, skipped) = plan_children(&dst, children.clone(), false);

        // `\`, `:` and device names are only rejected on Windows
        let (expected_ok, expected_skipped) = if cfg!(windows) {
            (
                vec!["ok.txt", "zażółć gęślą.txt", "sub dir"],
                vec![r"..\..\x.bat", r"C:\x", "con.txt", "x\u{0}y"],
            )
        } else {
            (
                vec![
                    "ok.txt",
                    r"..\..\x.bat",
                    r"C:\x",
                    "con.txt",
                    "zażółć gęślą.txt",
                    "sub dir",
                ],
                vec!["x\u{0}y"],
            )
        };
        assert_eq!(
            planned.iter().map(|(f, _)| f.name()).collect::<Vec<_>>(),
            expected_ok
        );
        for (file, path) in &planned {
            assert_eq!(path, &dst.join(file.name()));
            assert!(crate::utils::path::is_within(&dst, path));
        }
        assert_eq!(
            skipped.iter().map(|(f, _)| f.name()).collect::<Vec<_>>(),
            expected_skipped
        );

        // remote destinations keep every name unchanged
        let (planned, skipped) = plan_children(Path::new("/dst/dir"), children, true);
        assert!(skipped.is_empty());
        assert_eq!(planned.len(), 7);
        assert_eq!(planned[1].1.as_os_str(), r"/dst/dir/..\..\x.bat");
    }

    #[test]
    fn plan_worklist_leaves_out_entries_with_unsafe_names() {
        // Tree: /src/a -> [ok, evil\x1b, /src/a/sub\0dir -> [f], /src/a/b -> [f2]]
        let entries = vec![(make_entry("/src/a", true), PathBuf::from("/dst/a"))];
        let mut list_dir = |path: &Path| -> Result<Vec<File>, String> {
            match path.to_string_lossy().as_ref() {
                "/src/a" => Ok(vec![
                    make_entry("/src/a/ok", false),
                    make_entry("/src/a/evil\u{1b}", false),
                    make_entry("/src/a/sub\u{0}dir", true),
                    make_entry("/src/a/b", true),
                ]),
                "/src/a/b" => Ok(vec![make_entry("/src/a/b/f2", false)]),
                "/src/a/sub\u{0}dir" => Ok(vec![make_entry("/src/a/sub\u{0}dir/f", false)]),
                other => Err(format!("unexpected list_dir on {other}")),
            }
        };
        let mut on_progress = |_dirs: usize, _files: usize| true;

        // a remote destination (e.g. a bridged host) takes every name
        let out = flatten_worklist(&entries, &mut list_dir, &mut on_progress, true).unwrap();
        assert_eq!(out.len(), 7);

        // the local host: the unsafe file and the unsafe directory (with its subtree,
        // which is never listed) are left out
        let out = flatten_worklist(&entries, &mut list_dir, &mut on_progress, false).unwrap();

        let dst = PathBuf::from;
        assert_eq!(
            out,
            vec![
                WorkItem::Mkdir {
                    src: make_entry("/src/a", true),
                    dst: PathBuf::from("/dst/a"),
                },
                WorkItem::CopyFile {
                    src: make_entry("/src/a/ok", false),
                    dst: dst("/dst/a/ok"),
                },
                WorkItem::Mkdir {
                    src: make_entry("/src/a/b", true),
                    dst: dst("/dst/a/b"),
                },
                WorkItem::CopyFile {
                    src: make_entry("/src/a/b/f2", false),
                    dst: dst("/dst/a/b/f2"),
                },
            ]
        );
    }

    #[cfg(posix)]
    #[test]
    fn download_drops_group_and_other_write_permission() {
        use std::os::unix::fs::PermissionsExt;

        use tempfile::TempDir;

        use crate::host::{HostBridge, Localhost};

        let tmp = TempDir::new().unwrap();
        let mut host = Localhost::new(tmp.path().to_path_buf()).unwrap();
        // entry listed by the server with mode 0777
        let remote = File::new(
            "/remote/script.sh",
            Metadata::default()
                .file_type(FileType::File)
                .mode(UnixPex::from(0o777)),
        );
        let dir = File::new(
            "/remote/dir",
            Metadata::default()
                .file_type(FileType::Directory)
                .mode(UnixPex::from(0o777)),
        );
        let file_path = tmp.path().join("script.sh");
        let dir_path = tmp.path().join("dir");
        std::fs::write(&file_path, b"x").unwrap();
        std::fs::create_dir(&dir_path).unwrap();

        host.setstat(&file_path, &local_download_metadata(remote.metadata()))
            .unwrap();
        host.setstat(&dir_path, &local_download_metadata(dir.metadata()))
            .unwrap();

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&file_path), 0o755);
        assert_eq!(mode(&dir_path), 0o755);
        // narrower modes are kept as they are
        let private = File::new(
            "/remote/private",
            Metadata::default()
                .file_type(FileType::File)
                .mode(UnixPex::from(0o640)),
        );
        host.setstat(&file_path, &local_download_metadata(private.metadata()))
            .unwrap();
        assert_eq!(mode(&file_path), 0o640);
    }

    #[test]
    fn local_download_metadata_masks_only_the_mode() {
        let metadata = make_entry("/remote/x", false)
            .metadata()
            .clone()
            .mode(UnixPex::from(0o777));
        let masked = local_download_metadata(&metadata);
        assert_eq!(masked.mode.map(u32::from), Some(0o755));
        assert_eq!(masked.modified, metadata.modified);
        assert_eq!(masked.size, metadata.size);
        let mut no_mode = metadata.clone();
        no_mode.mode = None;
        assert_eq!(local_download_metadata(&no_mode).mode, None);
    }

    #[test]
    fn should_flatten_nested_tree_in_order() {
        // Tree: /a -> [f1, /b -> [f2]]
        let dir_a = make_entry("/src/a", true);
        let file_f1 = make_entry("/src/a/f1", false);
        let dir_b = make_entry("/src/a/b", true);
        let file_f2 = make_entry("/src/a/b/f2", false);

        let entries = vec![(dir_a, PathBuf::from("/dst/a"))];

        let mut list_dir = |path: &Path| -> Result<Vec<File>, String> {
            match path.to_string_lossy().as_ref() {
                "/src/a" => Ok(vec![file_f1.clone(), dir_b.clone()]),
                "/src/a/b" => Ok(vec![file_f2.clone()]),
                other => Err(format!("unexpected list_dir on {other}")),
            }
        };
        let mut on_progress = |_dirs: usize, _files: usize| true;

        let out = flatten_worklist(&entries, &mut list_dir, &mut on_progress, false).unwrap();

        assert_eq!(
            out,
            vec![
                WorkItem::Mkdir {
                    src: make_entry("/src/a", true),
                    dst: PathBuf::from("/dst/a"),
                },
                WorkItem::CopyFile {
                    src: make_entry("/src/a/f1", false),
                    dst: PathBuf::from("/dst/a/f1"),
                },
                WorkItem::Mkdir {
                    src: make_entry("/src/a/b", true),
                    dst: PathBuf::from("/dst/a/b"),
                },
                WorkItem::CopyFile {
                    src: make_entry("/src/a/b/f2", false),
                    dst: PathBuf::from("/dst/a/b/f2"),
                },
            ]
        );
        // Exactly two CopyFile items
        let copy_files = out
            .iter()
            .filter(|item| matches!(item, WorkItem::CopyFile { .. }))
            .count();
        assert_eq!(copy_files, 2);
    }

    #[test]
    fn should_flatten_flat_selection_without_listing_dirs() {
        let entries = vec![
            (make_entry("/src/f1", false), PathBuf::from("/dst/f1")),
            (make_entry("/src/f2", false), PathBuf::from("/dst/f2")),
        ];

        // `list_dir` must never be called for a flat file selection.
        let mut list_dir =
            |_path: &Path| -> Result<Vec<File>, String> { panic!("list_dir must not be called") };
        let mut on_progress = |_dirs: usize, _files: usize| true;

        let out = flatten_worklist(&entries, &mut list_dir, &mut on_progress, false).unwrap();

        assert_eq!(
            out,
            vec![
                WorkItem::CopyFile {
                    src: make_entry("/src/f1", false),
                    dst: PathBuf::from("/dst/f1"),
                },
                WorkItem::CopyFile {
                    src: make_entry("/src/f2", false),
                    dst: PathBuf::from("/dst/f2"),
                },
            ]
        );
        assert!(
            out.iter()
                .all(|item| matches!(item, WorkItem::CopyFile { .. }))
        );
    }

    #[test]
    fn should_abort_when_on_progress_returns_false() {
        let entries = vec![(make_entry("/src/f1", false), PathBuf::from("/dst/f1"))];

        let mut list_dir = |_path: &Path| -> Result<Vec<File>, String> { Ok(vec![]) };
        let mut on_progress = |_dirs: usize, _files: usize| false;

        let result = flatten_worklist(&entries, &mut list_dir, &mut on_progress, false);
        assert!(result.is_err());
    }
}
