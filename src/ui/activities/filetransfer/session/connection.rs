//! ## FileTransferActivity
//!
//! `filetransfer_activity` is the module which implements the Filetransfer activity, which is the main activity afterall

use std::path::PathBuf;

use crate::filetransfer::{FileTransferProtocol, HostBridgeParams};
use crate::ui::activities::filetransfer::{FileTransferActivity, LogLevel};

/// Error message for a failed connection; for FTPS, TLS errors point to the option to accept
/// invalid certificates.
fn connection_error_message(protocol: Option<FileTransferProtocol>, err: &str) -> String {
    let lowercase = err.to_ascii_lowercase();
    let tls_error = ["certificate", "tls", "ssl", "handshake"]
        .iter()
        .any(|keyword| lowercase.contains(keyword));
    if protocol == Some(FileTransferProtocol::Ftp(true)) && tls_error {
        format!(
            "{err}. The TLS certificate of the FTPS server could not be verified (it may be \
             self-signed, expired or issued for another host name). If you trust this server, \
             enable \"Accept invalid TLS certificates\" in the connection form; this disables \
             the protection against man-in-the-middle attacks."
        )
    } else {
        err.to_string()
    }
}

impl FileTransferActivity {
    pub(in crate::ui::activities::filetransfer) fn connect_to_host_bridge(&mut self) {
        let ft_params = self.context().remote_params().unwrap().clone();
        let entry_dir: Option<PathBuf> = ft_params.local_path;
        let protocol = match self.context().host_bridge_params() {
            Some(HostBridgeParams::Remote(protocol, _)) => Some(*protocol),
            _ => None,
        };
        self.host_key_prompt.clear();
        // Connect to host bridge
        match self.browser.local_pane_mut().fs.connect() {
            Ok(()) => {
                let connected = self.browser.local_pane_mut().fs.is_connected();
                self.browser.local_pane_mut().connected = connected;
                if !connected {
                    return;
                }

                // Log welcome
                self.log(
                    LogLevel::Info,
                    format!(
                        "Established connection with '{}'",
                        self.get_hostbridge_hostname()
                    ),
                );

                // Try to change directory to entry directory
                if let Some(entry_path) = entry_dir {
                    self.local_changedir(entry_path.as_path(), false);
                }
                // Set state to explorer
                self.umount_wait();
                self.reload_host_bridge_dir();
                // Update file lists
                self.update_host_bridge_filelist();
            }
            Err(err) => self.on_connection_error(protocol, err.to_string()),
        }
    }

    /// Handle a connection error: ask the user to trust an unknown SSH host key, or show the
    /// error.
    fn on_connection_error(&mut self, protocol: Option<FileTransferProtocol>, err: String) {
        self.umount_wait();
        if let Some(unknown) = self.host_key_prompt.take() {
            self.mount_host_key_popup(&unknown);
            self.pending_host_key = Some(unknown);
        } else {
            self.mount_fatal(connection_error_message(protocol, &err));
        }
    }

    /// Trust the pending unknown SSH host key: the connection is retried on the next tick.
    pub(in crate::ui::activities::filetransfer) fn trust_pending_host_key(&mut self) {
        self.umount_host_key_popup();
        let Some(unknown) = self.pending_host_key.take() else {
            return;
        };
        match unknown.trust() {
            Ok(()) => self.log(
                LogLevel::Info,
                format!(
                    "Added {} host key {} of {} to {}",
                    unknown.algorithm,
                    unknown.fingerprint,
                    unknown.address(),
                    unknown.file().display()
                ),
            ),
            Err(err) => self.mount_fatal(format!(
                "Could not save the host key of {} to {}: {err}",
                unknown.address(),
                unknown.file().display()
            )),
        }
    }

    /// Reject the pending unknown SSH host key and abort the connection.
    pub(in crate::ui::activities::filetransfer) fn reject_pending_host_key(&mut self) {
        self.umount_host_key_popup();
        if let Some(unknown) = self.pending_host_key.take() {
            self.mount_fatal(format!(
                "Connection aborted: the host key of {} ({} {}) was not trusted",
                unknown.address(),
                unknown.algorithm,
                unknown.fingerprint
            ));
        }
    }

    /// Connect to remote
    pub(in crate::ui::activities::filetransfer) fn connect_to_remote(&mut self) {
        let ft_params = self.context().remote_params().unwrap().clone();
        let entry_dir: Option<PathBuf> = ft_params.remote_path;
        let protocol = Some(ft_params.protocol);
        self.host_key_prompt.clear();
        // Connect to remote (banner is lost when using HostBridge API)
        match self.browser.remote_pane_mut().fs.connect() {
            Ok(()) => {
                let connected = self.browser.remote_pane_mut().fs.is_connected();
                self.browser.remote_pane_mut().connected = connected;
                if !connected {
                    return;
                }

                // Log welcome
                self.log(
                    LogLevel::Info,
                    format!(
                        "Established connection with '{}'",
                        self.get_remote_hostname()
                    ),
                );
                // Try to change directory to entry directory
                if let Some(entry_path) = entry_dir {
                    self.remote_changedir(entry_path.as_path(), false);
                }
                // Set state to explorer
                self.umount_wait();
                self.reload_remote_dir();
                // Update file lists
                self.update_host_bridge_filelist();
                self.update_remote_filelist();
            }
            Err(err) => self.on_connection_error(protocol, err.to_string()),
        }
    }

    /// disconnect from remote
    pub(in crate::ui::activities::filetransfer) fn disconnect(&mut self) {
        let msg: String = format!("Disconnecting from {}…", self.get_remote_hostname());
        // Show popup disconnecting
        self.mount_wait(msg.as_str());
        // Disconnect
        let _ = self.browser.remote_pane_mut().fs.disconnect();
        // Quit
        self.exit_reason = Some(super::super::ExitReason::Disconnect);
    }

    /// disconnect from remote and then quit
    pub(in crate::ui::activities::filetransfer) fn disconnect_and_quit(&mut self) {
        self.disconnect();
        self.exit_reason = Some(super::super::ExitReason::Quit);
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn should_explain_ftps_certificate_errors() {
        let message = connection_error_message(
            Some(FileTransferProtocol::Ftp(true)),
            "Connection error (certificate verify failed)",
        );
        assert!(message.starts_with("Connection error (certificate verify failed)"));
        assert!(message.contains("Accept invalid TLS certificates"));
        // other errors and protocols are unchanged
        assert_eq!(
            connection_error_message(Some(FileTransferProtocol::Ftp(true)), "connection refused"),
            "connection refused"
        );
        assert_eq!(
            connection_error_message(Some(FileTransferProtocol::Sftp), "ssl error"),
            "ssl error"
        );
        assert_eq!(connection_error_message(None, "ssl error"), "ssl error");
    }
}
