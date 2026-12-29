use std::env;
use std::path::{Path, PathBuf};

use super::super::{ConfigClient, FileTransferActivity};
use crate::filetransfer::params::redact::{redact_opt_url, redact_url};
use crate::filetransfer::{HostBridgeParams, ProtocolParams};
use crate::system::environment;
use crate::utils::path;

impl FileTransferActivity {
    /// Initialize configuration client if possible.
    /// This function doesn't return errors.
    pub(in crate::ui::activities::filetransfer) fn init_config_client() -> ConfigClient {
        match environment::init_config_dir() {
            Ok(termscp_dir) => match termscp_dir {
                Some(termscp_dir) => {
                    // Make configuration file path and ssh keys path
                    let (config_path, ssh_keys_path): (PathBuf, PathBuf) =
                        environment::get_config_paths(termscp_dir.as_path());
                    match ConfigClient::new(config_path.as_path(), ssh_keys_path.as_path()) {
                        Ok(config_client) => config_client,
                        Err(_) => ConfigClient::degraded(),
                    }
                }
                None => ConfigClient::degraded(),
            },
            Err(_) => ConfigClient::degraded(),
        }
    }

    /// Set text editor to use
    pub(in crate::ui::activities::filetransfer) fn setup_text_editor(&self) {
        unsafe {
            env::set_var("EDITOR", self.config().get_text_editor());
        }
    }

    /// Convert a path to absolute according to the current tab's pane explorer
    pub(in crate::ui::activities::filetransfer) fn pane_to_abs_path(&self, path: &Path) -> PathBuf {
        let wrkdir = self.browser.fs_pane().explorer.wrkdir.as_path();
        if self.is_fs_pane_remote() {
            path::absolutize_remote(wrkdir, path)
        } else {
            path::absolutize(wrkdir, path)
        }
    }

    /// Get remote hostname
    pub(in crate::ui::activities::filetransfer) fn get_remote_hostname(&self) -> String {
        let ft_params = self.context().remote_params().unwrap();
        self.get_hostname(&ft_params.params)
    }

    pub(in crate::ui::activities::filetransfer) fn get_hostbridge_hostname(&self) -> String {
        let host_bridge_params = self.context().host_bridge_params().unwrap();
        match host_bridge_params {
            HostBridgeParams::Localhost(_) => {
                let hostname = match whoami::hostname() {
                    Ok(h) => h,
                    Err(_) => return String::from("localhost"),
                };
                let tokens: Vec<&str> = hostname.split('.').collect();
                String::from(*tokens.first().unwrap_or(&"localhost"))
            }
            HostBridgeParams::Remote(_, params) => self.get_hostname(params),
        }
    }

    /// Host name for display and logs; credentials embedded in URLs are masked.
    fn get_hostname(&self, params: &ProtocolParams) -> String {
        params.host_name()
    }

    /// Get connection message to show to client
    pub(in crate::ui::activities::filetransfer) fn get_connection_msg(
        params: &ProtocolParams,
    ) -> String {
        match params {
            ProtocolParams::Generic(params) => {
                info!(
                    "Client is not connected to remote; connecting to {}:{}",
                    params.address, params.port
                );
                format!("Connecting to {}:{}…", params.address, params.port)
            }
            ProtocolParams::AwsS3(params) => {
                info!(
                    "Client is not connected to remote; connecting to {}{} ({})",
                    redact_opt_url(&params.endpoint).unwrap_or_default(),
                    params.bucket_name,
                    params.region.as_deref().unwrap_or("custom")
                );
                format!("Connecting to {}…", params.bucket_name)
            }
            ProtocolParams::GoogleCloudStorage(params) => format!(
                "Connecting to GCS bucket '{bucket}' at {endpoint}…",
                bucket = params.bucket_name,
                endpoint = redact_url(&params.endpoint),
            ),
            ProtocolParams::Kube(params) => {
                let namespace = params.namespace.as_deref().unwrap_or("default");
                info!("Client is not connected to remote; connecting to namespace {namespace}",);
                format!("Connecting to Kube namespace {namespace}…",)
            }
            ProtocolParams::Smb(params) => {
                info!(
                    "Client is not connected to remote; connecting to {}:{}",
                    params.address, params.share
                );
                format!("Connecting to \\\\{}\\{}…", params.address, params.share)
            }
            ProtocolParams::WebDAV(params) => {
                let uri = redact_url(&params.uri);
                info!("Client is not connected to remote; connecting to {uri}");
                format!("Connecting to {uri}…")
            }
        }
    }
}

#[cfg(test)]
mod test {

    use super::*;
    use crate::filetransfer::params::{
        AwsS3Params, GoogleCloudStorageParams, WebDAVProtocolParams,
    };

    #[test]
    fn connection_msg_should_mask_url_credentials() {
        let webdav = ProtocolParams::WebDAV(WebDAVProtocolParams {
            uri: "https://user:uri-secret@dav.example.com/dav".to_string(),
            username: "user".to_string(),
            password: "dav-secret".to_string(),
        });
        let gcs = ProtocolParams::GoogleCloudStorage(
            GoogleCloudStorageParams::new("bucket").endpoint("http://u:gcs-secret@gcs.local"),
        );
        let s3 = ProtocolParams::AwsS3(
            AwsS3Params::new("bucket", None, None).endpoint(Some("http://k:s3-secret@minio")),
        );
        for params in [webdav, gcs, s3] {
            let msg = FileTransferActivity::get_connection_msg(&params);
            assert!(!msg.contains("secret"), "{msg}");
        }
        let webdav = ProtocolParams::WebDAV(WebDAVProtocolParams {
            uri: "https://user:uri-secret@dav.example.com/dav".to_string(),
            username: "user".to_string(),
            password: "dav-secret".to_string(),
        });
        assert_eq!(
            FileTransferActivity::get_connection_msg(&webdav),
            "Connecting to https://***@dav.example.com/dav…"
        );
    }
}
