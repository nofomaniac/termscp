//! ## Kubernetes Parameters
//!
//! Defines the runtime parameters used to construct Kubernetes-backed file
//! transfer clients.

use std::fmt;

use remotefs_kube::Config;

use super::redact::redact_opt_url;

/// Protocol params used by Kubernetes connections.
///
/// `Debug` is implemented manually so that credentials embedded in the
/// cluster URL never end up in logs. `client_cert` and `client_key` are file
/// paths, not key material, so they are printed as-is.
#[derive(Clone)]
pub struct KubeProtocolParams {
    /// Optional namespace for the default pod context.
    pub namespace: Option<String>,
    /// Optional Kubernetes API URL.
    pub cluster_url: Option<String>,
    /// Optional username override.
    pub username: Option<String>,
    /// Optional client certificate path.
    pub client_cert: Option<String>,
    /// Optional client key path.
    pub client_key: Option<String>,
}

impl fmt::Debug for KubeProtocolParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeProtocolParams")
            .field("namespace", &self.namespace)
            .field("cluster_url", &redact_opt_url(&self.cluster_url))
            .field("username", &self.username)
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
            .finish()
    }
}

impl KubeProtocolParams {
    /// Kubernetes connections do not use the shared password secret flow.
    pub fn set_default_secret(&mut self, _secret: String) {}

    /// Kubernetes params never require the generic password prompt.
    pub fn password_missing(&self) -> bool {
        false
    }

    /// Converts bookmark/runtime parameters into a `remotefs_kube` config.
    pub fn config(self) -> Option<Config> {
        if let Some(cluster_url) = self.cluster_url {
            let mut config = Config::new(cluster_url.parse().unwrap_or_default());
            config.auth_info.username = self.username;
            config.auth_info.client_certificate = self.client_cert;
            config.auth_info.client_key = self.client_key;
            if let Some(namespace) = self.namespace {
                config.default_namespace = namespace;
            }

            Some(config)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod test {

    use super::*;

    #[test]
    fn debug_should_mask_cluster_url_credentials() {
        let params = KubeProtocolParams {
            namespace: Some("my-namespace".to_string()),
            cluster_url: Some("https://admin:kube-secret@k8s.example.com:6443".to_string()),
            username: Some("admin".to_string()),
            client_cert: Some("/path/to/cert.pem".to_string()),
            client_key: Some("/path/to/key.pem".to_string()),
        };
        let dbg = format!("{params:?}");
        assert!(!dbg.contains("kube-secret"), "{dbg}");
        assert!(dbg.contains("https://***@k8s.example.com:6443"), "{dbg}");
        assert!(dbg.contains("my-namespace"), "{dbg}");
        assert!(dbg.contains("/path/to/key.pem"), "{dbg}");
    }
}
