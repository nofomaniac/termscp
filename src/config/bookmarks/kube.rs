//! ## Bookmark Kube Parameters
//!
//! Stores bookmark-specific Kubernetes connection settings.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::filetransfer::params::KubeProtocolParams;
use crate::filetransfer::params::redact::redact_opt_url;

/// Extra Connection parameters for Kube protocol
///
/// `Debug` is implemented manually so that credentials embedded in the
/// cluster URL never end up in logs.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct KubeParams {
    /// Optional default namespace.
    pub namespace: Option<String>,
    /// Optional cluster API URL.
    pub cluster_url: Option<String>,
    /// Optional Kubernetes username override.
    pub username: Option<String>,
    /// Optional client certificate path.
    pub client_cert: Option<String>,
    /// Optional client key path.
    pub client_key: Option<String>,
}

impl fmt::Debug for KubeParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeParams")
            .field("namespace", &self.namespace)
            .field("cluster_url", &redact_opt_url(&self.cluster_url))
            .field("username", &self.username)
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
            .finish()
    }
}

impl From<KubeParams> for KubeProtocolParams {
    fn from(value: KubeParams) -> Self {
        Self {
            namespace: value.namespace,
            cluster_url: value.cluster_url,
            username: value.username,
            client_cert: value.client_cert,
            client_key: value.client_key,
        }
    }
}

impl From<KubeProtocolParams> for KubeParams {
    fn from(value: KubeProtocolParams) -> Self {
        Self {
            namespace: value.namespace,
            cluster_url: value.cluster_url,
            username: value.username,
            client_cert: value.client_cert,
            client_key: value.client_key,
        }
    }
}
