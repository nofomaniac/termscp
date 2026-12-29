//! ## Bookmark S3 Parameters
//!
//! Stores the bookmark-specific representation of AWS S3 connection settings.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::filetransfer::params::AwsS3Params;
use crate::filetransfer::params::redact::{redact_opt, redact_opt_url};

/// Connection parameters for Aws s3 protocol
///
/// `Debug` is implemented manually so that the secret access key never ends up in logs.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct S3Params {
    /// Bucket name to open.
    pub bucket: String,
    /// AWS region used for the bucket.
    pub region: Option<String>,
    /// Custom endpoint URL for S3-compatible services.
    pub endpoint: Option<String>,
    /// Shared credentials profile name.
    pub profile: Option<String>,
    /// Static access key identifier.
    pub access_key: Option<String>,
    /// Static secret access key.
    pub secret_access_key: Option<String>,
    /// NOTE: there are no session token and security token since they are always temporary
    /// Whether to force path-style bucket addressing.
    pub new_path_style: Option<bool>,
}

impl fmt::Debug for S3Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Params")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &redact_opt_url(&self.endpoint))
            .field("profile", &self.profile)
            .field("access_key", &self.access_key)
            .field("secret_access_key", &redact_opt(&self.secret_access_key))
            .field("new_path_style", &self.new_path_style)
            .finish()
    }
}

impl From<AwsS3Params> for S3Params {
    fn from(params: AwsS3Params) -> Self {
        S3Params {
            bucket: params.bucket_name,
            region: params.region,
            endpoint: params.endpoint,
            profile: params.profile,
            access_key: params.access_key,
            secret_access_key: params.secret_access_key,
            new_path_style: Some(params.new_path_style),
        }
    }
}

impl From<S3Params> for AwsS3Params {
    fn from(params: S3Params) -> Self {
        AwsS3Params::new(params.bucket, params.region, params.profile)
            .endpoint(params.endpoint)
            .access_key(params.access_key)
            .secret_access_key(params.secret_access_key)
            .new_path_style(params.new_path_style.unwrap_or(false))
    }
}

#[cfg(test)]
mod test {

    use super::*;

    #[test]
    fn debug_should_mask_secret_access_key() {
        let params = S3Params {
            bucket: String::from("my-bucket"),
            region: Some(String::from("eu-west-1")),
            endpoint: Some(String::from("http://minio.local:9000")),
            profile: Some(String::from("default")),
            access_key: Some(String::from("AKIAEXAMPLE")),
            secret_access_key: Some(String::from("s3-secret-value")),
            new_path_style: Some(true),
        };
        let dbg = format!("{params:?}");
        assert!(!dbg.contains("s3-secret-value"), "{dbg}");
        assert!(dbg.contains("secret_access_key: Some(\"***\")"), "{dbg}");
        assert!(dbg.contains("my-bucket"), "{dbg}");
        assert!(dbg.contains("minio.local:9000"), "{dbg}");
        assert!(dbg.contains("AKIAEXAMPLE"), "{dbg}");
    }
}
