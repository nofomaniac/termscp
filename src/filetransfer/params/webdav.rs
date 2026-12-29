//! ## WebDAV Parameters
//!
//! Defines the runtime connection parameters used to build WebDAV clients.

use std::fmt;

use super::redact::{redact_str, redact_url};

/// Protocol params used by WebDAV
///
/// `Debug` is implemented manually so that the password (and any credentials
/// embedded in the URI) never end up in logs.
#[derive(Clone)]
pub struct WebDAVProtocolParams {
    /// Base WebDAV endpoint URI.
    pub uri: String,
    /// Username used for authentication.
    pub username: String,
    /// Password used for authentication.
    pub password: String,
}

impl fmt::Debug for WebDAVProtocolParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDAVProtocolParams")
            .field("uri", &redact_url(&self.uri))
            .field("username", &self.username)
            .field("password", &redact_str(&self.password))
            .finish()
    }
}

impl WebDAVProtocolParams {
    /// Stores the shared secret as the active WebDAV password.
    pub fn set_default_secret(&mut self, secret: String) {
        self.password = secret;
    }

    /// Returns whether the WebDAV password is currently missing.
    pub fn password_missing(&self) -> bool {
        self.password.is_empty()
    }
}

#[cfg(test)]
mod test {

    use super::*;

    #[test]
    fn debug_should_mask_password_and_uri_credentials() {
        let params = WebDAVProtocolParams {
            uri: "https://omar:uri-secret@dav.example.com:8443/remote.php/dav".to_string(),
            username: "omar".to_string(),
            password: "dav-password-value".to_string(),
        };
        let dbg = format!("{params:?}");
        assert!(!dbg.contains("dav-password-value"), "{dbg}");
        assert!(!dbg.contains("uri-secret"), "{dbg}");
        assert!(dbg.contains("password: \"***\""), "{dbg}");
        assert!(
            dbg.contains("https://***@dav.example.com:8443/remote.php/dav"),
            "{dbg}"
        );
        assert!(dbg.contains("username: \"omar\""), "{dbg}");
    }

    #[test]
    fn debug_should_show_empty_password_as_empty() {
        let params = WebDAVProtocolParams {
            uri: "https://dav.example.com".to_string(),
            username: "omar".to_string(),
            password: String::new(),
        };
        let dbg = format!("{params:?}");
        assert!(dbg.contains("password: \"\""), "{dbg}");
        assert!(dbg.contains("https://dav.example.com"), "{dbg}");
    }
}
