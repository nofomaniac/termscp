//! ## Redact
//!
//! Helpers used by manual `Debug` implementations to keep secrets (passwords,
//! access keys, tokens, credentials embedded in URLs) out of log files.

use std::borrow::Cow;

/// Placeholder printed in place of a secret value.
pub const REDACTED: &str = "***";

/// Masks an optional secret, preserving whether it was set.
///
/// `Some(secret)` is rendered as `Some("***")`, `None` stays `None`.
pub fn redact_opt<T>(secret: &Option<T>) -> Option<&'static str> {
    secret.as_ref().map(|_| REDACTED)
}

/// Masks a mandatory secret string, preserving whether it is empty.
pub fn redact_str(secret: &str) -> &'static str {
    if secret.is_empty() { "" } else { REDACTED }
}

/// Removes credentials from the userinfo part of an URL
/// (e.g. `https://user:pass@host/path` becomes `https://***@host/path`).
///
/// Strings without a userinfo part are returned unchanged.
pub fn redact_url(url: &str) -> Cow<'_, str> {
    let authority_start = url.find("://").map(|idx| idx + 3).unwrap_or(0);
    let rest = &url[authority_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => Cow::Owned(format!(
            "{}{REDACTED}{}",
            &url[..authority_start],
            &rest[at..]
        )),
        None => Cow::Borrowed(url),
    }
}

/// Masks credentials embedded in an optional URL.
pub fn redact_opt_url(url: &Option<String>) -> Option<Cow<'_, str>> {
    url.as_deref().map(redact_url)
}

#[cfg(test)]
mod test {

    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn should_redact_optional_secret() {
        assert_eq!(redact_opt(&Some("secret")), Some(REDACTED));
        assert_eq!(redact_opt::<String>(&None), None);
    }

    #[test]
    fn should_redact_string_secret() {
        assert_eq!(redact_str("secret"), REDACTED);
        assert_eq!(redact_str(""), "");
    }

    #[test]
    fn should_redact_url_credentials() {
        assert_eq!(
            redact_url("https://user:s3cr3t@example.com:8443/dav?x=1"),
            "https://***@example.com:8443/dav?x=1"
        );
        assert_eq!(
            redact_url("http://token@example.com"),
            "http://***@example.com"
        );
        assert_eq!(redact_url("user:pw@host"), "***@host");
        assert_eq!(
            redact_url("https://example.com/path@with-at"),
            "https://example.com/path@with-at"
        );
        assert_eq!(redact_url("https://example.com"), "https://example.com");
        assert_eq!(redact_url(""), "");
        assert_eq!(
            redact_opt_url(&Some("https://a:b@c".to_string())).as_deref(),
            Some("https://***@c")
        );
        assert_eq!(redact_opt_url(&None), None);
    }
}
