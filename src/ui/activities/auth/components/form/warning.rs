use tui_realm_stdlib::components::Span;
use tuirealm::component::{AppComponent, Component};
use tuirealm::event::NoUserEvent;
use tuirealm::props::SpanStatic;

use super::*;

/// Shown above the form when FTP without TLS is selected.
pub const FTP_INSECURE_WARNING: &str =
    "Warning: FTP is not encrypted. Credentials and files are sent in clear text. Prefer FTPS.";
/// Shown above the form when the WebDAV URL uses `http://`.
pub const WEBDAV_INSECURE_WARNING: &str = "Warning: http:// is not encrypted. Credentials and files are sent in clear text. Prefer https://.";

/// One-line warning shown above the form for protocols that send credentials unencrypted.
#[derive(Component)]
pub struct InsecureProtocolWarning {
    component: Span,
}

impl InsecureProtocolWarning {
    pub fn new(text: &'static str, color: Color) -> Self {
        Self {
            component: Span::default()
                .foreground(color)
                .spans([SpanStatic::from(text)]),
        }
    }
}

impl AppComponent<Msg, NoUserEvent> for InsecureProtocolWarning {
    fn on(&mut self, _ev: &Event<NoUserEvent>) -> Option<Msg> {
        None
    }
}
