//! ## Host key popup
//!
//! Asks the user whether to trust the host key of an unknown SSH server.

use tui_realm_stdlib::components::{Paragraph, Radio};
use tuirealm::command::{Cmd, CmdResult, Direction};
use tuirealm::component::{AppComponent, Component};
use tuirealm::event::{Event, Key, KeyEvent, KeyModifiers, NoUserEvent};
use tuirealm::props::{
    BorderType, Borders, Color, HorizontalAlignment, SpanStatic, Style, TextModifiers, Title,
};
use tuirealm::ratatui::text::Text;
use tuirealm::state::{State, StateValue};

use crate::system::known_hosts::UnknownHostKey;
use crate::ui::activities::filetransfer::{Msg, UiMsg};

/// Lines describing an unknown host key.
pub fn host_key_info_lines(unknown: &UnknownHostKey) -> Vec<String> {
    let mut lines = vec![
        format!(
            "The authenticity of {}host {} can't be established.",
            if unknown.jump_host { "jump " } else { "" },
            unknown.address()
        ),
        format!(
            "{} key fingerprint is {}",
            unknown.algorithm, unknown.fingerprint
        ),
    ];
    if !unknown.other_keys.is_empty() {
        lines.push(String::from(
            "WARNING: this host is already known with a different key type:",
        ));
        lines.extend(
            unknown
                .other_keys
                .iter()
                .map(|key| format!("  {} {} ({})", key.algorithm, key.fingerprint, key.location)),
        );
    }
    lines.push(String::from(
        "Verify the fingerprint with the server administrator before trusting it.",
    ));
    lines.push(format!(
        "If trusted, the key is saved to {}",
        unknown.file().display()
    ));
    lines
}

/// Information about the unknown host key.
#[derive(Component)]
pub struct HostKeyInfo {
    component: Paragraph,
}

impl HostKeyInfo {
    pub fn new(unknown: &UnknownHostKey, color: Color) -> Self {
        Self {
            component: Paragraph::default()
                .alignment_horizontal(HorizontalAlignment::Left)
                .borders(
                    Borders::default()
                        .color(color)
                        .modifiers(BorderType::Rounded),
                )
                .foreground(color)
                .title(Title::from("Unknown SSH host").alignment(HorizontalAlignment::Center))
                .text(Text::from_iter(
                    host_key_info_lines(unknown)
                        .into_iter()
                        .map(SpanStatic::from),
                ))
                .wrap_trim(true),
        }
    }
}

impl AppComponent<Msg, NoUserEvent> for HostKeyInfo {
    fn on(&mut self, _ev: &Event<NoUserEvent>) -> Option<Msg> {
        None
    }
}

/// Choice: trust the host key or abort the connection.
#[derive(Component)]
pub struct HostKeyPopup {
    component: Radio,
}

impl HostKeyPopup {
    pub fn new(color: Color) -> Self {
        Self {
            component: Radio::default()
                .highlight_style(
                    Style::default()
                        .fg(color)
                        .add_modifier(TextModifiers::REVERSED),
                )
                .borders(
                    Borders::default()
                        .color(color)
                        .modifiers(BorderType::Rounded),
                )
                // "Disconnect" is the default choice
                .choices(["Trust and connect", "Disconnect"])
                .value(1)
                .title(Title::from("Trust this host key?").alignment(HorizontalAlignment::Center)),
        }
    }
}

impl AppComponent<Msg, NoUserEvent> for HostKeyPopup {
    fn on(&mut self, ev: &Event<NoUserEvent>) -> Option<Msg> {
        match ev {
            Event::Keyboard(KeyEvent {
                code: Key::Left, ..
            }) => {
                self.perform(Cmd::Move(Direction::Left));
                Some(Msg::None)
            }
            Event::Keyboard(KeyEvent {
                code: Key::Right, ..
            }) => {
                self.perform(Cmd::Move(Direction::Right));
                Some(Msg::None)
            }
            Event::Keyboard(
                KeyEvent { code: Key::Esc, .. }
                | KeyEvent {
                    code: Key::Char('n'),
                    modifiers: KeyModifiers::NONE,
                },
            ) => Some(Msg::Ui(UiMsg::RejectHostKey)),
            Event::Keyboard(KeyEvent {
                code: Key::Enter, ..
            }) => {
                if matches!(
                    self.perform(Cmd::Submit),
                    CmdResult::Submit(State::Single(StateValue::Usize(0)))
                ) {
                    Some(Msg::Ui(UiMsg::TrustHostKey))
                } else {
                    Some(Msg::Ui(UiMsg::RejectHostKey))
                }
            }
            _ => None,
        }
    }
}
