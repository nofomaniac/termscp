use tuirealm::command::{Cmd, Direction};
use tuirealm::component::{AppComponent, Component};
use tuirealm::event::{Event, Key, KeyEvent, NoUserEvent};

use super::*;

/// FTPS option to accept invalid TLS certificates (insecure, disabled by default).
#[derive(Component)]
pub struct RadioFtpsAcceptInvalidCerts {
    component: Radio,
    form_tab: FormTab,
}

impl RadioFtpsAcceptInvalidCerts {
    pub fn new(accept_invalid_certs: bool, form_tab: FormTab, color: Color) -> Self {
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
                .choices(["No", "Yes (insecure)"])
                .rewind(true)
                .title(
                    Title::from("Accept invalid TLS certificates (DANGEROUS)")
                        .alignment(HorizontalAlignment::Left),
                )
                .value(usize::from(accept_invalid_certs)),
            form_tab,
        }
    }

    /// Convert the radio state to the option value
    pub fn opt_to_value(opt: usize) -> bool {
        opt == 1
    }

    fn msg(&self, msg: UiAuthFormMsg) -> Msg {
        match self.form_tab {
            FormTab::Remote => Msg::Ui(UiMsg::Remote(msg)),
            FormTab::HostBridge => Msg::Ui(UiMsg::HostBridge(msg)),
        }
    }
}

impl AppComponent<Msg, NoUserEvent> for RadioFtpsAcceptInvalidCerts {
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
            Event::Keyboard(KeyEvent {
                code: Key::Enter, ..
            }) => Some(Msg::Form(FormMsg::Connect)),
            Event::Keyboard(KeyEvent {
                code: Key::Down, ..
            }) => Some(self.msg(UiAuthFormMsg::FtpsAcceptInvalidCertsBlurDown)),
            Event::Keyboard(KeyEvent { code: Key::Up, .. }) => {
                Some(self.msg(UiAuthFormMsg::FtpsAcceptInvalidCertsBlurUp))
            }
            Event::Keyboard(KeyEvent { code: Key::Tab, .. }) => {
                Some(self.msg(UiAuthFormMsg::ParamsFormBlur))
            }
            Event::Keyboard(KeyEvent {
                code: Key::BackTab, ..
            }) => Some(self.msg(UiAuthFormMsg::ChangeFormTab)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {

    use pretty_assertions::assert_eq;
    use tuirealm::state::{State, StateValue};

    use super::*;

    #[test]
    fn should_default_to_reject_invalid_certificates() {
        let radio = RadioFtpsAcceptInvalidCerts::new(false, FormTab::Remote, Color::Reset);
        assert_eq!(radio.state(), State::Single(StateValue::Usize(0)));
        assert!(!RadioFtpsAcceptInvalidCerts::opt_to_value(0));
        let radio = RadioFtpsAcceptInvalidCerts::new(true, FormTab::Remote, Color::Reset);
        assert_eq!(radio.state(), State::Single(StateValue::Usize(1)));
        assert!(RadioFtpsAcceptInvalidCerts::opt_to_value(1));
    }
}
