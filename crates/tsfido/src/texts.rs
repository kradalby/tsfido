//! What the popup and the menu say.

use tsfido_agent::{HostState, Prompt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Texts {
    pub title: String,
    pub detail: String,
}

/// The popup that waits for a click. `host` is the configured name.
pub fn question(host: &str, prompt: &Prompt) -> Texts {
    let (title, detail) = match prompt {
        Prompt::SignIn(site) => (
            format!("Sign in to {site}?"),
            format!("The site is claimed by {host}."),
        ),
        Prompt::Register(site) => (
            format!("Register a passkey for {site}?"),
            format!("The site is claimed by {host}."),
        ),
        Prompt::Probe(site) => (
            format!("Use your key for {site}?"),
            format!("The site is claimed by {host}. This does not sign you in."),
        ),
        Prompt::Select => (
            "Select this key?".into(),
            format!("Asked by {host}, which names no site."),
        ),
        Prompt::LegacyToken => (
            "Unlock your key with its PIN?".into(),
            format!("Asked by {host}. The site is unknown."),
        ),
    };
    Texts { title, detail }
}

/// The popup that waits for the touch of the key.
pub fn touch(host: &str, prompt: &Prompt) -> Texts {
    let detail = match prompt {
        Prompt::SignIn(site) => format!("To sign in to {site}, claimed by {host}."),
        Prompt::Register(site) => {
            format!("To register a passkey for {site}, claimed by {host}.")
        }
        Prompt::Probe(site) => format!("To use your key for {site}, claimed by {host}."),
        Prompt::Select => format!("To select this key for {host}."),
        Prompt::LegacyToken => format!("To unlock your key for {host}."),
    };
    Texts {
        title: "Touch your YubiKey".into(),
        detail,
    }
}

/// A line of the menu, and the name of its SF Symbol.
pub fn host_line(host: &str, state: &HostState) -> (String, &'static str) {
    let (text, symbol) = match state {
        HostState::Connecting => ("Connecting".into(), "ellipsis.circle"),
        HostState::Attached => ("Attached".into(), "checkmark.circle"),
        HostState::Refused(reason) => (format!("Refused: {reason}"), "exclamationmark.triangle"),
        HostState::Offline(reason) => (format!("Offline: {reason}"), "bolt.horizontal.circle"),
        HostState::Paused => ("Paused".into(), "pause.circle"),
    };
    (format!("{host} \u{2014} {text}"), symbol)
}

#[cfg(test)]
mod tests {
    use tsfido_agent::{CloseReason, RpId};

    use super::*;

    fn prompts() -> [Prompt; 5] {
        let site = || RpId::new("login.example.com").unwrap();
        [
            Prompt::SignIn(site()),
            Prompt::Register(site()),
            Prompt::Probe(site()),
            Prompt::Select,
            Prompt::LegacyToken,
        ]
    }

    #[test]
    fn each_prompt_has_its_own_words() {
        let titles = prompts().map(|prompt| question("dev", &prompt).title);
        assert_eq!(
            titles,
            [
                "Sign in to login.example.com?",
                "Register a passkey for login.example.com?",
                "Use your key for login.example.com?",
                "Select this key?",
                "Unlock your key with its PIN?",
            ]
        );
    }

    #[test]
    fn popups_name_the_host_and_say_that_the_site_is_a_claim() {
        for prompt in prompts() {
            for texts in [question("dev", &prompt), touch("dev", &prompt)] {
                let all = format!("{} {}", texts.title, texts.detail);
                assert!(all.contains("dev"), "{all}");
                assert_eq!(
                    all.contains("login.example.com"),
                    all.contains("claimed by dev"),
                    "{all}"
                );
            }
        }
    }

    #[test]
    fn host_lines() {
        for (state, line) in [
            (HostState::Connecting, "dev — Connecting"),
            (HostState::Attached, "dev — Attached"),
            (
                HostState::Refused(CloseReason::Busy),
                "dev — Refused: busy with another node",
            ),
            (
                HostState::Offline("timed out".into()),
                "dev — Offline: timed out",
            ),
            (HostState::Paused, "dev — Paused"),
        ] {
            assert_eq!(host_line("dev", &state).0, line);
        }
    }
}
