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
        Prompt::SignIn { site, .. } => (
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
        Prompt::Select => ("Select this key?".into(), format!("Asked by {host}.")),
        Prompt::LegacyToken => (
            "Unlock your key with its PIN?".into(),
            format!("{host} gets a PIN token valid for any site."),
        ),
    };
    Texts {
        title,
        detail: with_secret(host, prompt, detail),
    }
}

/// The popup that waits for the touch of the key.
pub fn touch(host: &str, prompt: &Prompt) -> Texts {
    let detail = match prompt {
        Prompt::SignIn { site, .. } => format!("To sign in to {site}, claimed by {host}."),
        Prompt::Register(site) => {
            format!("To register a passkey for {site}, claimed by {host}.")
        }
        Prompt::Probe(site) => format!("To use your key for {site}, claimed by {host}."),
        Prompt::Select => format!("To select this key for {host}."),
        Prompt::LegacyToken => format!("To unlock your key for {host}."),
    };
    Texts {
        title: "Touch your security key".into(),
        detail: with_secret(host, prompt, detail),
    }
}

fn with_secret(host: &str, prompt: &Prompt, detail: String) -> String {
    if let Prompt::SignIn { secret: true, .. } = prompt {
        format!("{detail} {host} may also get a secret that the key keeps for this site.")
    } else {
        detail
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
            Prompt::SignIn {
                site: site(),
                secret: false,
            },
            Prompt::Register(site()),
            Prompt::Probe(site()),
            Prompt::Select,
            Prompt::LegacyToken,
        ]
    }

    fn secret_sign_in() -> Prompt {
        Prompt::SignIn {
            site: RpId::new("login.example.com").unwrap(),
            secret: true,
        }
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
        assert_eq!(question("dev", &Prompt::Select).detail, "Asked by dev.");
        assert_eq!(
            question("dev", &Prompt::LegacyToken).detail,
            "dev gets a PIN token valid for any site."
        );
    }

    #[test]
    fn popups_name_the_host_and_say_that_the_site_is_a_claim() {
        for prompt in prompts().into_iter().chain([secret_sign_in()]) {
            let has_site = matches!(
                prompt,
                Prompt::SignIn { .. } | Prompt::Register(_) | Prompt::Probe(_)
            );
            assert_eq!(touch("dev", &prompt).title, "Touch your security key");
            for texts in [question("dev", &prompt), touch("dev", &prompt)] {
                let all = format!("{} {}", texts.title, texts.detail);
                assert!(all.contains("dev"), "{all}");
                assert_eq!(all.contains("login.example.com"), has_site, "{all}");
                assert_eq!(all.contains("claimed by dev"), has_site, "{all}");
            }
        }
    }

    #[test]
    fn both_popups_warn_when_the_host_may_get_a_secret() {
        let prompt = secret_sign_in();
        for texts in [question("dev", &prompt), touch("dev", &prompt)] {
            assert!(
                texts.detail.contains("dev may also get a secret"),
                "{texts:?}"
            );
        }
        for prompt in prompts() {
            for texts in [question("dev", &prompt), touch("dev", &prompt)] {
                assert!(!texts.detail.contains("secret"), "{texts:?}");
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
