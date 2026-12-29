//! `--demo`: made-up hosts and a script of popups, to judge the look without a
//! daemon and a key.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use async_channel::Sender;
use tsfido_agent::{CloseReason, HostState, Prompt, RpId};

use crate::shell::{Command, Event};

const PAUSE: Duration = Duration::from_secs(1);
const TOUCH: Duration = Duration::from_secs(3);
const POPUP_TIMEOUT: Duration = Duration::from_secs(30);

pub fn hosts() -> Vec<(&'static str, HostState)> {
    vec![
        ("dev", HostState::Attached),
        ("build.example.ts.net", HostState::Connecting),
        ("lab", HostState::Refused(CloseReason::NotAuthorised)),
        ("attic", HostState::Offline("timed out".into())),
    ]
}

pub fn prompts() -> Vec<Prompt> {
    let site = |domain| RpId::new(domain).expect("the demo has valid domains");
    vec![
        Prompt::SignIn {
            site: site("github.com"),
            secret: true,
        },
        Prompt::Register(site("login.example.com")),
        Prompt::Probe(site("accounts.example.org")),
        Prompt::Select,
        Prompt::LegacyToken,
        Prompt::SignIn {
            site: site(
                "accounts.google.com.a-very-long-label-that-tries-to-hide-the-end-of-the-name.evil.example",
            ),
            secret: false,
        },
    ]
}

fn send_hosts(events: &Sender<Event>, paused: bool) {
    for (host, state) in hosts() {
        let state = if paused { HostState::Paused } else { state };
        let _ = events.try_send(Event::Host {
            host: host.into(),
            state,
        });
    }
}

/// Starts the script, and returns what Pause and Resume do.
pub fn start(events: Sender<Event>) -> Box<dyn Fn(Command)> {
    send_hosts(&events, false);
    let script = events.clone();
    thread::spawn(move || play(&script));
    Box::new(move |command| send_hosts(&events, command == Command::Pause))
}

/// Shows each popup once.
fn play(events: &Sender<Event>) {
    for prompt in prompts() {
        thread::sleep(PAUSE);
        let host = "dev".to_owned();
        let (sender, answers) = mpsc::channel();
        let asked = events.try_send(Event::Ask {
            host: host.clone(),
            prompt: prompt.clone(),
            answer: Box::new(move |approve| {
                let _ = sender.send(approve);
            }),
        });
        if asked.is_err() {
            return;
        }
        let approved = answers.recv_timeout(POPUP_TIMEOUT).unwrap_or(false);
        // Like the real key: a probe and a PIN need no touch.
        if approved && !matches!(prompt, Prompt::Probe(_) | Prompt::LegacyToken) {
            let _ = events.try_send(Event::Touch { host, prompt });
            thread::sleep(TOUCH);
        }
        let _ = events.try_send(Event::Dismiss);
    }
}
