//! Records ceremonies in the format of `crates/tsfido-proto/tests/traces.rs`.
//!
//! That format has no lines for a denied popup, a cancel or a busy channel.
//! They become comments, and a trace that has them needs editing before it can
//! be replayed.

use std::io::Write;

use tsfido_agent::{Observer, Prompt};
use tsfido_proto::ceremony::{Action, Event};

pub fn recorder(mut output: impl Write + Send + 'static) -> Observer {
    Box::new(move |event, actions| {
        let text = lines(event, actions).concat();
        if let Err(error) = output.write_all(text.as_bytes()) {
            log::error!("trace: {error}");
        }
    })
}

fn lines(event: &Event, actions: &[Action]) -> Vec<String> {
    let answer = actions.iter().find_map(|action| match action {
        Action::Respond { cbor, .. } => Some(cbor),
        _ => None,
    });
    let mut lines = Vec::new();
    match event {
        Event::Request { cbor, .. } => {
            if actions.iter().any(|a| matches!(a, Action::Fail { .. })) {
                return vec![format!("# busy {}\n", hex(cbor))];
            }
            lines.push(format!("request {}\n", hex(cbor)));
            if let Some(status) = answer {
                lines.push(format!("refused {}\n", hex(status)));
            }
        }
        Event::KeyReply { reply, .. } => {
            if let Some(answer) = answer {
                lines.push(format!("reply {}\n", hex(reply)));
                if answer != reply {
                    lines.push(format!("filtered {}\n", hex(answer)));
                }
            }
        }
        Event::KeyStatus { .. } | Event::Approved { .. } => {}
        Event::Cancel { .. } => lines.push("# cancel\n".into()),
        Event::Disconnected { .. } => lines.push("# disconnected\n".into()),
        Event::Reset { .. } => lines.push("# reset\n".into()),
        Event::KeyChanged => lines.push("# key changed\n".into()),
        Event::Slept => lines.push("# slept\n".into()),
        Event::Denied { .. } | Event::KeyFailed { .. } => {
            if let Some(status) = answer {
                lines.push(format!("# failed {}\n", hex(status)));
            }
        }
    }
    for action in actions {
        match action {
            Action::Ask { prompt, .. } => lines.push(format!("popup {}\n", question(prompt))),
            Action::ShowTouch { .. } => lines.push("touch\n".into()),
            _ => {}
        }
    }
    lines
}

fn question(prompt: &Prompt) -> String {
    match prompt {
        Prompt::SignIn { site, .. } => format!("sign-in {site}"),
        Prompt::Register(site) => format!("register {site}"),
        Prompt::Probe(site) => format!("probe {site}"),
        Prompt::Select => "select".into(),
        Prompt::LegacyToken => "legacy-token".into(),
    }
}

fn hex(bytes: &[u8]) -> String {
    let digits: Vec<_> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    digits.concat()
}
