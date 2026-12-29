//! Replays the traces in `tests/traces`: what a browser sends, what the person
//! sees and what the key replies.
//!
//! Each trace says where it comes from: recorded with `test-agent --trace`, or
//! written from the CTAP specification and the Chromium source. None is from
//! hardware yet. To add one, add a file. Its lines are:
//!
//! ```text
//! # comment
//! request <hex>     CTAP2 request of the browser
//! popup <question>  the request opens this popup, and the person approves
//! touch             the person is asked to touch the key
//! reply <hex>       reply of the key, which the browser must get unchanged
//! filtered <hex>    after `reply`: what the browser must get instead
//! refused <hex>     the request does not reach the key; status byte
//! ```
//!
//! A question is `sign-in <site>`, `register <site>`, `probe <site>`, `select`
//! or `legacy-token`.

use std::path::Path;
use std::time::{Duration, Instant};

use tsfido_proto::ceremony::{Action, Ceremony, Event, Origin, Prompt};

const FROM: Origin = Origin {
    connection: 1,
    channel: 1,
};

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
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

/// Runs the browser and the key of a trace, and returns the trace that this
/// gives. It equals the input when the ceremony did what the trace says.
fn replay(trace: &str) -> String {
    let mut ceremony = Ceremony::default();
    let mut now = Instant::now();
    let mut operation = None;
    let mut output = Vec::new();
    for (id, line) in (0..).zip(trace.lines()) {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let mut actions = match word {
            "request" => ceremony.handle(
                Event::Request {
                    from: FROM,
                    id,
                    cbor: unhex(rest),
                },
                now,
            ),
            "reply" => {
                let (operation, request_id) = operation.take().expect("the key has no request");
                let reply = unhex(rest);
                let actions = ceremony.handle(Event::KeyReply { operation, reply }, now);
                let answers: Vec<_> = actions
                    .iter()
                    .filter_map(|action| match action {
                        Action::Respond { to, id, .. } => Some((*to, *id)),
                        _ => None,
                    })
                    .collect();
                assert_eq!(answers, [(FROM, request_id)], "{line}");
                actions
            }
            _ => continue,
        };
        output.push(line.to_owned());
        if let Some(Action::Ask { popup, prompt, .. }) = actions
            .iter()
            .find(|action| matches!(action, Action::Ask { .. }))
        {
            output.push(format!("popup {}", question(prompt)));
            let popup = *popup;
            now += Duration::from_secs(2);
            actions = ceremony.handle(Event::Approved { popup }, now);
        }
        for action in actions {
            match action {
                Action::ShowTouch { .. } => output.push("touch".into()),
                Action::Send {
                    operation: token,
                    cbor,
                } => {
                    assert_eq!(cbor, unhex(rest), "the request was changed");
                    assert!(operation.replace((token, id)).is_none(), "missing reply");
                }
                Action::Respond { cbor, .. } if word == "request" => {
                    output.push(format!("refused {:02x}", cbor[0]));
                }
                Action::Respond { cbor, .. } if cbor != unhex(rest) => {
                    let hex: Vec<_> = cbor.iter().map(|byte| format!("{byte:02x}")).collect();
                    output.push(format!("filtered {}", hex.concat()));
                }
                Action::Fail { code, .. } => panic!("{line}: {code:?}"),
                _ => {}
            }
        }
    }
    assert!(operation.is_none(), "missing reply");
    output.join("\n")
}

#[test]
#[should_panic(expected = "missing reply")]
fn a_trace_cannot_end_with_an_open_request() {
    replay("request 04");
}

#[test]
fn traces_replay() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/traces");
    let mut count = 0;
    for entry in directory.read_dir().expect("tests/traces is missing") {
        let path = entry.unwrap().path();
        let trace = std::fs::read_to_string(&path).unwrap();
        let steps: Vec<_> = trace
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        assert_eq!(replay(&trace), steps.join("\n"), "{}", path.display());
        count += 1;
    }
    // The Nix build sees only files that its source filter lets through.
    assert_ne!(count, 0, "no traces in {}", directory.display());
}
