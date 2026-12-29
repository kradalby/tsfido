//! Sequences of requests as Chromium sends them, and everything that can cut
//! them short. The requests are written from the specification and the
//! Chromium source, see [`crate::fixtures`]. `tests/traces.rs` replays whole
//! traces from data files.

use proptest::prelude::*;

use super::*;
use crate::fixtures::{
    all, assertion_reply, dummy, empty_pin_registration, get_assertion, key_agreement,
    legacy_token, make_credential, map, pin_retries, pin_token, probe, request, with_extensions,
};

const SITE: &str = "example.com";
const APP_ID: &str = "https://example.com/u2f/trusted_facets";
const BROWSER: Origin = Origin {
    connection: 1,
    channel: 1,
};
/// A map with one entry, as good as any reply that is not looked at.
const DONE: [u8; 4] = [0, 0xa1, 1, 0];
/// The smallest `getInfo` reply: the version `FIDO_2_0`.
const DONE_INFO: [u8; 13] = *b"\0\xa1\x01\x81\x68FIDO_2_0";
const GET_NEXT: [u8; 1] = [ctap2::GET_NEXT_ASSERTION];
const SELECTION: [u8; 1] = [ctap2::SELECTION];

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn rp(domain: &str) -> RpId {
    RpId::new(domain).unwrap()
}

fn sign_in() -> Prompt {
    Prompt::SignIn {
        site: rp(SITE),
        secret: false,
    }
}

fn secret_prompt() -> Prompt {
    Prompt::SignIn {
        site: rp(SITE),
        secret: true,
    }
}

fn register() -> Prompt {
    Prompt::Register(rp(SITE))
}

/// Drives a ceremony and checks the actions of each step.
struct Run {
    ceremony: Ceremony,
    now: Instant,
    from: Origin,
    id: u32,
    popup: Token,
    operation: Token,
}

impl Run {
    fn new() -> Self {
        Run {
            ceremony: Ceremony::default(),
            now: Instant::now(),
            from: BROWSER,
            id: 0,
            popup: Token(0),
            operation: Token(0),
        }
    }

    fn handle(&mut self, event: Event) -> Vec<Action> {
        self.ceremony.handle(event, self.now)
    }

    fn request(&mut self, cbor: &[u8]) -> Vec<Action> {
        self.id += 1;
        self.handle(Event::Request {
            from: self.from,
            id: self.id,
            cbor: cbor.to_vec(),
        })
    }

    /// The request opens this popup and nothing goes to the key.
    fn asks(&mut self, cbor: &[u8], want: &Prompt) -> &mut Self {
        let mut actions = self.request(cbor);
        actions.retain(|action| *action != Action::CloseKey);
        match &actions[..] {
            [
                Action::Ask {
                    popup,
                    connection,
                    prompt,
                },
            ] => {
                assert_eq!((*connection, prompt), (self.from.connection, want));
                self.popup = *popup;
            }
            other => panic!("expected a popup, got {other:?}"),
        }
        self
    }

    /// The person approves, and the exact request goes to the key.
    fn approve(&mut self, cbor: &[u8], touch: bool) -> &mut Self {
        self.wait(POPUP_DWELL);
        let mut actions = self.handle(Event::Approved { popup: self.popup });
        actions.retain(|action| !matches!(action, Action::Status { .. }));
        match (&actions[..], touch) {
            ([Action::Dismiss, sent], false) | ([Action::ShowTouch { .. }, sent], true) => {
                self.sent(sent, cbor);
            }
            other => panic!("unexpected {other:?}"),
        }
        self
    }

    /// The request goes to the key without a popup.
    fn passes(&mut self, cbor: &[u8], touch: Option<&Prompt>) -> &mut Self {
        let mut actions = self.request(cbor);
        actions.retain(|action| *action != Action::CloseKey);
        match (&actions[..], touch) {
            ([sent], None) => self.sent(sent, cbor),
            ([Action::ShowTouch { prompt, .. }, sent], Some(want)) => {
                assert_eq!(prompt, want);
                self.sent(sent, cbor);
            }
            other => panic!("unexpected {other:?}"),
        }
        self
    }

    fn sent(&mut self, action: &Action, want: &[u8]) {
        match action {
            Action::Send { operation, cbor } => {
                assert_eq!(cbor, want, "the key must get the bytes that were shown");
                self.operation = *operation;
            }
            other => panic!("expected a request to the key, got {other:?}"),
        }
    }

    /// The key replies, and the browser gets exactly that.
    fn reply(&mut self, reply: &[u8]) -> &mut Self {
        let actions = self.handle(Event::KeyReply {
            operation: self.operation,
            reply: reply.to_vec(),
        });
        self.answered(&actions, reply);
        self
    }

    fn probe_reply(&mut self, count: i64) -> &mut Self {
        let reply = assertion_reply(count);
        let Value::Map(mut expected) = cbor::decode(&reply[1..]).unwrap() else {
            unreachable!();
        };
        expected.truncate(3);
        let mut auth_data = vec![0; 37];
        auth_data[32] = 0x08;
        expected[1] = (2.into(), auth_data.into());
        expected[2] = (3.into(), vec![0; 70].into());
        let actions = self.handle(Event::KeyReply {
            operation: self.operation,
            reply,
        });
        self.answered(&actions, &request(ctap2::OK, &Value::Map(expected)));
        self
    }

    fn answered(&self, actions: &[Action], want: &[u8]) {
        let answers: Vec<_> = actions
            .iter()
            .filter_map(|action| match action {
                Action::Respond { to, id, cbor } => Some((*to, *id, &cbor[..])),
                _ => None,
            })
            .collect();
        assert_eq!(answers, [(self.from, self.id, want)], "{actions:?}");
    }

    fn refuses(&mut self, cbor: &[u8], status: u8) -> &mut Self {
        let actions = self.request(cbor);
        self.answered(&actions, &[status]);
        assert!(!actions.iter().any(|a| matches!(
            a,
            Action::Send { .. } | Action::Ask { .. } | Action::ShowTouch { .. }
        )));
        self
    }

    fn busy(&mut self, cbor: &[u8]) -> &mut Self {
        let actions = self.request(cbor);
        let want = Action::Fail {
            to: self.from,
            id: self.id,
            code: HidError::ChannelBusy,
        };
        assert_eq!(actions, [want]);
        self
    }

    fn wait(&mut self, time: Duration) -> &mut Self {
        self.now += time;
        self
    }

    fn cancel(&mut self) -> Vec<Action> {
        let id = Some(self.id);
        self.handle(Event::Cancel {
            from: self.from,
            id,
        })
    }

    /// A sign-in up to and including the PIN token.
    fn with_sign_in_token(&mut self) -> &mut Self {
        let token = pin_token(SITE, 2);
        self.asks(&token, &sign_in())
            .approve(&token, false)
            .reply(&DONE)
    }

    fn with_accounts(&mut self, count: i64) -> &mut Self {
        self.with_sign_in_token()
            .passes(&get_assertion(SITE), Some(&sign_in()))
            .reply(&assertion_reply(count))
    }

    fn assert_idle(&self) {
        assert_eq!(self.ceremony.deadline(), None);
        assert!(!self.ceremony.key_open);
        assert!(self.ceremony.active.is_none());
    }
}

fn sign_in_with_secret() -> Vec<u8> {
    with_extensions(Operation::SignIn, map([("credBlob", true.into())]))
}

#[test]
fn refused_extensions_reach_neither_popup_nor_key() {
    for (operation, prompt, permission) in [
        (Operation::SignIn, sign_in(), 2),
        (Operation::Register, register(), 1),
    ] {
        for name in [
            "previewSign".into(),
            "largeBlob".into(),
            "largeBlobKey".into(),
            "hmac-secret-mc".into(),
            "prf".into(),
            "unknown".into(),
            1.into(),
        ] {
            let extensions = Value::Map(vec![("hmac-secret".into(), true.into()), (name, map([]))]);
            let cbor = with_extensions(operation, extensions);
            Run::new().refuses(&cbor, ctap2::ERR_OPERATION_DENIED);
            let token = pin_token(SITE, permission);
            Run::new()
                .asks(&token, &prompt)
                .approve(&token, false)
                .reply(&DONE)
                .refuses(&cbor, ctap2::ERR_OPERATION_DENIED);
        }
    }
}

#[test]
fn a_secret_is_shown_when_asked_and_again_at_the_touch() {
    let cbor = sign_in_with_secret();
    let mut run = Run::new();
    run.asks(&cbor, &secret_prompt()).wait(POPUP_DWELL);
    let actions = run.handle(Event::Approved { popup: run.popup });
    assert!(actions.contains(&Action::ShowTouch {
        connection: 1,
        prompt: secret_prompt(),
    }));
    Run::new()
        .with_sign_in_token()
        .asks(&cbor, &secret_prompt())
        .approve(&cbor, true);
}

#[test]
fn hmac_secret_warns_only_at_sign_in() {
    let registration = with_extensions(Operation::Register, map([("hmac-secret", true.into())]));
    let assertion = with_extensions(Operation::SignIn, map([("hmac-secret", map([]))]));
    let token = pin_token(SITE, 1);
    Run::new().asks(&registration, &register());
    Run::new()
        .asks(&token, &register())
        .approve(&token, false)
        .reply(&DONE)
        .passes(&registration, Some(&register()))
        .reply(&DONE)
        .with_sign_in_token()
        .asks(&assertion, &secret_prompt());
}

#[test]
fn sign_in_without_pin_shows_one_popup() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true)
        .reply(&assertion_reply(1))
        .assert_idle();
    // The approval is used up.
    run.asks(&get_assertion(SITE), &sign_in());
}

#[test]
fn sign_in_with_pin_shows_one_popup() {
    let mut run = Run::new();
    run.passes(&pin_retries(), None)
        .reply(&DONE)
        .passes(&key_agreement(), None)
        .reply(&DONE)
        .with_sign_in_token()
        .passes(&probe(SITE), None)
        .reply(&[ctap2::ERR_NO_CREDENTIALS])
        .passes(&probe(SITE), None)
        .probe_reply(1)
        .passes(&get_assertion(SITE), Some(&sign_in()))
        .reply(&assertion_reply(1))
        .assert_idle();
}

#[test]
fn a_probe_first_shows_a_neutral_popup_and_then_the_real_one() {
    let site = Prompt::Probe(rp(SITE));
    for (touch, prompt) in [
        (get_assertion(SITE), sign_in()),
        (make_credential(SITE), register()),
    ] {
        Run::new()
            .asks(&probe(SITE), &site)
            .approve(&probe(SITE), false)
            .reply(&[ctap2::ERR_NO_CREDENTIALS])
            .passes(&probe(SITE), None)
            .probe_reply(1)
            .asks(&touch, &prompt)
            .approve(&touch, true)
            .reply(&DONE)
            .assert_idle();
    }
}

#[test]
fn a_probe_for_an_unknown_credential_keeps_the_approval() {
    for error in [ctap2::ERR_NO_CREDENTIALS, ctap2::ERR_INVALID_CREDENTIAL] {
        Run::new()
            .with_sign_in_token()
            .passes(&probe(SITE), None)
            .reply(&[error])
            .passes(&get_assertion(SITE), Some(&sign_in()))
            .reply(&[error])
            // Only a probe may fail this way.
            .assert_idle();
    }
}

#[test]
fn chromium_checks_the_app_id_before_registration() {
    let mut run = Run::new();
    run.refuses(&probe(APP_ID), ctap2::ERR_NO_CREDENTIALS)
        .assert_idle();
    assert_eq!(run.ceremony.free, []);
    let token = pin_token(SITE, 3);
    run.asks(&token, &register())
        .approve(&token, false)
        .reply(&DONE)
        .passes(&make_credential(SITE), Some(&register()))
        .reply(&DONE)
        .assert_idle();
}

#[test]
fn an_app_id_probe_ends_a_live_approval() {
    Run::new()
        .with_sign_in_token()
        .refuses(&probe("https://example.com"), ctap2::ERR_NO_CREDENTIALS)
        .asks(&get_assertion(SITE), &sign_in());
}

#[test]
fn only_a_silent_probe_can_use_an_app_id() {
    let allowed = || (3.into(), Value::Array(vec![crate::fixtures::credential()]));
    let options = |value| (5.into(), value);
    let silent = || options(map([("up", false.into())]));
    for mut fields in [
        vec![allowed()],
        vec![allowed(), options(map([("up", true.into())]))],
        vec![
            allowed(),
            options(map([("up", false.into()), ("uv", true.into())])),
        ],
        vec![
            allowed(),
            options(map([("up", false.into()), ("other", false.into())])),
        ],
        vec![allowed(), silent(), (6.into(), vec![].into())],
        vec![allowed(), silent(), (4.into(), map([]))],
        vec![
            allowed(),
            silent(),
            (4.into(), map([("credBlob", true.into())])),
        ],
        vec![allowed(), silent(), (8.into(), true.into())],
        vec![silent()],
        vec![silent(), (3.into(), Value::Array(vec![]))],
    ] {
        fields.extend([(1.into(), APP_ID.into()), (2.into(), vec![0; 32].into())]);
        let cbor = request(ctap2::GET_ASSERTION, &Value::Map(fields));
        Run::new().refuses(&cbor, ctap2::ERR_OPERATION_DENIED);
    }
}

#[test]
fn an_app_id_probe_only_needs_the_https_prefix() {
    Run::new()
        .refuses(&probe("hTtPs://"), ctap2::ERR_NO_CREDENTIALS)
        .refuses(&probe("http://example.com"), ctap2::ERR_OPERATION_DENIED)
        .refuses(
            &probe("bad https://example.com"),
            ctap2::ERR_OPERATION_DENIED,
        )
        .asks(&probe(SITE), &Prompt::Probe(rp(SITE)));
}

#[test]
fn registration_covers_the_probes_of_its_exclude_list() {
    let token = pin_token(SITE, 3);
    Run::new()
        .asks(&token, &register())
        .approve(&token, false)
        .reply(&DONE)
        .passes(&probe(SITE), None)
        .reply(&[ctap2::ERR_NO_CREDENTIALS])
        .passes(&make_credential(SITE), Some(&register()))
        .reply(&DONE)
        .assert_idle();
}

#[test]
fn selection_alone_covers_one_touch_and_no_site() {
    for select in [SELECTION.to_vec(), dummy()] {
        Run::new()
            .asks(&select, &Prompt::Select)
            .approve(&select, true)
            .reply(&[0])
            .with_sign_in_token()
            .passes(&get_assertion(SITE), Some(&sign_in()))
            .reply(&assertion_reply(1))
            .asks(&select, &Prompt::Select);
    }
}

#[test]
fn selection_uses_the_touch_of_a_live_approval() {
    for select in [SELECTION.to_vec(), dummy()] {
        Run::new()
            .with_sign_in_token()
            .passes(&select, Some(&Prompt::Select))
            .reply(&[0])
            .asks(&get_assertion(SITE), &sign_in());
    }
    // The popup for a probe promised no touch.
    Run::new()
        .asks(&probe(SITE), &Prompt::Probe(rp(SITE)))
        .approve(&probe(SITE), false)
        .reply(&[ctap2::ERR_NO_CREDENTIALS])
        .asks(&dummy(), &Prompt::Select);
}

fn key_info(version: &str, options: Value) -> Vec<u8> {
    let entries = vec![
        (1.into(), Value::Array(vec![version.into()])),
        (4.into(), options),
    ];
    request(ctap2::OK, &Value::Map(entries))
}

#[test]
fn an_empty_pin_selects_only_a_key_known_to_support_it() {
    for (option, site) in [
        ("clientPin", "make.me.blink"),
        ("pinUvAuthToken", "localhost"),
    ] {
        let select = empty_pin_registration(site);
        let registration = Prompt::Register(rp(site));
        let info = key_info("FIDO_2_1", map([(option, true.into())]));
        Run::new().asks(&select, &registration);
        let mut run = Run::new();
        run.passes(&[ctap2::GET_INFO], None)
            .reply(&info)
            .asks(&select, &Prompt::Select)
            .approve(&select, true)
            .reply(&[0x31])
            .asks(&make_credential(site), &registration)
            .approve(&make_credential(site), true)
            .reply(&DONE);
        run.handle(Event::KeyChanged);
        run.asks(&select, &registration);

        Run::new()
            .passes(&[ctap2::GET_INFO], None)
            .reply(&info)
            .passes(&[ctap2::GET_INFO], None)
            .reply(&key_info(
                "FIDO_2_1",
                map([("pinUvAuthToken", false.into())]),
            ))
            .asks(&select, &registration);
    }
}

#[test]
fn an_unset_pin_still_allows_key_selection() {
    let select = empty_pin_registration("make.me.blink");
    let assertion = request(
        ctap2::GET_ASSERTION,
        &Value::Map(vec![
            (1.into(), SITE.into()),
            (5.into(), map([("up", false.into())])),
            (6.into(), vec![].into()),
        ]),
    );
    let mut run = Run::new();
    run.passes(&[ctap2::GET_INFO], None);
    let actions = run.handle(Event::KeyReply {
        operation: run.operation,
        reply: key_info("FIDO_2_0", map([("clientPin", false.into())])),
    });
    run.answered(&actions, &key_info("FIDO_2_0", map([])));
    run.asks(&select, &Prompt::Select)
        .approve(&select, true)
        .reply(&[0x35])
        .asks(&assertion, &sign_in());
}

#[test]
fn selection_never_checks_excluded_credentials() {
    let registration = |site: &str, list: Value| {
        request(
            ctap2::MAKE_CREDENTIAL,
            &Value::Map(vec![
                (2.into(), map([("id", site.into())])),
                (5.into(), list),
                (8.into(), vec![].into()),
            ]),
        )
    };
    let excluded = Value::Array(vec![crate::fixtures::credential()]);
    let named = registration(SITE, excluded.clone());
    let empty = registration(SITE, Value::Array(vec![]));
    Run::new()
        .passes(&[ctap2::GET_INFO], None)
        .reply(&key_info("FIDO_2_0", map([("clientPin", true.into())])))
        .asks(&named, &register())
        .approve(&named, true)
        .reply(&[0x19])
        .refuses(
            &registration(".dummy", excluded),
            ctap2::ERR_OPERATION_DENIED,
        )
        .asks(&empty, &Prompt::Select)
        .approve(&empty, true)
        .reply(&[0x31]);
}

#[test]
fn firefox_collects_a_touch_after_a_failed_probe() {
    Run::new()
        .passes(&[ctap2::GET_INFO], None)
        .reply(&key_info(
            "FIDO_2_1",
            map([("clientPin", true.into()), ("uv", true.into())]),
        ))
        .with_sign_in_token()
        .passes(&probe(SITE), None)
        .reply(&[ctap2::ERR_NO_CREDENTIALS])
        .passes(
            &empty_pin_registration("make.me.blink"),
            Some(&Prompt::Select),
        )
        .reply(&[0x31])
        .assert_idle();
}

#[test]
fn an_empty_pin_selection_cannot_return_a_credential() {
    let mut run = Run::new();
    let select = empty_pin_registration(SITE);
    run.passes(&[ctap2::GET_INFO], None)
        .reply(&key_info(
            "FIDO_2_1",
            map([("pinUvAuthToken", true.into())]),
        ))
        .asks(&SELECTION, &Prompt::Select)
        .approve(&SELECTION, true)
        .reply(&[ctap2::OK])
        .asks(&select, &Prompt::Select)
        .approve(&select, true);
    let actions = run.handle(Event::KeyReply {
        operation: run.operation,
        reply: DONE.to_vec(),
    });
    run.answered(&actions, &[ctap2::ERR_OTHER]);
    run.assert_idle();
}

#[test]
fn selection_never_verifies_the_person() {
    // As Chromium sends it to a key without a PIN.
    let bare = request(
        ctap2::MAKE_CREDENTIAL,
        &Value::Map(vec![(2.into(), map([("id", ".dummy".into())]))]),
    );
    let info = |uv: bool| key_info("FIDO_2_1", map([("uv", uv.into())]));
    let mut run = Run::new();
    // Nothing is known about the key.
    run.refuses(&bare, ctap2::ERR_OPERATION_DENIED)
        .passes(&[ctap2::GET_INFO], None)
        .reply(&info(false))
        .asks(&bare, &Prompt::Select)
        .approve(&bare, true)
        .reply(&DONE);
    // Another key.
    run.handle(Event::KeyChanged);
    run.refuses(&bare, ctap2::ERR_OPERATION_DENIED)
        .passes(&[ctap2::GET_INFO], None)
        .reply(&info(true))
        .refuses(&bare, ctap2::ERR_OPERATION_DENIED)
        .asks(&SELECTION, &Prompt::Select);
}

#[test]
fn a_probe_refuses_an_unreadable_success() {
    let short = request(
        ctap2::OK,
        &Value::Map(vec![
            (2.into(), vec![0; 36].into()),
            (3.into(), vec![7; 70].into()),
        ]),
    );
    for reply in [
        vec![0],
        vec![0, 0x80],
        DONE.to_vec(),
        vec![0, 0xa1, 3, 1],
        short,
    ] {
        let mut run = Run::new();
        run.with_sign_in_token().passes(&probe(SITE), None);
        let actions = run.handle(Event::KeyReply {
            operation: run.operation,
            reply,
        });
        run.answered(&actions, &[ctap2::ERR_OTHER]);
        run.asks(&get_assertion(SITE), &sign_in());
    }
}

#[test]
fn approved_replies_keep_attestation_and_unknown_fields() {
    let attestation = map([("x5c", Value::Array(vec![vec![7; 32].into()]))]);
    let reply = request(
        ctap2::OK,
        &Value::Map(vec![
            (1.into(), "packed".into()),
            (2.into(), vec![0; 37].into()),
            (3.into(), attestation),
            (0x40.into(), true.into()),
        ]),
    );
    Run::new()
        .asks(&make_credential(SITE), &register())
        .approve(&make_credential(SITE), true)
        .reply(&reply)
        .asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true)
        .reply(&assertion_reply(3));
}

#[test]
fn a_probe_leaves_no_accounts() {
    Run::new()
        .with_sign_in_token()
        .passes(&probe(SITE), None)
        .probe_reply(3)
        .refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
}

#[test]
fn a_legacy_token_covers_nothing_else() {
    let token = legacy_token();
    let mut run = Run::new();
    run.asks(&token, &Prompt::LegacyToken)
        .approve(&token, false)
        .reply(&DONE)
        .asks(&get_assertion(SITE), &sign_in());
    // The token can expire while this popup waits. The browser gets the error
    // and needs approvals for a new token and a new touch.
    run.wait(secs(28))
        .approve(&get_assertion(SITE), true)
        .reply(&[0x33])
        .asks(&token, &Prompt::LegacyToken);

    // Not even under an approval that has a token left.
    Run::new()
        .asks(&probe(SITE), &Prompt::Probe(rp(SITE)))
        .approve(&probe(SITE), false)
        .probe_reply(1)
        .asks(&token, &Prompt::LegacyToken);
}

#[test]
fn a_site_token_can_expire_during_the_second_popup() {
    // The token is only for sign-in, so the registration asks again.
    Run::new()
        .with_sign_in_token()
        .asks(&make_credential(SITE), &register())
        .wait(secs(28))
        .approve(&make_credential(SITE), true)
        .reply(&[0x33])
        .assert_idle();
}

#[test]
fn an_approval_covers_one_token() {
    let token = pin_token(SITE, 2);
    // A wrong PIN.
    Run::new()
        .asks(&token, &sign_in())
        .approve(&token, false)
        .reply(&[0x31])
        .passes(&pin_retries(), None)
        .reply(&DONE)
        .asks(&token, &sign_in());
    // A second token after a good one.
    Run::new().with_sign_in_token().asks(&token, &sign_in());
}

#[test]
fn a_secret_approval_also_covers_a_plain_touch() {
    let approval = Approval {
        from: BROWSER,
        prompt: secret_prompt(),
        token_used: true,
        granted: Instant::now(),
    };
    assert!(approval.covers(&Request::SignIn {
        rp_id: rp(SITE),
        secret: false
    }));
}

#[test]
fn a_fingerprint_token_needs_a_touch_and_leaves_the_other() {
    let parameters = Value::Map(vec![
        (1.into(), 2.into()),
        (2.into(), 6.into()),
        (9.into(), 2.into()),
        (10.into(), SITE.into()),
    ]);
    let token = request(ctap2::CLIENT_PIN, &parameters);
    Run::new()
        .asks(&token, &sign_in())
        .approve(&token, true)
        .reply(&DONE)
        .passes(&get_assertion(SITE), Some(&sign_in()))
        .reply(&assertion_reply(1))
        .assert_idle();

    // The fingerprint alone cannot approve a secret.
    let mut run = Run::new();
    run.asks(&token, &sign_in())
        .approve(&token, true)
        .reply(&DONE)
        .asks(&sign_in_with_secret(), &secret_prompt());
    let actions = run.handle(Event::Denied { popup: run.popup });
    run.answered(&actions, &[ctap2::ERR_OPERATION_DENIED]);
    run.assert_idle();
}

#[test]
fn an_approval_never_covers_another_site_or_operation() {
    let other = "evil.example";
    let cases = [
        (probe(other), Prompt::Probe(rp(other))),
        (
            get_assertion(other),
            Prompt::SignIn {
                site: rp(other),
                secret: false,
            },
        ),
        (make_credential(other), Prompt::Register(rp(other))),
        (
            pin_token(other, 2),
            Prompt::SignIn {
                site: rp(other),
                secret: false,
            },
        ),
        (make_credential(SITE), register()),
        (pin_token(SITE, 3), register()),
        (legacy_token(), Prompt::LegacyToken),
    ];
    for (request, prompt) in cases {
        let mut run = Run::new();
        run.with_sign_in_token().asks(&request, &prompt);
        // The first approval has ended, also when the popup is denied.
        run.handle(Event::Denied { popup: run.popup });
        run.wait(POPUP_REST).asks(&get_assertion(SITE), &sign_in());
    }
    let token = pin_token(SITE, 3);
    Run::new()
        .asks(&token, &register())
        .approve(&token, false)
        .reply(&DONE)
        .asks(&get_assertion(SITE), &sign_in());
}

#[test]
fn denial_at_each_stage() {
    let requests = [
        probe(SITE),
        get_assertion(SITE),
        make_credential(SITE),
        pin_token(SITE, 2),
        legacy_token(),
        dummy(),
        SELECTION.to_vec(),
    ];
    for request in requests {
        let mut run = Run::new();
        let actions = run.request(&request);
        let [Action::Ask { popup, .. }] = actions[..] else {
            panic!("no popup");
        };
        let actions = run.handle(Event::Denied { popup });
        assert_eq!(actions[0], Action::Dismiss);
        run.answered(&actions, &[ctap2::ERR_OPERATION_DENIED]);
        run.assert_idle();
        assert_eq!(run.handle(Event::Approved { popup }), [], "late click");
        // The next request asks again.
        assert_eq!(run.request(&request), []);
        run.wait(POPUP_REST);
        assert!(matches!(
            run.ceremony.tick(run.now)[..],
            [Action::Ask { .. }, Action::Status { .. }]
        ));
    }
}

#[test]
fn a_popup_times_out() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    let start = run.now;
    for second in 1..30 {
        run.now = start + secs(second);
        assert_eq!(run.ceremony.deadline(), Some(run.now));
        let status = Action::Status {
            to: BROWSER,
            id: run.id,
            status: KeyStatus::Processing,
        };
        assert_eq!(run.ceremony.tick(run.now), [status]);
    }
    run.now = start + secs(30);
    let popup = run.popup;
    // The click comes before the timer, but after the deadline.
    let actions = run.handle(Event::Approved { popup });
    assert_eq!(actions[0], Action::Dismiss);
    run.answered(&actions, &[ctap2::ERR_USER_ACTION_TIMEOUT]);
    run.assert_idle();
}

#[test]
fn a_popup_cannot_be_approved_at_once() {
    // The host replaces a popup just before the click.
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    run.wait(secs(5)).cancel();
    let other = Prompt::SignIn {
        site: rp("bank.example"),
        secret: false,
    };
    run.from.connection = 2;
    assert_eq!(run.request(&get_assertion("bank.example")), []);
    let old = run.popup;
    run.wait(Duration::from_millis(999));
    assert_eq!(run.handle(Event::Approved { popup: old }), []);
    run.wait(Duration::from_millis(1));
    let actions = run.ceremony.tick(run.now);
    let [
        Action::Ask {
            popup,
            connection: 2,
            prompt,
        },
        Action::Status {
            to,
            id,
            status: KeyStatus::Processing,
        },
    ] = &actions[..]
    else {
        panic!("{actions:?}");
    };
    assert_eq!((*to, *id, prompt), (run.from, run.id, &other));
    run.popup = *popup;
    run.wait(Duration::from_millis(999));
    let popup = run.popup;
    let actions = run.handle(Event::Approved { popup });
    assert_eq!(actions[0], Action::Dismiss);
    run.answered(&actions, &[ctap2::ERR_OPERATION_DENIED]);
    run.assert_idle();

    run.wait(POPUP_REST)
        .asks(&get_assertion("bank.example"), &other)
        .approve(&get_assertion("bank.example"), true);
}

#[test]
fn an_old_click_cannot_answer_a_new_popup() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    let popup = run.popup;
    run.cancel();

    let next = get_assertion("bank.example");
    let prompt = Prompt::SignIn {
        site: rp("bank.example"),
        secret: false,
    };
    run.wait(POPUP_REST).asks(&next, &prompt).wait(POPUP_DWELL);
    // Send the status due during the wait before checking for no actions.
    run.ceremony.tick(run.now);
    assert_eq!(run.handle(Event::Approved { popup }), []);
    assert_eq!(run.handle(Event::Denied { popup }), []);
    run.approve(&next, true)
        .reply(&assertion_reply(1))
        .assert_idle();
}

#[test]
fn a_held_popup_gets_its_whole_time() {
    let mut run = Run::new();
    run.asks(&SELECTION, &Prompt::Select).wait(POPUP_TIMEOUT);
    assert!(run.ceremony.tick(run.now).contains(&Action::Dismiss));
    run.wait(POPUP_REST / 2);
    assert_eq!(run.request(&SELECTION), []);
    let opens = run.now + POPUP_REST / 2;
    assert_eq!(run.ceremony.deadline(), Some(opens));
    run.now = opens;
    let [Action::Ask { popup, .. }] = run.ceremony.tick(run.now)[..] else {
        panic!("no popup");
    };
    run.popup = popup;
    run.wait(
        POPUP_TIMEOUT
            .checked_sub(POPUP_DWELL + Duration::from_millis(1))
            .unwrap(),
    )
    .approve(&SELECTION, true);
}

#[test]
fn a_held_request_can_end_without_opening_a_popup() {
    for (event, status) in [
        (
            Event::Cancel {
                from: BROWSER,
                id: None,
            },
            Some(ctap2::ERR_KEEPALIVE_CANCEL),
        ),
        (Event::Reset { connection: 1 }, None),
        (Event::Disconnected { connection: 1 }, None),
        (Event::Slept, Some(ctap2::ERR_USER_ACTION_TIMEOUT)),
        (Event::KeyChanged, Some(ctap2::ERR_OTHER)),
    ] {
        let mut run = Run::new();
        run.asks(&SELECTION, &Prompt::Select);
        assert!(run.handle(event.clone()).contains(&Action::Dismiss));
        assert_eq!(run.request(&SELECTION), []);
        let actions = run.handle(event);
        if let Some(status) = status {
            run.answered(&actions, &[status]);
            assert_eq!(actions.len(), 1);
        } else {
            assert_eq!(actions, []);
        }
        run.assert_idle();
        run.wait(POPUP_REST).asks(&SELECTION, &Prompt::Select);
    }
}

#[test]
fn sleep_ends_an_approval() {
    let mut run = Run::new();
    run.with_sign_in_token();
    assert_eq!(run.handle(Event::Slept), []);
    run.asks(&get_assertion(SITE), &sign_in());

    let mut run = Run::new();
    run.with_accounts(3);
    assert_eq!(run.handle(Event::Slept), [Action::CloseKey]);
    run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
}

#[test]
fn sleep_ends_a_popup() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in()).wait(POPUP_DWELL);
    let actions = run.handle(Event::Slept);
    assert!(actions.contains(&Action::Dismiss));
    run.answered(&actions, &[ctap2::ERR_USER_ACTION_TIMEOUT]);
    run.assert_idle();
    let popup = run.popup;
    assert_eq!(run.handle(Event::Approved { popup }), [], "after the wake");
}

#[test]
fn sleep_ends_what_the_key_works_on() {
    // A touch, a probe under an approval, and one of several accounts. The
    // reply would leave accounts for the next request.
    let starts: [fn(&mut Run); 3] = [
        |run| {
            run.asks(&get_assertion(SITE), &sign_in())
                .approve(&get_assertion(SITE), true);
        },
        |run| {
            run.with_sign_in_token().passes(&probe(SITE), None);
        },
        |run| {
            run.with_accounts(3).passes(&GET_NEXT, None);
        },
    ];
    for (index, start) in starts.iter().enumerate() {
        let mut run = Run::new();
        start(&mut run);
        let operation = run.operation;
        let actions = run.handle(Event::Slept);
        run.answered(&actions, &[ctap2::ERR_USER_ACTION_TIMEOUT]);
        assert!(actions.contains(&Action::CancelKey { operation }));
        // The system tells of the sleep and of the wake.
        assert_eq!(run.handle(Event::Slept), []);
        let reply = assertion_reply(3);
        let actions = run.handle(Event::KeyReply { operation, reply });
        assert_eq!(actions, [Action::CloseKey], "{index}");
        run.assert_idle();
        run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED)
            .asks(&get_assertion(SITE), &sign_in());
    }
}

#[test]
fn requests_without_a_popup_have_a_limit() {
    let mut run = Run::new();
    for _ in 0..FREE_REQUESTS / 2 {
        run.passes(&pin_retries(), None)
            .reply(&DONE)
            .passes(&key_agreement(), None)
            .reply(&DONE);
    }
    run.refuses(&[ctap2::GET_INFO], ctap2::ERR_OPERATION_DENIED)
        .assert_idle();
    // What the person approves is not limited.
    run.with_sign_in_token();
    run.wait(FREE_PERIOD).passes(&[ctap2::GET_INFO], None);
}

#[test]
fn an_approval_does_not_lift_the_limit() {
    let used_up = || {
        let mut run = Run::new();
        run.with_sign_in_token();
        for _ in 0..FREE_REQUESTS {
            run.passes(&probe(SITE), None)
                .reply(&[ctap2::ERR_NO_CREDENTIALS]);
        }
        run
    };
    // The refusal ends the approval, as any other refusal does.
    for request in [probe(SITE), pin_retries()] {
        used_up()
            .refuses(&request, ctap2::ERR_OPERATION_DENIED)
            .asks(&get_assertion(SITE), &sign_in());
    }
    // The touch that was approved is not limited, nor are its accounts.
    let mut run = used_up();
    run.passes(&get_assertion(SITE), Some(&sign_in()))
        .reply(&assertion_reply(3))
        .passes(&GET_NEXT, None)
        .reply(&assertion_reply(1))
        .refuses(&[ctap2::GET_INFO], ctap2::ERR_OPERATION_DENIED)
        .assert_idle();
    run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
}

#[test]
fn the_limit_holds_for_any_period() {
    let mut run = Run::new();
    let info = [ctap2::GET_INFO];
    let burst = |run: &mut Run| {
        for _ in 0..FREE_REQUESTS / 2 {
            run.passes(&info, None).reply(&DONE_INFO);
        }
    };
    burst(&mut run);
    run.wait(secs(59));
    burst(&mut run);
    // The first half is forgotten, the second is not. Refused requests do not
    // count.
    run.refuses(&info, ctap2::ERR_OPERATION_DENIED)
        .wait(secs(1));
    burst(&mut run);
    run.refuses(&info, ctap2::ERR_OPERATION_DENIED);
}

#[test]
fn an_approval_expires() {
    let mut run = Run::new();
    run.with_sign_in_token();
    assert_eq!(run.ceremony.deadline(), None, "no timer for the approval");
    run.wait(secs(59))
        .passes(&probe(SITE), None)
        .probe_reply(1)
        .wait(secs(1))
        .asks(&get_assertion(SITE), &sign_in());
    // It also frees the key for other channels.
    let mut run = Run::new();
    run.with_sign_in_token();
    run.from.channel = 2;
    run.wait(secs(59)).busy(&[ctap2::GET_INFO]);
    run.wait(secs(1)).passes(&[ctap2::GET_INFO], None);
}

#[test]
fn status_follows_the_key() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true);
    let event = Event::KeyStatus {
        operation: run.operation,
        status: KeyStatus::UserPresenceNeeded,
    };
    let status = Action::Status {
        to: BROWSER,
        id: run.id,
        status: KeyStatus::UserPresenceNeeded,
    };
    assert_eq!(run.handle(event.clone()), std::slice::from_ref(&status));
    assert_eq!(run.handle(event), [], "no change");
    run.wait(secs(1));
    assert_eq!(run.ceremony.tick(run.now), [status]);
}

#[test]
fn other_channels_and_hosts_are_busy() {
    let others = [
        Origin {
            connection: 1,
            channel: 2,
        },
        Origin {
            connection: 2,
            channel: 1,
        },
    ];
    for other in others {
        let mut run = Run::new();
        let turn = |run: &mut Run| {
            run.from = other;
            for request in all() {
                run.busy(&request);
            }
            run.busy(&GET_NEXT).busy(&probe(APP_ID));
            run.from = BROWSER;
        };
        // During the popup, the operation, the approval and the accounts.
        run.asks(&pin_token(SITE, 2), &sign_in());
        let id = run.id;
        turn(&mut run);
        run.approve(&pin_token(SITE, 2), false);
        turn(&mut run);
        run.id = id;
        run.reply(&DONE);
        turn(&mut run);
        run.passes(&get_assertion(SITE), Some(&sign_in()))
            .reply(&assertion_reply(2));
        turn(&mut run);
        run.passes(&GET_NEXT, None).reply(&assertion_reply(1));
        // Then it is free.
        run.from = other;
        run.asks(&get_assertion(SITE), &sign_in());
    }
}

#[test]
fn a_second_request_on_the_same_channel_is_busy() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    let id = run.id;
    run.busy(&probe(SITE));
    run.id = id;
    run.approve(&get_assertion(SITE), true)
        .reply(&assertion_reply(1));
}

#[test]
fn cancel_during_the_popup() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    let actions = run.cancel();
    assert_eq!(actions[0], Action::Dismiss);
    run.answered(&actions, &[ctap2::ERR_KEEPALIVE_CANCEL]);
    run.assert_idle();
}

#[test]
fn cancel_during_the_touch() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true);
    let operation = run.operation;
    assert_eq!(
        run.cancel(),
        [Action::Dismiss, Action::CancelKey { operation }]
    );
    assert_eq!(run.cancel(), [], "second cancel");
    let actions = run.handle(Event::KeyReply {
        operation,
        reply: vec![ctap2::ERR_OTHER],
    });
    run.answered(&actions, &[ctap2::ERR_KEEPALIVE_CANCEL]);
    assert_eq!(actions.last(), Some(&Action::CloseKey));
    run.assert_idle();

    // A key that does not react is closed by the driver.
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true);
    run.cancel();
    let operation = run.operation;
    let actions = run.handle(Event::KeyFailed { operation });
    run.answered(&actions, &[ctap2::ERR_KEEPALIVE_CANCEL]);
}

#[test]
fn cancel_ends_the_approval() {
    // While its token request runs, although that succeeds.
    let token = pin_token(SITE, 2);
    let mut run = Run::new();
    run.asks(&token, &sign_in()).approve(&token, false);
    run.cancel();
    let actions = run.handle(Event::KeyReply {
        operation: run.operation,
        reply: DONE.to_vec(),
    });
    run.answered(&actions, &[ctap2::ERR_KEEPALIVE_CANCEL]);
    run.asks(&get_assertion(SITE), &sign_in());

    // Between two requests, by a resync or a late cancel.
    for id in [None, Some(1)] {
        let mut run = Run::new();
        run.with_sign_in_token();
        let other = Origin {
            channel: 2,
            ..BROWSER
        };
        run.handle(Event::Cancel {
            from: other,
            id: None,
        });
        run.passes(&probe(SITE), None).probe_reply(1);
        assert_eq!(run.handle(Event::Cancel { from: BROWSER, id }), []);
        run.asks(&get_assertion(SITE), &sign_in());
    }
}

#[test]
fn accounts_are_read_with_get_next_assertion() {
    let mut run = Run::new();
    run.with_accounts(3);
    assert!(run.ceremony.key_open);
    run.wait(secs(29))
        .passes(&GET_NEXT, None)
        .reply(&assertion_reply(1))
        .wait(secs(29))
        .passes(&GET_NEXT, None)
        .reply(&assertion_reply(1))
        .assert_idle();
    run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
}

#[test]
fn further_accounts_must_have_the_first_site_hash() {
    let assertion = |data: Vec<u8>| request(ctap2::OK, &Value::Map(vec![(2.into(), data.into())]));
    let mut same = vec![0; 37];
    same[32] = 1;
    let mut other = same.clone();
    other[31] = 1;
    for reply in [
        assertion(other),
        assertion(vec![0; 36]),
        DONE.to_vec(),
        vec![0, 0xff],
    ] {
        let mut run = Run::new();
        run.with_accounts(4)
            .passes(&GET_NEXT, None)
            .reply(&assertion(same.clone()))
            .passes(&GET_NEXT, None);
        let actions = run.handle(Event::KeyReply {
            operation: run.operation,
            reply,
        });
        run.answered(&actions, &[ctap2::ERR_NOT_ALLOWED]);
        assert!(actions.contains(&Action::CloseKey));
        run.assert_idle();
        run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
    }
}

#[test]
fn an_unreadable_first_site_hash_leaves_no_accounts() {
    for data in [None, Some(1.into()), Some(vec![0; 36].into())] {
        let mut fields = Vec::new();
        fields.extend(data.map(|data| (2.into(), data)));
        fields.push((5.into(), 2.into()));
        let mut run = Run::new();
        run.with_sign_in_token()
            .passes(&get_assertion(SITE), Some(&sign_in()))
            .reply(&request(ctap2::OK, &Value::Map(fields)))
            .assert_idle();
        run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
    }
}

#[test]
fn accounts_expire_after_a_pause() {
    let mut run = Run::new();
    run.with_accounts(3).wait(secs(30));
    assert_eq!(run.ceremony.deadline(), Some(run.now));
    assert_eq!(run.ceremony.tick(run.now), [Action::CloseKey]);
    run.assert_idle();
    run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);

    // Also when the request is faster than the timer.
    let mut run = Run::new();
    run.with_accounts(3)
        .wait(secs(30))
        .refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED)
        .assert_idle();
}

#[test]
fn accounts_end_with_any_other_event() {
    let end: [fn(&mut Run); 6] = [
        |run| {
            run.refuses(&probe(APP_ID), ctap2::ERR_NO_CREDENTIALS);
        },
        |run| {
            run.passes(&[ctap2::GET_INFO], None)
                .reply(&[ctap2::ERR_OTHER]);
        },
        |run| {
            run.passes(&GET_NEXT, None).reply(&[ctap2::ERR_NOT_ALLOWED]);
        },
        |run| {
            run.refuses(&[0x07], ctap2::ERR_OPERATION_DENIED);
        },
        |run| {
            run.handle(Event::Cancel {
                from: BROWSER,
                id: None,
            });
        },
        |run| {
            run.handle(Event::KeyChanged);
        },
    ];
    for (index, end) in end.iter().enumerate() {
        let mut run = Run::new();
        run.with_accounts(3);
        end(&mut run);
        assert!(!run.ceremony.key_open, "case {index}");
        run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
    }
}

#[test]
fn get_next_assertion_needs_more_accounts() {
    Run::new().refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
    let mut run = Run::new();
    run.with_accounts(1).assert_idle();
    run.refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED);
    // It is an intervening command, so it ends the approval.
    Run::new()
        .with_sign_in_token()
        .refuses(&GET_NEXT, ctap2::ERR_NOT_ALLOWED)
        .asks(&get_assertion(SITE), &sign_in());
}

#[test]
fn accounts_with_names_cut_inside_a_character() {
    let mut reply = assertion_reply(2);
    let user = crate::cbor::encode(&map([("id", vec![9; 16].into())]));
    let at = reply.windows(user.len()).position(|w| w == user).unwrap();
    let cut_name = b"\xa1\x64name\x61\xc3";
    reply.splice(at..at + user.len(), cut_name.iter().copied());
    Run::new()
        .with_sign_in_token()
        .passes(&get_assertion(SITE), Some(&sign_in()))
        .reply(&reply)
        .passes(&GET_NEXT, None);
}

#[test]
fn refused_requests_end_the_approval() {
    for refused in [&[0x07][..], &[0x0a, 0xa0], &[0x02, 0xff], &[]] {
        Run::new()
            .with_sign_in_token()
            .refuses(refused, ctap2::ERR_OPERATION_DENIED)
            .asks(&get_assertion(SITE), &sign_in());
    }
}

#[test]
fn errors_of_the_key_end_the_approval() {
    for (request, touch) in [
        (probe(SITE), None),
        (pin_retries(), None),
        (get_assertion(SITE), Some(sign_in())),
    ] {
        Run::new()
            .with_sign_in_token()
            .passes(&request, touch.as_ref())
            .reply(&[0x36])
            .asks(&get_assertion(SITE), &sign_in());
    }
}

#[test]
fn get_info_is_filtered() {
    let info = |versions: Vec<Value>| {
        let entries = vec![
            (1.into(), Value::Array(versions)),
            (3.into(), vec![0; 16].into()),
        ];
        request(ctap2::OK, &Value::Map(entries))
    };
    let mut run = Run::new();
    for (reply, want) in [
        (
            info(vec!["U2F_V2".into(), "FIDO_2_0".into()]),
            info(vec!["FIDO_2_0".into()]),
        ),
        (info(vec!["U2F_V2".into()]), vec![ctap2::ERR_OTHER]),
        (vec![], vec![ctap2::ERR_OTHER]),
    ] {
        run.passes(&[ctap2::GET_INFO], None);
        let operation = run.operation;
        let actions = run.handle(Event::KeyReply { operation, reply });
        run.answered(&actions, &want);
        run.assert_idle();
    }
}

#[test]
fn unplugging_the_key_ends_everything() {
    // During the popup.
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    let actions = run.handle(Event::KeyChanged);
    assert_eq!(actions[0], Action::Dismiss);
    run.answered(&actions, &[ctap2::ERR_OTHER]);

    // During the touch. The reply of the old key comes late.
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true);
    let operation = run.operation;
    let actions = run.handle(Event::KeyChanged);
    run.answered(&actions, &[ctap2::ERR_OTHER]);
    run.assert_idle();
    assert_eq!(
        run.handle(Event::KeyReply {
            operation,
            reply: assertion_reply(2)
        }),
        []
    );
    assert_eq!(run.handle(Event::KeyFailed { operation }), []);

    // Between two requests.
    let mut run = Run::new();
    run.with_sign_in_token();
    assert_eq!(run.handle(Event::KeyChanged), []);
    run.asks(&get_assertion(SITE), &sign_in());
}

#[test]
fn a_key_that_fails_ends_the_request() {
    let mut run = Run::new();
    run.with_sign_in_token().passes(&probe(SITE), None);
    let operation = run.operation;
    let actions = run.handle(Event::KeyFailed { operation });
    run.answered(&actions, &[ctap2::ERR_OTHER]);
    run.assert_idle();
    run.asks(&get_assertion(SITE), &sign_in());
}

#[test]
fn a_late_key_reply_cannot_answer_the_next_request() {
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true)
        .wait(KEY_TIMEOUT);
    let operation = run.operation;
    let actions = run.ceremony.tick(run.now);
    run.answered(&actions, &[ctap2::ERR_OTHER]);

    run.from.connection = 2;
    run.passes(&pin_retries(), None);
    let reply = assertion_reply(1);
    assert_eq!(run.handle(Event::KeyReply { operation, reply }), []);
    assert_eq!(run.handle(Event::KeyFailed { operation }), []);
    run.reply(&DONE).assert_idle();
}

#[test]
fn a_key_that_never_answers_ends_the_request() {
    let mut run = Run::new();
    run.with_sign_in_token().passes(&probe(SITE), None);
    let end = run.now + KEY_TIMEOUT;
    while run.now + STATUS_INTERVAL < end {
        run.wait(STATUS_INTERVAL);
        assert!(matches!(
            run.ceremony.tick(run.now)[..],
            [Action::Status { .. }]
        ));
    }
    assert_eq!(run.ceremony.deadline(), Some(end));
    run.now = end;
    let operation = run.operation;
    // The reply comes before the timer, but after the deadline.
    let actions = run.handle(Event::KeyReply {
        operation,
        reply: assertion_reply(1),
    });
    assert_eq!(actions[0], Action::CancelKey { operation });
    run.answered(&actions, &[ctap2::ERR_OTHER]);
    assert_eq!(actions.last(), Some(&Action::CloseKey));
    run.assert_idle();
    run.asks(&get_assertion(SITE), &sign_in());

    // Nor may it hold up the end of a cancelled request, or the next browser.
    for abandoned in [false, true] {
        let mut run = Run::new();
        run.asks(&get_assertion(SITE), &sign_in())
            .approve(&get_assertion(SITE), true);
        if abandoned {
            run.handle(Event::Reset { connection: 1 });
        } else {
            run.cancel();
        }
        run.wait(CANCEL_TIMEOUT);
        let actions = run.ceremony.tick(run.now);
        assert_eq!(actions.last(), Some(&Action::CloseKey));
        if !abandoned {
            run.answered(&actions, &[ctap2::ERR_KEEPALIVE_CANCEL]);
        }
        run.assert_idle();
    }
}

#[test]
fn a_closed_connection_ends_everything() {
    ends_everything(&Event::Disconnected { connection: 1 });
}

#[test]
fn a_reset_ends_everything() {
    ends_everything(&Event::Reset { connection: 1 });

    // Another channel was turned away meanwhile. The reset frees the first.
    for accounts in [false, true] {
        let mut run = Run::new();
        if accounts {
            run.with_accounts(3);
        } else {
            run.with_sign_in_token();
        }
        run.from.channel = 2;
        run.busy(&[ctap2::GET_INFO]);
        run.handle(Event::Reset { connection: 1 });
        run.from.channel = 3;
        run.passes(&[ctap2::GET_INFO], None);
    }
}

fn ends_everything(gone: &Event) {
    // During the popup.
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in());
    for other in [
        Event::Disconnected { connection: 2 },
        Event::Reset { connection: 2 },
    ] {
        assert_eq!(run.handle(other), []);
    }
    assert_eq!(run.handle(gone.clone()), [Action::Dismiss]);
    run.assert_idle();

    // During the touch. Others wait until the key has ended the operation.
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true);
    let operation = run.operation;
    assert_eq!(
        run.handle(gone.clone()),
        [Action::Dismiss, Action::CancelKey { operation }]
    );
    let deadline = run.now + CANCEL_TIMEOUT;
    let status = "no status for nobody";
    assert_eq!(run.ceremony.deadline(), Some(deadline), "{status}");
    run.from.connection = 2;
    run.busy(&probe(SITE));
    let event = Event::KeyReply {
        operation,
        reply: assertion_reply(2),
    };
    assert_eq!(run.handle(event), [Action::CloseKey]);
    run.asks(&get_assertion(SITE), &sign_in());

    // After a cancel, before the key has answered.
    let mut run = Run::new();
    run.asks(&get_assertion(SITE), &sign_in())
        .approve(&get_assertion(SITE), true);
    let operation = run.operation;
    run.cancel();
    assert_eq!(run.handle(gone.clone()), []);
    assert_eq!(
        run.handle(Event::KeyFailed { operation }),
        [Action::CloseKey]
    );

    // Between two requests: the same host on a new connection starts over.
    let mut run = Run::new();
    run.with_sign_in_token();
    assert_eq!(run.handle(gone.clone()), []);
    run.from.connection = 2;
    run.asks(&get_assertion(SITE), &sign_in());
    let mut run = Run::new();
    run.with_accounts(2);
    assert_eq!(run.handle(gone.clone()), [Action::CloseKey]);
}

/// A step of a random run: which request, or which event.
fn step() -> impl Strategy<Value = (u8, usize, u64, u64)> {
    (0u8..12, 0usize..12, 0u64..3, 0u64..40)
}

proptest! {
    /// Whatever happens, a touch or a token reaches the key only after a click
    /// on a popup that named its site and operation, once per click.
    #[test]
    fn nothing_reaches_the_key_without_its_approval(steps in proptest::collection::vec(step(), 0..80)) {
        let mut requests = all();
        requests.extend([GET_NEXT.to_vec(), get_assertion("other.example"), sign_in_with_secret()]);
        let mut now = Instant::now();
        let mut ceremony = Ceremony::default();
        let (mut popup, mut operation) = (Token(0), Token(0));
        let mut asked: Option<(Prompt, Instant)> = None;
        let mut next_popup = now;
        let mut approved = None;
        let (mut tokens, mut touches) = (None, None);
        let mut waiting = 0;
        for (id, (kind, index, origin, pause)) in (0u32..).zip(steps) {
            now += Duration::from_millis(pause * 125);
            let from = Origin { connection: origin / 2, channel: 1 + u32::from(origin == 1) };
            let event = match kind {
                0..=4 => {
                    waiting += 1;
                    Event::Request { from, id, cbor: requests[index].clone() }
                }
                5 | 6 => {
                    if let Some((prompt, _)) = asked.take_if(|(_, at)| now >= *at + POPUP_DWELL && now < *at + POPUP_TIMEOUT) {
                        let owner = ceremony.active.as_ref().map(|active| active.from);
                        approved = Some((prompt.clone(), owner));
                        tokens = Some(prompt);
                        touches.clone_from(&tokens);
                    }
                    Event::Approved { popup }
                }
                7 => Event::Denied { popup },
                8 | 9 => Event::KeyReply { operation, reply: assertion_reply(i64::from(kind) - 6) },
                10 => Event::KeyReply { operation, reply: vec![ctap2::ERR_NO_CREDENTIALS] },
                _ => match index {
                    0..=3 => Event::Cancel { from, id: None },
                    4..=6 => Event::KeyFailed { operation },
                    7 => Event::KeyChanged,
                    8 => Event::Slept,
                    9 => Event::Reset { connection: from.connection },
                    _ => Event::KeyStatus { operation, status: KeyStatus::UserPresenceNeeded },
                },
            };
            let drops = matches!(event, Event::Reset { connection }
                if ceremony.active.as_ref().is_some_and(|a| a.from.connection == connection && !a.is_abandoned()));
            let actions = ceremony.handle(event, now);
            if drops && !actions.iter().any(|action| matches!(action, Action::Respond { .. })) {
                // Nobody waits for the answer any more. It is there already
                // when a deadline passed before.
                waiting -= 1;
            }
            let mut touch_prompt = None;
            for action in actions {
                match action {
                    Action::Ask { popup: token, prompt, .. } => {
                        prop_assert!(now >= next_popup);
                        popup = token;
                        asked = Some((prompt, now));
                    }
                    Action::ShowTouch { prompt, .. } => {
                        prop_assert!(now >= next_popup);
                        touch_prompt = Some(prompt);
                    }
                    Action::Dismiss if asked.take().is_some() => next_popup = now + POPUP_REST,
                    Action::Send { operation: token, cbor } => {
                        operation = token;
                        asked = None;
                        let request = classify_for_key(&cbor, ceremony.key.empty_pin_selects);
                        let free = matches!(request, Ok(Request::GetInfo | Request::PinInfo | Request::NextAssertion));
                        if !free {
                            let owner = ceremony.active.as_ref().map(|active| active.from);
                            prop_assert_eq!(approved.as_ref().map(|(_, owner)| *owner), Some(owner));
                        }
                        match request {
                            Ok(Request::SignIn { rp_id, secret }) => {
                                prop_assert_eq!(&touch_prompt, &touches);
                                prop_assert_eq!(touches.take(), Some(Prompt::SignIn { site: rp_id, secret }));
                            }
                            Ok(Request::Register { rp_id }) => {
                                prop_assert_eq!(&touch_prompt, &touches);
                                prop_assert_eq!(touches.take(), Some(Prompt::Register(rp_id)));
                            }
                            Ok(Request::Token { rp_id, operation, .. }) => {
                                let prompt = match operation {
                                    Operation::SignIn => Prompt::SignIn { site: rp_id, secret: false },
                                    Operation::Register => Prompt::Register(rp_id),
                                };
                                prop_assert_eq!(tokens.take(), Some(prompt));
                            }
                            Ok(Request::LegacyToken) => {
                                prop_assert_eq!(tokens.take(), Some(Prompt::LegacyToken));
                            }
                            Ok(Request::Select { .. }) => prop_assert!(matches!(
                                touches.take(),
                                Some(Prompt::Select | Prompt::SignIn { .. } | Prompt::Register(_))
                            ), "selection needs an approved touch"),
                            Ok(Request::Probe { rp_id }) => prop_assert!(matches!(
                                &approved,
                                Some((Prompt::SignIn { site, .. } | Prompt::Register(site) | Prompt::Probe(site), _)) if *site == rp_id
                            ), "probe needs approval for {rp_id}"),
                            Ok(Request::GetInfo | Request::PinInfo | Request::NextAssertion) => {}
                            Err(refusal) => prop_assert!(false, "{refusal}"),
                        }
                    }
                    Action::Respond { .. } | Action::Fail { .. } => waiting -= 1,
                    _ => {}
                }
            }
            // Each request has one answer, unless nobody waits for it, and
            // only one is worked on.
            let answers = ceremony.active.as_ref().is_some_and(|active| !active.is_abandoned());
            prop_assert_eq!(waiting, i32::from(answers));
            prop_assert!(ceremony.deadline().is_some() || ceremony.active.is_none());
        }
    }

    #[test]
    fn never_panics_on_replies(reply in proptest::collection::vec(any::<u8>(), 0..80)) {
        for request in [vec![ctap2::GET_INFO], probe(SITE), get_assertion(SITE)] {
            let mut run = Run::new();
            run.request(&request);
            run.popup = Token(run.ceremony.last_token);
            let popup = run.popup;
            run.wait(POPUP_DWELL).handle(Event::Approved { popup });
            let operation = Token(run.ceremony.last_token);
            run.handle(Event::KeyReply { operation, reply: reply.clone() });
            prop_assert!(run.ceremony.active.is_none());
        }
    }
}
