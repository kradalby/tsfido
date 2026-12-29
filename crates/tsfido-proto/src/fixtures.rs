//! Requests and replies for tests.
//!
//! They are written from the CTAP specification and from what Chromium sends
//! (`device/fido`: `ctap_make_credential_request.cc`,
//! `ctap_get_assertion_request.cc`, `make_credential_task.cc`, `pin.cc`), not
//! recorded. Recorded traces belong in `tests/traces`.

use crate::cbor::{self, Value};
use crate::classify::Operation;
use crate::ctap2;

pub fn map<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Map(entries.map(|(key, value)| (key.into(), value)).into())
}

fn int_map<const N: usize>(entries: [(i64, Value); N]) -> Value {
    Value::Map(entries.map(|(key, value)| (key.into(), value)).into())
}

pub fn request(command: u8, parameters: &Value) -> Vec<u8> {
    let mut request = vec![command];
    request.extend(cbor::encode(parameters));
    request
}

pub fn credential() -> Value {
    map([("id", vec![7; 48].into()), ("type", "public-key".into())])
}

fn algorithms() -> Value {
    Value::Array(vec![map([
        ("alg", (-7).into()),
        ("type", "public-key".into()),
    ])])
}

fn cose_key() -> Value {
    int_map([
        (1, 2.into()),
        (3, (-25).into()),
        (-1, 1.into()),
        (-2, vec![1; 32].into()),
        (-3, vec![2; 32].into()),
    ])
}

/// The request for a touch, with a token.
pub fn get_assertion(rp_id: &str) -> Vec<u8> {
    let parameters = int_map([
        (1, rp_id.into()),
        (2, vec![0; 32].into()),
        (3, Value::Array(vec![credential()])),
        (6, vec![3; 32].into()),
        (7, 2.into()),
    ]);
    request(ctap2::GET_ASSERTION, &parameters)
}

pub fn probe(rp_id: &str) -> Vec<u8> {
    let parameters = int_map([
        (1, rp_id.into()),
        (2, vec![0; 32].into()),
        (3, Value::Array(vec![credential()])),
        (5, map([("up", false.into())])),
    ]);
    request(ctap2::GET_ASSERTION, &parameters)
}

pub fn make_credential(rp_id: &str) -> Vec<u8> {
    let parameters = int_map([
        (1, vec![0; 32].into()),
        (2, map([("id", rp_id.into()), ("name", "Example".into())])),
        (
            3,
            map([
                ("id", vec![9; 16].into()),
                ("name", "user@example.com".into()),
                ("displayName", "Usér".into()),
            ]),
        ),
        (4, algorithms()),
        (5, Value::Array(vec![credential()])),
        (6, map([("credProtect", 2.into())])),
        (7, map([("rk", true.into())])),
        (8, vec![3; 32].into()),
        (9, 2.into()),
    ]);
    request(ctap2::MAKE_CREDENTIAL, &parameters)
}

pub fn with_extensions(operation: Operation, extensions: Value) -> Vec<u8> {
    let site = "example.com";
    match operation {
        Operation::Register => request(
            ctap2::MAKE_CREDENTIAL,
            &int_map([(2, map([("id", site.into())])), (6, extensions)]),
        ),
        Operation::SignIn => request(
            ctap2::GET_ASSERTION,
            &int_map([(1, site.into()), (4, extensions)]),
        ),
    }
}

/// `MakeCredentialTask::GetTouchRequest`.
pub fn dummy() -> Vec<u8> {
    empty_pin_registration(".dummy")
}

pub fn empty_pin_registration(site: &str) -> Vec<u8> {
    let parameters = int_map([
        (1, vec![0; 32].into()),
        (2, map([("id", site.into())])),
        (3, map([("id", vec![1].into()), ("name", "dummy".into())])),
        (4, algorithms()),
        (8, vec![].into()),
        (9, 1.into()),
    ]);
    request(ctap2::MAKE_CREDENTIAL, &parameters)
}

pub fn pin_retries() -> Vec<u8> {
    request(ctap2::CLIENT_PIN, &int_map([(1, 2.into()), (2, 1.into())]))
}

pub fn key_agreement() -> Vec<u8> {
    request(ctap2::CLIENT_PIN, &int_map([(1, 2.into()), (2, 2.into())]))
}

pub fn legacy_token() -> Vec<u8> {
    let parameters = int_map([
        (1, 1.into()),
        (2, 5.into()),
        (3, cose_key()),
        (6, vec![5; 16].into()),
    ]);
    request(ctap2::CLIENT_PIN, &parameters)
}

pub fn pin_token(rp_id: &str, permissions: i64) -> Vec<u8> {
    let parameters = int_map([
        (1, 2.into()),
        (2, 9.into()),
        (3, cose_key()),
        (6, vec![5; 32].into()),
        (9, permissions.into()),
        (10, rp_id.into()),
    ]);
    request(ctap2::CLIENT_PIN, &parameters)
}

/// One of each request.
pub fn all() -> Vec<Vec<u8>> {
    vec![
        vec![ctap2::GET_INFO],
        get_assertion("example.com"),
        probe("example.com"),
        make_credential("example.com"),
        dummy(),
        pin_retries(),
        key_agreement(),
        legacy_token(),
        pin_token("example.com", 3),
    ]
}

/// A `getAssertion` reply for one of `credentials` accounts.
pub fn assertion_reply(credentials: i64) -> Vec<u8> {
    let mut auth_data = vec![0; 32];
    auth_data.extend([0x08, 1, 2, 3, 4]);
    let mut entries = vec![
        (1.into(), credential()),
        (2.into(), auth_data.into()),
        (3.into(), vec![7; 70].into()),
        (4.into(), map([("id", vec![9; 16].into())])),
    ];
    if credentials > 1 {
        entries.push((5.into(), credentials.into()));
        entries.push((0x40.into(), vec![9; 8].into()));
    }
    request(ctap2::OK, &Value::Map(entries))
}
