//! Filter for the `getInfo` reply of the real key.
//!
//! The browser picks its commands from this reply. It must not offer what
//! [`classify`](crate::classify) refuses, or the browser tries it and fails.

use crate::cbor::{self, Value};
use crate::classify::Operation;
use crate::ctap2;
use crate::ctaphid::MAX_MESSAGE;

const CTAP2_VERSIONS: &[&str] = &["FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1", "FIDO_2_3"];

const OPTIONS: &[&str] = &[
    "rk",
    "up",
    "uv",
    "plat",
    "pinUvAuthToken",
    "noMcGaPermissionsWithClientPin",
    "makeCredUvNotRqd",
    "alwaysUv",
];

/// What the last `getInfo` tells us about selecting this key.
#[derive(Debug, Default)]
pub(crate) struct Capabilities {
    pub only_touches: bool,
    pub empty_pin_selects: bool,
}

/// Filters a reply, status byte included. An error reply of the key passes
/// unchanged.
///
/// `None` when the reply is malformed or the key does not speak CTAP2. Such a
/// key is of no use here.
#[must_use]
pub fn filter(reply: &[u8]) -> Option<Vec<u8>> {
    filter_for_key(reply).map(|(reply, _)| reply)
}

pub(crate) fn filter_for_key(reply: &[u8]) -> Option<(Vec<u8>, Capabilities)> {
    let (status, body) = reply.split_first()?;
    if *status != ctap2::OK {
        return Some((reply.to_vec(), Capabilities::default()));
    }
    let info = cbor::decode(body).ok()?;
    let option = |name: &str| info.get(4).and_then(|options| options.get(name));
    let key = Capabilities {
        // Absent: it cannot verify. False: it has no fingerprint yet.
        only_touches: matches!(option("uv"), None | Some(Value::Bool(false))),
        // With clientPin false, the key still stops after the touch with PIN_NOT_SET.
        empty_pin_selects: matches!(option("clientPin"), Some(Value::Bool(_)))
            || option("pinUvAuthToken") == Some(&true.into()),
    };
    let Value::Map(mut members) = info else {
        return None;
    };
    // Counters and encrypted identifiers can track key use across sites.
    // Limits for hidden commands must go with their options.
    members.retain(|(key, _)| {
        matches!(
            key,
            Value::Int(0x01..=0x0a | 0x0c..=0x0f | 0x11..=0x13 | 0x16)
        )
    });
    let mut has_ctap2 = false;
    for (key, value) in &mut members {
        match (key, value) {
            // Chromium would fall back to U2F, which the virtual key lacks.
            (Value::Int(0x01), Value::Array(versions)) => {
                versions.retain(
                    |v| matches!(v, Value::Text(v) if CTAP2_VERSIONS.contains(&v.as_str())),
                );
                has_ctap2 = !versions.is_empty();
            }
            (Value::Int(0x02), Value::Array(extensions)) => {
                extensions.retain(|name| {
                    Operation::Register.allows_extension(name)
                        || Operation::SignIn.allows_extension(name)
                });
            }
            (Value::Int(0x04), Value::Map(options)) => {
                options.retain(|(name, value)| {
                    let (Value::Text(name), Value::Bool(enabled)) = (name, value) else {
                        return false;
                    };
                    // With clientPin false the browser would offer setPIN, which we refuse.
                    OPTIONS.contains(&name.as_str()) || name == "clientPin" && *enabled
                });
            }
            (Value::Int(0x05), Value::Int(max_message)) => {
                let limit = i64::try_from(MAX_MESSAGE).unwrap_or(i64::MAX);
                *max_message = limit.min(*max_message);
            }
            (Value::Int(0x01 | 0x02 | 0x04 | 0x05), _) => return None,
            _ => {}
        }
    }
    let mut filtered = vec![ctap2::OK];
    filtered.extend(cbor::encode(&Value::Map(members)));
    has_ctap2.then_some((filtered, key))
}

/// Whether a reply says that the key can verify the person itself, for example
/// by fingerprint. An unreadable reply counts as yes.
#[must_use]
pub fn may_verify(reply: &[u8]) -> bool {
    !filter_for_key(reply).is_some_and(|(_, key)| key.only_touches)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::classify::{Request, classify};
    use crate::fixtures::{map, request, with_extensions};

    fn info(versions: &[&str], max_message: i64, options: Value) -> Vec<u8> {
        let texts =
            |texts: &[&str]| Value::Array(texts.iter().map(|text| (*text).into()).collect());
        let members = Value::Map(vec![
            (0x01.into(), texts(versions)),
            (
                0x02.into(),
                texts(&["credProtect", "hmac-secret", "largeBlobKey"]),
            ),
            (0x03.into(), vec![0; 16].into()),
            (0x04.into(), options),
            (0x05.into(), max_message.into()),
            (0x06.into(), Value::Array(vec![2.into(), 1.into()])),
            (0x0b.into(), 4096.into()),
            (0x0d.into(), 4.into()),
            (0x10.into(), 1.into()),
            (0x14.into(), 12.into()),
            (0x15.into(), Value::Array(vec![])),
            (0x17.into(), 3.into()),
            (0x18.into(), true.into()),
            (0x19.into(), vec![1; 32].into()),
            (0x1a.into(), texts(&["usb"])),
            (0x1e.into(), vec![2; 48].into()),
            (0x1f.into(), Value::Array(vec![3.into()])),
            (0x40.into(), true.into()),
            ("vendor".into(), 1.into()),
        ]);
        request(ctap2::OK, &members)
    }

    #[test]
    fn removes_refused_features_and_activity_counters() {
        let yes = || true.into();
        let reply = info(
            &["U2F_V2", "FIDO_2_0", "FIDO_2_1", "UNKNOWN"],
            1200,
            map([
                ("ep", yes()),
                ("rk", yes()),
                ("up", yes()),
                ("uv", yes()),
                ("plat", false.into()),
                ("unknown", yes()),
                ("cleanUpAllowed", yes()),
                ("alwaysUv", false.into()),
                ("credMgmt", yes()),
                ("authnrCfg", yes()),
                ("bioEnroll", false.into()),
                ("clientPin", yes()),
                ("largeBlobs", yes()),
                ("uvBioEnroll", yes()),
                ("pinUvAuthToken", yes()),
                ("setMinPINLength", yes()),
                ("makeCredUvNotRqd", yes()),
                ("credentialMgmtPreview", yes()),
                ("userVerificationMgmtPreview", yes()),
                ("noMcGaPermissionsWithClientPin", false.into()),
            ]),
        );
        let filtered = filter(&reply).unwrap();
        assert_eq!(filtered[0], ctap2::OK);
        let want = Value::Map(vec![
            (
                0x01.into(),
                Value::Array(vec!["FIDO_2_0".into(), "FIDO_2_1".into()]),
            ),
            (
                0x02.into(),
                Value::Array(vec!["credProtect".into(), "hmac-secret".into()]),
            ),
            (0x03.into(), vec![0; 16].into()),
            (
                0x04.into(),
                map([
                    ("rk", yes()),
                    ("up", yes()),
                    ("uv", yes()),
                    ("plat", false.into()),
                    ("alwaysUv", false.into()),
                    ("clientPin", yes()),
                    ("pinUvAuthToken", yes()),
                    ("makeCredUvNotRqd", yes()),
                    ("noMcGaPermissionsWithClientPin", false.into()),
                ]),
            ),
            (0x05.into(), 1200.into()),
            (0x06.into(), Value::Array(vec![2.into(), 1.into()])),
            (0x0d.into(), 4.into()),
        ]);
        assert_eq!(cbor::decode(&filtered[1..]), Ok(want));
    }

    #[test]
    fn keeps_the_fields_for_credentials_and_pin_entry() {
        let versions = Value::Array(vec!["FIDO_2_1_PRE".into(), "FIDO_2_3".into()]);
        let members = vec![
            (0x01.into(), versions),
            (0x03.into(), vec![0; 16].into()),
            (0x07.into(), 8.into()),
            (0x08.into(), 128.into()),
            (0x09.into(), Value::Array(vec!["usb".into()])),
            (
                0x0a.into(),
                Value::Array(vec![map([
                    ("alg", (-7).into()),
                    ("type", "public-key".into()),
                ])]),
            ),
            (0x0c.into(), false.into()),
            (0x0d.into(), 4.into()),
            (0x0e.into(), 1.into()),
            (0x0f.into(), 32.into()),
            (0x11.into(), 3.into()),
            (0x12.into(), 2.into()),
            (0x13.into(), map([("FIDO", 1.into())])),
            (0x16.into(), Value::Array(vec!["packed".into()])),
        ];
        let reply = request(ctap2::OK, &Value::Map(members));
        assert_eq!(filter(&reply), Some(reply));
    }

    fn filtered_info(offered: Vec<Value>) -> Value {
        let reply = request(
            ctap2::OK,
            &Value::Map(vec![
                (1.into(), Value::Array(vec!["FIDO_2_1".into()])),
                (2.into(), Value::Array(offered)),
            ]),
        );
        cbor::decode(&filter(&reply).unwrap()[1..]).unwrap()
    }

    #[test]
    fn chromium_gets_only_hmac_secret_for_prf() {
        let names = ["hmac-secret", "hmac-secret-mc", "prf"];
        let filtered = filtered_info(names.map(Value::from).into());
        assert_eq!(
            filtered.get(2),
            Some(&Value::Array(vec!["hmac-secret".into()]))
        );
    }

    #[test]
    fn every_offered_extension_works_for_its_commands() {
        let names = [
            "credProtect",
            "credBlob",
            "minPinLength",
            "hmac-secret",
            "thirdPartyPayment",
        ];
        let allowed = names.map(Value::from);
        let mut offered = allowed.to_vec();
        offered.extend(
            ["largeBlobKey", "largeBlob", "previewSign", "prf", "unknown"].map(Value::from),
        );
        offered.push(1.into());
        let filtered = filtered_info(offered);
        assert_eq!(filtered.get(2), Some(&Value::Array(allowed.into())));

        for name in names {
            let command = |op| classify(&with_extensions(op, map([(name, true.into())])));
            let registration = command(Operation::Register);
            assert!(
                matches!(registration, Ok(Request::Register { .. })),
                "{name}"
            );
            let assertion = command(Operation::SignIn);
            if matches!(name, "hmac-secret" | "credBlob" | "thirdPartyPayment") {
                assert!(
                    matches!(assertion, Ok(Request::SignIn { secret: true, .. })),
                    "{name}"
                );
            } else {
                assert!(assertion.is_err(), "{name}");
            }
        }
    }

    #[test]
    fn a_key_without_a_pin_offers_none() {
        for (pin, selects) in [(false.into(), true), (1.into(), false)] {
            let reply = info(
                &["FIDO_2_1"],
                1200,
                map([("rk", true.into()), ("clientPin", pin), ("uv", 1.into())]),
            );
            let (filtered, key) = filter_for_key(&reply).unwrap();
            assert_eq!(key.empty_pin_selects, selects);
            let filtered = cbor::decode(&filtered[1..]).unwrap();
            assert_eq!(filtered.get(4), Some(&map([("rk", true.into())])));
        }
    }

    #[test]
    fn tells_whether_the_key_verifies() {
        let options = |options| info(&["FIDO_2_1"], 1200, options);
        for (reply, want) in [
            (options(map([])), false),
            (options(map([("uv", false.into())])), false),
            (options(map([("uv", true.into())])), true),
            (options(map([("uv", 1.into())])), true),
            (vec![], true),
            (vec![ctap2::ERR_OTHER], true),
            (vec![0], true),
        ] {
            assert_eq!(may_verify(&reply), want, "{reply:02x?}");
        }
    }

    #[test]
    fn caps_the_message_size() {
        let filtered = filter(&info(&["FIDO_2_0"], 1 << 20, map([]))).unwrap();
        let info = cbor::decode(&filtered[1..]).unwrap();
        assert_eq!(info.get(5), Some(&7609.into()));
    }

    #[test]
    fn passes_errors_of_the_key() {
        assert_eq!(filter(&[0x01]), Some(vec![0x01]));
    }

    #[test]
    fn a_key_without_ctap2_is_useless() {
        assert_eq!(filter(&info(&["U2F_V2"], 1200, map([]))), None);
        assert_eq!(filter(&info(&["unknown"], 1200, map([]))), None);
        for reply in [
            &[][..],
            &[0],
            &[0, 0x80],
            &[0, 0xa0],
            &[0, 0xa1, 1, 0x61, b'a'],
        ] {
            assert_eq!(filter(reply), None, "{reply:?}");
        }
    }

    proptest! {
        #[test]
        fn never_panics(reply in proptest::collection::vec(any::<u8>(), 0..200), at in any::<proptest::sample::Index>()) {
            let _ = filter(&reply);
            let mut damaged = info(&["FIDO_2_0"], 1200, map([("rk", true.into())]));
            let at = at.index(damaged.len());
            damaged[at] = reply.first().copied().unwrap_or(0xff);
            let _ = filter(&damaged);
        }
    }
}
