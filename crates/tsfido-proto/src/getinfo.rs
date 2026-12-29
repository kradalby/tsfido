//! Filter for the `getInfo` reply of the real key.
//!
//! The browser picks its commands from this reply. It must not offer what
//! [`classify`](crate::classify) refuses, or the browser tries it and fails.

use crate::cbor::{self, Value};
use crate::ctap2;
use crate::ctaphid::MAX_MESSAGE;

/// Options that announce commands or permissions that are refused.
const REFUSED_OPTIONS: &[&str] = &[
    "authnrCfg",
    "bioEnroll",
    "credMgmt",
    "credentialMgmtPreview",
    "largeBlobs",
    "perCredMgmtRO",
    "setMinPINLength",
    "userVerificationMgmtPreview",
    "uvAcfg",
    "uvBioEnroll",
];

/// Members that the specification allows only together with an option above:
/// maxSerializedLargeBlobArray, maxRPIDsForSetMinPINLength and
/// vendorPrototypeConfigCommands.
const REFUSED_MEMBERS: &[i64] = &[0x0b, 0x10, 0x15];

/// Filters a reply, status byte included. An error reply of the key passes
/// unchanged.
///
/// `None` when the reply is malformed or the key does not speak CTAP2. Such a
/// key is of no use here.
#[must_use]
pub fn filter(reply: &[u8]) -> Option<Vec<u8>> {
    let (status, body) = reply.split_first()?;
    if *status != ctap2::OK {
        return Some(reply.to_vec());
    }
    let Value::Map(mut members) = cbor::decode(body).ok()? else {
        return None;
    };
    members.retain(|(key, _)| !matches!(key, Value::Int(key) if REFUSED_MEMBERS.contains(key)));
    let mut has_ctap2 = false;
    for (key, value) in &mut members {
        match (key, value) {
            // Chromium would fall back to U2F, which the virtual key lacks.
            (Value::Int(0x01), Value::Array(versions)) => {
                versions.retain(|version| *version != "U2F_V2".into());
                has_ctap2 = !versions.is_empty();
            }
            // Works only with the largeBlobs command.
            (Value::Int(0x02), Value::Array(extensions)) => {
                extensions.retain(|extension| *extension != "largeBlobKey".into());
            }
            (Value::Int(0x04), Value::Map(options)) => {
                options.retain(|(name, value)| {
                    // A key without a PIN: the browser would offer to set one,
                    // and setPIN is refused.
                    let sets_pin = *name == "clientPin".into() && *value == false.into();
                    !sets_pin
                        && !matches!(name, Value::Text(name) if REFUSED_OPTIONS.contains(&name.as_str()))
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
    has_ctap2.then_some(filtered)
}

/// Whether a reply says that the key can verify the person itself, for example
/// by fingerprint. An unreadable reply counts as yes.
#[must_use]
pub fn may_verify(reply: &[u8]) -> bool {
    let info = match reply.split_first() {
        Some((&ctap2::OK, body)) => cbor::decode(body),
        _ => return true,
    };
    // Absent: it cannot. False: it has no fingerprint yet.
    info.map_or(true, |info| {
        info.get(4).and_then(|options| options.get("uv")) == Some(&true.into())
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::fixtures::{map, request};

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
            (0x15.into(), Value::Array(vec![])),
        ]);
        request(ctap2::OK, &members)
    }

    #[test]
    fn removes_what_the_agent_refuses() {
        let yes = || true.into();
        let reply = info(
            &["U2F_V2", "FIDO_2_0", "FIDO_2_1"],
            1200,
            map([
                ("rk", yes()),
                ("up", yes()),
                ("plat", false.into()),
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
                    ("plat", false.into()),
                    ("alwaysUv", false.into()),
                    ("clientPin", yes()),
                    ("pinUvAuthToken", yes()),
                    ("makeCredUvNotRqd", yes()),
                ]),
            ),
            (0x05.into(), 1200.into()),
            (0x06.into(), Value::Array(vec![2.into(), 1.into()])),
            (0x0d.into(), 4.into()),
        ]);
        assert_eq!(cbor::decode(&filtered[1..]), Ok(want));
    }

    #[test]
    fn a_key_without_a_pin_offers_none() {
        let reply = info(
            &["FIDO_2_1"],
            1200,
            map([("rk", true.into()), ("clientPin", false.into())]),
        );
        let filtered = cbor::decode(&filter(&reply).unwrap()[1..]).unwrap();
        assert_eq!(filtered.get(4), Some(&map([("rk", true.into())])));
    }

    #[test]
    fn tells_whether_the_key_verifies() {
        let options = |options| info(&["FIDO_2_1"], 1200, options);
        for (reply, want) in [
            (options(map([])), false),
            (options(map([("uv", false.into())])), false),
            (options(map([("uv", true.into())])), true),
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
