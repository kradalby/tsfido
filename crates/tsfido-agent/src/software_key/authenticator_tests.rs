use p256::ecdsa::VerifyingKey;
use p256::ecdsa::signature::Verifier;

use super::*;

const SITE: &str = "example.com";
const HASH: [u8; 32] = [7; 32];

fn map<K: Into<Value>, const N: usize>(entries: [(K, Value); N]) -> Value {
    Value::Map(entries.map(|(key, value)| (key.into(), value)).into())
}

fn with(parameters: Value, extra: Vec<(i64, Value)>) -> Value {
    let Value::Map(mut entries) = parameters else {
        panic!("not a map");
    };
    entries.extend(extra.into_iter().map(|(key, value)| (key.into(), value)));
    Value::Map(entries)
}

fn credential_request(discoverable: bool) -> Value {
    map([
        (1, HASH.to_vec().into()),
        (2, map([("id", SITE.into())])),
        (3, map([("id", vec![1].into()), ("name", "me".into())])),
        (4, Value::Array(vec![map([("alg", ES256.into())])])),
        (7, map([("rk", discoverable.into())])),
    ])
}

fn assertion_request() -> Value {
    map([(1, SITE.into()), (2, HASH.to_vec().into())])
}

fn allow(id: &Value) -> (i64, Value) {
    (3, Value::Array(vec![map([("id", id.clone())])]))
}

fn call(key: &mut Authenticator, command: u8, parameters: &Value, touched: bool) -> Result<Value> {
    let mut request = vec![command];
    request.extend(cbor::encode(parameters));
    let reply = key.execute(&request, touched, Instant::now())?;
    assert_eq!(reply[0], ctap2::OK);
    Ok(cbor::decode(&reply[1..]).unwrap())
}

/// The ID and the public key of a new credential.
fn attested(reply: &Value) -> (Value, VerifyingKey) {
    let auth_data = bytes(reply.get(2)).unwrap();
    assert_eq!(auth_data[32] & FLAG_ATTESTED, FLAG_ATTESTED);
    let id = auth_data[55..87].to_vec();
    let public_key = cbor::decode(&auth_data[87..]).unwrap();
    let mut point = vec![4];
    point.extend(bytes(public_key.get(-2)).unwrap());
    point.extend(bytes(public_key.get(-3)).unwrap());
    let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
    let attestation = reply.get(3).unwrap();
    check(&key, auth_data, attestation.get("sig"));
    (id.into(), key)
}

fn check(key: &VerifyingKey, auth_data: &[u8], signature: Option<&Value>) {
    let signature = DerSignature::try_from(bytes(signature).unwrap()).unwrap();
    key.verify(&[auth_data, &HASH].concat(), &signature)
        .unwrap();
}

/// The browser side of `getPinUvAuthTokenUsingPinWithPermissions`.
fn pin_token(key: &mut Authenticator, pin: &str, permissions: i64) -> Result<[u8; 32]> {
    let agreement = call(
        key,
        ctap2::CLIENT_PIN,
        &map([(1, 2.into()), (2, 2.into())]),
        false,
    )?;
    let agreement = agreement.get(1).unwrap();
    let mut point = vec![4];
    point.extend(bytes(agreement.get(-2))?);
    point.extend(bytes(agreement.get(-3))?);
    let ours = SecretKey::generate();
    let shared = ours.diffie_hellman(&PublicKey::from_sec1_bytes(&point).unwrap());
    let mut aes_key = [0; 32];
    shared
        .extract::<Sha256>(Some(&[0; 32]))
        .expand(b"CTAP2 AES key", &mut aes_key)
        .unwrap();
    let mut padded = [0; 32];
    padded[..16].copy_from_slice(&pin_hash(pin));
    // One block of the hash after the IV.
    let mut encrypted = encrypt(&aes_key, padded);
    encrypted.truncate(32);
    let public = ours.public_key().to_sec1_point(false);
    let parameters = map([
        (1, 2.into()),
        (2, 9.into()),
        (3, cose_key(-25, public.as_bytes())),
        (6, encrypted.into()),
        (9, permissions.into()),
        (10, SITE.into()),
    ]);
    let reply = call(key, ctap2::CLIENT_PIN, &parameters, false)?;
    let token = decrypt(&aes_key, bytes(reply.get(2))?).unwrap();
    Ok(token.try_into().unwrap())
}

fn proof(token: &[u8; 32], param: i64) -> Vec<(i64, Value)> {
    vec![(param, hmac(token, &HASH).into()), (param + 1, 2.into())]
}

#[test]
fn signatures_verify() {
    let mut key = Authenticator::new(None);
    let request = credential_request(false);
    assert_eq!(
        call(&mut key, ctap2::MAKE_CREDENTIAL, &request, false),
        Err(Failure::NeedsTouch)
    );
    let reply = call(&mut key, ctap2::MAKE_CREDENTIAL, &request, true).unwrap();
    let (id, public_key) = attested(&reply);

    // Not discoverable: found only by its ID.
    assert_eq!(
        call(&mut key, ctap2::GET_ASSERTION, &assertion_request(), true),
        Err(ctap2::ERR_NO_CREDENTIALS.into())
    );
    let request = with(assertion_request(), vec![allow(&id)]);
    assert_eq!(
        call(&mut key, ctap2::GET_ASSERTION, &request, false),
        Err(Failure::NeedsTouch)
    );
    let reply = call(&mut key, ctap2::GET_ASSERTION, &request, true).unwrap();
    let auth_data = bytes(reply.get(2)).unwrap();
    assert_eq!(auth_data[32], FLAG_USER_PRESENT);
    check(&public_key, auth_data, reply.get(3));

    // A probe needs no touch and does not claim one.
    let probe = with(request, vec![(5, map([("up", false.into())]))]);
    let reply = call(&mut key, ctap2::GET_ASSERTION, &probe, false).unwrap();
    assert_eq!(bytes(reply.get(2)).unwrap()[32], 0);

    let exclude = with(
        credential_request(false),
        vec![(5, Value::Array(vec![map([("id", id)])]))],
    );
    assert_eq!(
        call(&mut key, ctap2::MAKE_CREDENTIAL, &exclude, true),
        Err(ERR_CREDENTIAL_EXCLUDED.into())
    );
}

#[test]
fn a_token_proves_the_pin_for_one_touch() {
    let mut key = Authenticator::new(Some("1234"));
    let request = credential_request(true);
    assert_eq!(
        call(&mut key, ctap2::MAKE_CREDENTIAL, &request, true),
        Err(ERR_PUAT_REQUIRED.into())
    );
    let token = pin_token(&mut key, "1234", 3).unwrap();
    let request = with(request, proof(&token, 8));
    let reply = call(&mut key, ctap2::MAKE_CREDENTIAL, &request, true).unwrap();
    attested(&reply);
    let flags = bytes(reply.get(2)).unwrap()[32];
    assert_eq!(flags & FLAG_USER_VERIFIED, FLAG_USER_VERIFIED);
    assert_eq!(
        call(&mut key, ctap2::MAKE_CREDENTIAL, &request, true),
        Err(ERR_PIN_AUTH_INVALID.into())
    );

    let token = pin_token(&mut key, "1234", PERMISSION_GET_ASSERTION).unwrap();
    assert_eq!(
        call(
            &mut key,
            ctap2::MAKE_CREDENTIAL,
            &with(credential_request(true), proof(&token, 8)),
            true
        ),
        Err(ERR_PIN_AUTH_INVALID.into())
    );
    let request = with(assertion_request(), proof(&token, 6));
    let reply = call(&mut key, ctap2::GET_ASSERTION, &request, true).unwrap();
    let flags = bytes(reply.get(2)).unwrap()[32];
    assert_eq!(flags, FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
}

#[test]
fn wrong_pins_block_the_key() {
    let mut key = Authenticator::new(Some("1234"));
    let mut errors = Vec::new();
    for _ in 0..3 {
        for _ in 0..3 {
            match pin_token(&mut key, "4321", 1) {
                Err(Failure::Status(status)) => errors.push(status),
                other => panic!("{other:?}"),
            }
        }
        assert!(pin_token(&mut key, "1234", 1).is_err());
        key.power_up();
    }
    let (wrong, unplug, blocked) = (ERR_PIN_INVALID, ERR_PIN_AUTH_BLOCKED, ERR_PIN_BLOCKED);
    assert_eq!(
        errors,
        [
            wrong, wrong, unplug, wrong, wrong, unplug, wrong, blocked, blocked
        ]
    );
}

#[test]
fn a_touch_request_with_an_empty_proof_makes_no_credential() {
    for (pin, status) in [(None, ERR_PIN_NOT_SET), (Some("1234"), ERR_PIN_INVALID)] {
        let mut key = Authenticator::new(pin);
        let request = with(
            credential_request(false),
            vec![(8, vec![].into()), (9, 1.into())],
        );
        assert_eq!(
            call(&mut key, ctap2::MAKE_CREDENTIAL, &request, false),
            Err(Failure::NeedsTouch)
        );
        assert_eq!(
            call(&mut key, ctap2::MAKE_CREDENTIAL, &request, true),
            Err(status.into())
        );
        assert!(key.credentials.is_empty());
    }
}
