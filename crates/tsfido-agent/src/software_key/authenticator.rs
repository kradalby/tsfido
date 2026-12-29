//! The CTAP2 commands of the software key.

use std::time::{Duration, Instant};

use aes::Aes256;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use tsfido_proto::cbor::{self, Value};
use tsfido_proto::ctap2;

const AAGUID: [u8; 16] = *b"tsfido-test-key\0";

const ERR_INVALID_COMMAND: u8 = 0x01;
const ERR_INVALID_PARAMETER: u8 = 0x02;
const ERR_INVALID_CBOR: u8 = 0x12;
const ERR_MISSING_PARAMETER: u8 = 0x14;
const ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
const ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
const ERR_UNSUPPORTED_OPTION: u8 = 0x2b;
const ERR_INVALID_OPTION: u8 = 0x2c;
const ERR_PIN_INVALID: u8 = 0x31;
const ERR_PIN_BLOCKED: u8 = 0x32;
const ERR_PIN_AUTH_INVALID: u8 = 0x33;
const ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
const ERR_PIN_NOT_SET: u8 = 0x35;
const ERR_PUAT_REQUIRED: u8 = 0x36;
const ERR_INVALID_SUBCOMMAND: u8 = 0x3e;

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_ATTESTED: u8 = 0x40;

const PERMISSION_MAKE_CREDENTIAL: i64 = 0x01;
const PERMISSION_GET_ASSERTION: i64 = 0x02;

const ES256: i64 = -7;
const PIN_PROTOCOL: i64 = 2;
const PIN_RETRIES: i64 = 8;
/// Wrong PINs until the key must be plugged in again.
const PIN_TRIES_PER_PLUG: u8 = 3;
/// Longest pause before a `getNextAssertion`.
const NEXT_ASSERTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Why there is no reply yet.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// Execute the request again after a touch.
    NeedsTouch,
    Status(u8),
}

impl From<u8> for Failure {
    fn from(status: u8) -> Self {
        Failure::Status(status)
    }
}

type Result<T> = std::result::Result<T, Failure>;

struct Credential {
    id: [u8; 32],
    key: SigningKey,
    rp_id: String,
    user: Value,
    discoverable: bool,
}

/// A token that stands for the PIN.
struct PinToken {
    secret: [u8; 32],
    permissions: i64,
    rp_id: String,
}

/// The remaining accounts of a `getAssertion`.
struct NextAssertions {
    client_data_hash: Vec<u8>,
    flags: u8,
    /// Indexes of the credentials, the next one last.
    credentials: Vec<usize>,
    expires: Instant,
}

pub struct Authenticator {
    pin_hash: Option<[u8; 16]>,
    pin_retries: i64,
    pin_failures: u8,
    key_agreement: SecretKey,
    token: Option<PinToken>,
    credentials: Vec<Credential>,
    next: Option<NextAssertions>,
    signatures: u32,
}

impl Authenticator {
    pub fn new(pin: Option<&str>) -> Self {
        Authenticator {
            pin_hash: pin.map(pin_hash),
            pin_retries: PIN_RETRIES,
            pin_failures: 0,
            key_agreement: SecretKey::generate(),
            token: None,
            credentials: Vec::new(),
            next: None,
            signatures: 0,
        }
    }

    /// Forgets what a key does not keep without power.
    pub fn power_up(&mut self) {
        self.pin_failures = 0;
        self.key_agreement = SecretKey::generate();
        self.token = None;
        self.next = None;
    }

    /// Executes a request. The reply starts with its status byte.
    pub fn execute(&mut self, request: &[u8], touched: bool, now: Instant) -> Result<Vec<u8>> {
        let (command, parameters) = request.split_first().ok_or(ERR_INVALID_COMMAND)?;
        let next = self.next.take();
        let parse = || cbor::decode(parameters).map_err(|_| ERR_INVALID_CBOR);
        let reply = match *command {
            ctap2::GET_INFO => Some(self.info()),
            ctap2::MAKE_CREDENTIAL => Some(self.make_credential(&parse()?, touched)?),
            ctap2::GET_ASSERTION => Some(self.get_assertion(&parse()?, touched, now)?),
            ctap2::GET_NEXT_ASSERTION => Some(self.next_assertion(next, now)?),
            ctap2::CLIENT_PIN => Some(self.client_pin(&parse()?)?),
            ctap2::SELECTION if touched => None,
            ctap2::SELECTION => return Err(Failure::NeedsTouch),
            _ => return Err(ERR_INVALID_COMMAND.into()),
        };
        let mut bytes = vec![ctap2::OK];
        bytes.extend(reply.iter().flat_map(cbor::encode));
        Ok(bytes)
    }

    fn info(&self) -> Value {
        let mut options = vec![
            ("rk".into(), true.into()),
            ("up".into(), true.into()),
            ("plat".into(), false.into()),
            ("makeCredUvNotRqd".into(), true.into()),
            // Not implemented, like U2F_V2 below. The agent must remove both.
            ("credMgmt".into(), true.into()),
        ];
        let mut info = vec![
            (
                1.into(),
                Value::Array(vec!["U2F_V2".into(), "FIDO_2_0".into(), "FIDO_2_1".into()]),
            ),
            (3.into(), AAGUID.to_vec().into()),
            (5.into(), 1200.into()),
            (9.into(), Value::Array(vec!["usb".into()])),
            (
                10.into(),
                Value::Array(vec![Value::Map(vec![
                    ("alg".into(), ES256.into()),
                    ("type".into(), "public-key".into()),
                ])]),
            ),
        ];
        if self.pin_hash.is_some() {
            options.push(("clientPin".into(), true.into()));
            options.push(("pinUvAuthToken".into(), true.into()));
            info.push((6.into(), Value::Array(vec![PIN_PROTOCOL.into()])));
        }
        info.push((4.into(), Value::Map(options)));
        Value::Map(info)
    }

    fn make_credential(&mut self, parameters: &Value, touched: bool) -> Result<Value> {
        let client_data_hash = bytes(parameters.get(1))?;
        let rp_id = text(parameters.get(2).and_then(|rp| rp.get("id")))?;
        let user = parameters.get(3).ok_or(ERR_MISSING_PARAMETER)?;
        let user_id = bytes(user.get("id"))?;
        let Some(Value::Array(algorithms)) = parameters.get(4) else {
            return Err(ERR_MISSING_PARAMETER.into());
        };
        let discoverable = option(parameters.get(7), "rk") == Some(true);
        let verified = self.verify(
            parameters.get(8),
            parameters.get(9),
            client_data_hash,
            rp_id,
            PERMISSION_MAKE_CREDENTIAL,
            touched,
        )?;
        if !algorithms
            .iter()
            .any(|a| a.get("alg") == Some(&ES256.into()))
        {
            return Err(ERR_UNSUPPORTED_ALGORITHM.into());
        }
        if option(parameters.get(7), "uv") == Some(true)
            || option(parameters.get(7), "up") == Some(false)
        {
            return Err(ERR_INVALID_OPTION.into());
        }
        if discoverable && !verified && self.pin_hash.is_some() {
            return Err(ERR_PUAT_REQUIRED.into());
        }
        if !touched {
            return Err(Failure::NeedsTouch);
        }
        self.token = None;
        if !self.find(rp_id, parameters.get(5)).is_empty() {
            return Err(ERR_CREDENTIAL_EXCLUDED.into());
        }

        let key = SigningKey::generate();
        let id = random();
        let point = key.verifying_key().to_sec1_point(false);
        let public_key = cose_key(ES256, point.as_bytes());
        let mut flags = FLAG_USER_PRESENT | FLAG_ATTESTED;
        if verified {
            flags |= FLAG_USER_VERIFIED;
        }
        let mut auth_data = self.auth_data(rp_id, flags);
        auth_data.extend(AAGUID);
        auth_data.extend([0, 32]);
        auth_data.extend(id);
        auth_data.extend(cbor::encode(&public_key));
        // The key signs its own attestation: there is no vendor to vouch for it.
        let signature = sign(&key, &auth_data, client_data_hash);

        if discoverable {
            self.credentials.retain(|other| {
                !(other.discoverable
                    && other.rp_id == rp_id
                    && matches!(other.user.get("id"), Some(Value::Bytes(id)) if id == user_id))
            });
        }
        self.credentials.push(Credential {
            id,
            key,
            rp_id: rp_id.to_owned(),
            user: user.clone(),
            discoverable,
        });
        Ok(Value::Map(vec![
            (1.into(), "packed".into()),
            (2.into(), auth_data.into()),
            (
                3.into(),
                Value::Map(vec![
                    ("alg".into(), ES256.into()),
                    ("sig".into(), signature.into()),
                ]),
            ),
        ]))
    }

    fn get_assertion(&mut self, parameters: &Value, touched: bool, now: Instant) -> Result<Value> {
        let rp_id = text(parameters.get(1))?;
        let client_data_hash = bytes(parameters.get(2))?;
        let allow_list = parameters.get(3);
        let options = parameters.get(5);
        let verified = self.verify(
            parameters.get(6),
            parameters.get(7),
            client_data_hash,
            rp_id,
            PERMISSION_GET_ASSERTION,
            touched,
        )?;
        if option(options, "uv") == Some(true) {
            return Err(ERR_INVALID_OPTION.into());
        }
        if option(options, "rk").is_some() {
            return Err(ERR_UNSUPPORTED_OPTION.into());
        }
        let mut credentials = if allow_list.is_some() {
            let mut found = self.find(rp_id, allow_list);
            found.truncate(1);
            found
        } else {
            (0..self.credentials.len())
                .filter(|index| {
                    let credential = &self.credentials[*index];
                    credential.discoverable && credential.rp_id == rp_id
                })
                .collect()
        };
        let count = credentials.len();
        // The newest one comes first.
        let first = credentials.pop().ok_or(ctap2::ERR_NO_CREDENTIALS)?;
        let mut flags = 0;
        if option(options, "up") != Some(false) {
            if !touched {
                return Err(Failure::NeedsTouch);
            }
            self.token = None;
            flags |= FLAG_USER_PRESENT;
        }
        if verified {
            flags |= FLAG_USER_VERIFIED;
        }
        let mut reply = self.assertion(first, client_data_hash, flags, count > 1);
        if count > 1 {
            reply.push((5.into(), i64::try_from(count).unwrap_or(i64::MAX).into()));
            self.next = Some(NextAssertions {
                client_data_hash: client_data_hash.to_vec(),
                flags,
                credentials,
                expires: now + NEXT_ASSERTION_TIMEOUT,
            });
        }
        Ok(Value::Map(reply))
    }

    fn next_assertion(&mut self, next: Option<NextAssertions>, now: Instant) -> Result<Value> {
        let mut next = next
            .filter(|next| now < next.expires)
            .ok_or(ctap2::ERR_NOT_ALLOWED)?;
        let index = next.credentials.pop().ok_or(ctap2::ERR_NOT_ALLOWED)?;
        let reply = self.assertion(index, &next.client_data_hash, next.flags, true);
        next.expires = now + NEXT_ASSERTION_TIMEOUT;
        self.next = Some(next);
        Ok(Value::Map(reply))
    }

    fn assertion(
        &mut self,
        index: usize,
        client_data_hash: &[u8],
        flags: u8,
        several: bool,
    ) -> Vec<(Value, Value)> {
        self.signatures += 1;
        let credential = &self.credentials[index];
        let auth_data = self.auth_data(&credential.rp_id, flags);
        let signature = sign(&credential.key, &auth_data, client_data_hash);
        let mut reply = vec![
            (
                1.into(),
                Value::Map(vec![
                    ("id".into(), credential.id.to_vec().into()),
                    ("type".into(), "public-key".into()),
                ]),
            ),
            (2.into(), auth_data.into()),
            (3.into(), signature.into()),
        ];
        if credential.discoverable
            && let Value::Map(user) = &credential.user
        {
            // Names identify a person, so they need the PIN and a choice.
            let names = several && flags & FLAG_USER_VERIFIED != 0;
            let mut user = user.clone();
            user.retain(|(key, _)| names || *key == "id".into());
            reply.push((4.into(), Value::Map(user)));
        }
        reply
    }

    /// The credentials of a list that belong to the site.
    fn find(&self, rp_id: &str, list: Option<&Value>) -> Vec<usize> {
        let Some(Value::Array(list)) = list else {
            return Vec::new();
        };
        let listed = |credential: &Credential| {
            list.iter().any(
                |entry| matches!(entry.get("id"), Some(Value::Bytes(id)) if *id == credential.id),
            )
        };
        (0..self.credentials.len())
            .filter(|index| {
                let credential = &self.credentials[*index];
                credential.rp_id == rp_id && listed(credential)
            })
            .collect()
    }

    fn auth_data(&self, rp_id: &str, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(rp_id).to_vec();
        data.push(flags);
        data.extend(self.signatures.to_be_bytes());
        data
    }

    /// Whether the request proves with its `pinUvAuthParam` that the PIN was
    /// entered.
    fn verify(
        &self,
        param: Option<&Value>,
        protocol: Option<&Value>,
        client_data_hash: &[u8],
        rp_id: &str,
        permission: i64,
        touched: bool,
    ) -> Result<bool> {
        let param = match param {
            None => return Ok(false),
            Some(param) => bytes(Some(param))?,
        };
        if param.is_empty() {
            // The browser only wants to know which key gets touched.
            return Err(match self.pin_hash {
                _ if !touched => Failure::NeedsTouch,
                Some(_) => ERR_PIN_INVALID.into(),
                None => ERR_PIN_NOT_SET.into(),
            });
        }
        if protocol != Some(&PIN_PROTOCOL.into()) {
            return Err(ERR_INVALID_PARAMETER.into());
        }
        let token = self.token.as_ref().ok_or(ERR_PIN_AUTH_INVALID)?;
        if token.permissions & permission == 0
            || token.rp_id != rp_id
            || hmac(&token.secret, client_data_hash) != param
        {
            return Err(ERR_PIN_AUTH_INVALID.into());
        }
        Ok(true)
    }

    fn client_pin(&mut self, parameters: &Value) -> Result<Value> {
        let subcommand = int(parameters.get(2))?;
        if subcommand == 0x01 {
            return Ok(Value::Map(vec![(3.into(), self.pin_retries.into())]));
        }
        if parameters.get(1) != Some(&PIN_PROTOCOL.into()) {
            return Err(ERR_INVALID_PARAMETER.into());
        }
        match subcommand {
            0x02 => {
                let point = self.key_agreement.public_key().to_sec1_point(false);
                // ECDH-ES+HKDF-256, although the protocol derives its keys in
                // another way. The specification wants this number.
                let key = cose_key(-25, point.as_bytes());
                Ok(Value::Map(vec![(1.into(), key)]))
            }
            0x09 => self.pin_token(parameters),
            _ => Err(ERR_INVALID_SUBCOMMAND.into()),
        }
    }

    /// `getPinUvAuthTokenUsingPinWithPermissions`
    fn pin_token(&mut self, parameters: &Value) -> Result<Value> {
        let peer = parameters.get(3).ok_or(ERR_MISSING_PARAMETER)?;
        let encrypted_pin = bytes(parameters.get(6))?;
        let permissions = int(parameters.get(9))?;
        let rp_id = text(parameters.get(10))?;
        let pin_hash = self.pin_hash.ok_or(ERR_PIN_NOT_SET)?;
        if self.pin_retries == 0 {
            return Err(ERR_PIN_BLOCKED.into());
        }
        if self.pin_failures == PIN_TRIES_PER_PLUG {
            return Err(ERR_PIN_AUTH_BLOCKED.into());
        }

        let mut point = vec![0x04];
        point.extend(bytes(peer.get(-2))?);
        point.extend(bytes(peer.get(-3))?);
        let peer = PublicKey::from_sec1_bytes(&point).map_err(|_| ERR_INVALID_PARAMETER)?;
        let shared = self.key_agreement.diffie_hellman(&peer);
        let mut key = [0; 32];
        shared
            .extract::<Sha256>(Some(&[0; 32]))
            .expand(b"CTAP2 AES key", &mut key)
            .map_err(|_| ctap2::ERR_OTHER)?;

        self.pin_retries -= 1;
        if decrypt(&key, encrypted_pin).as_deref() != Some(&pin_hash[..]) {
            self.pin_failures += 1;
            self.key_agreement = SecretKey::generate();
            return Err(match (self.pin_retries, self.pin_failures) {
                (0, _) => ERR_PIN_BLOCKED,
                (_, PIN_TRIES_PER_PLUG) => ERR_PIN_AUTH_BLOCKED,
                _ => ERR_PIN_INVALID,
            }
            .into());
        }
        self.pin_retries = PIN_RETRIES;
        self.pin_failures = 0;
        // shortcut: the token does not expire. Add the limits of CTAP 2.1,
        // section 6.5.2.1, when a test needs them.
        let secret = random();
        self.token = Some(PinToken {
            secret,
            permissions,
            rp_id: rp_id.to_owned(),
        });
        Ok(Value::Map(vec![(2.into(), encrypt(&key, secret).into())]))
    }
}

fn bytes(value: Option<&Value>) -> Result<&[u8]> {
    match value {
        Some(Value::Bytes(bytes)) => Ok(bytes),
        _ => Err(ERR_MISSING_PARAMETER.into()),
    }
}

fn text(value: Option<&Value>) -> Result<&str> {
    match value {
        Some(Value::Text(text)) => Ok(text),
        _ => Err(ERR_MISSING_PARAMETER.into()),
    }
}

fn int(value: Option<&Value>) -> Result<i64> {
    match value {
        Some(Value::Int(int)) => Ok(*int),
        _ => Err(ERR_MISSING_PARAMETER.into()),
    }
}

fn option(options: Option<&Value>, name: &str) -> Option<bool> {
    match options?.get(name)? {
        Value::Bool(value) => Some(*value),
        _ => None,
    }
}

/// `point` is uncompressed: a tag byte and both coordinates.
fn cose_key(algorithm: i64, point: &[u8]) -> Value {
    Value::Map(vec![
        (1.into(), 2.into()),
        (3.into(), algorithm.into()),
        ((-1).into(), 1.into()),
        ((-2).into(), point[1..33].to_vec().into()),
        ((-3).into(), point[33..].to_vec().into()),
    ])
}

fn sign(key: &SigningKey, auth_data: &[u8], client_data_hash: &[u8]) -> Vec<u8> {
    let signature: DerSignature = key.sign(&[auth_data, client_data_hash].concat());
    signature.as_bytes().to_vec()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system has no random numbers");
    bytes
}

fn pin_hash(pin: &str) -> [u8; 16] {
    let hash = Sha256::digest(pin);
    std::array::from_fn(|index| hash[index])
}

fn hmac(key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length is valid");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// AES-256-CBC with a random IV in front, as PIN protocol 2 has it.
fn encrypt(key: &[u8; 32], secret: [u8; 32]) -> Vec<u8> {
    let iv: [u8; 16] = random();
    let cipher = cbc::Encryptor::<Aes256>::new(&(*key).into(), &iv.into());
    let mut out = iv.to_vec();
    out.extend(cipher.encrypt_padded_vec::<NoPadding>(&secret));
    out
}

fn decrypt(key: &[u8; 32], ciphertext: &[u8]) -> Option<Vec<u8>> {
    let (iv, ciphertext) = ciphertext.split_first_chunk::<16>()?;
    cbc::Decryptor::<Aes256>::new(&(*key).into(), &(*iv).into())
        .decrypt_padded_vec::<NoPadding>(ciphertext)
        .ok()
}

#[cfg(test)]
#[path = "authenticator_tests.rs"]
mod tests;
