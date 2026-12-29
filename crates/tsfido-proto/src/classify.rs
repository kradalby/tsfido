//! Decides what a CTAP2 request asks for, before the key sees it.
//!
//! [`classify`] reads a request as the daemon relayed it: a command byte and
//! its CBOR. It names the few requests that may reach the key and refuses all
//! others, also those that it cannot read with certainty. Forward the exact
//! bytes that were classified.

use std::fmt;

use crate::cbor::{self, Value};
use crate::ctap2;

/// The site that Chromium uses to ask for a touch from keys that have no
/// `authenticatorSelection`.
const DUMMY_RP_ID: &str = ".dummy";

const PERMISSION_MAKE_CREDENTIAL: i64 = 0x01;
const PERMISSION_GET_ASSERTION: i64 = 0x02;

/// A site: a domain of lowercase letter-digit-hyphen labels, as WebAuthn
/// clients send it. Punycode stays as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpId(String);

impl RpId {
    /// `None` when this is not such a domain.
    #[must_use]
    pub fn new(domain: &str) -> Option<Self> {
        let valid = domain.len() <= 253 && domain.split('.').all(is_label);
        valid.then(|| RpId(domain.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// What a person can approve for a site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    SignIn,
    Register,
}

impl Operation {
    // Offer only extensions the popup can explain for this operation.
    pub(crate) fn allows_extension(self, name: &Value) -> bool {
        let Value::Text(name) = name else {
            return false;
        };
        match self {
            // With hmac-secret and hmac-secret-mc, Chromium sends prf, which we refuse.
            Self::Register => matches!(
                name.as_str(),
                "credProtect" | "credBlob" | "minPinLength" | "hmac-secret" | "thirdPartyPayment"
            ),
            Self::SignIn => matches!(
                name.as_str(),
                "hmac-secret" | "credBlob" | "thirdPartyPayment"
            ),
        }
    }
}

/// Unknown parameters, options and extensions can change what a command does.
fn checked_map(
    value: Option<&Value>,
    allowed: impl Fn(&Value, &Value) -> bool,
) -> Result<&[(Value, Value)], Refusal> {
    match value {
        None => Ok(&[]),
        Some(Value::Map(entries)) if entries.iter().all(|(k, v)| allowed(k, v)) => Ok(entries),
        _ => Err(Refusal::Parameter),
    }
}

/// A request that may reach the key, most of them after an approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `getInfo`. Its reply goes through [`crate::getinfo::filter`].
    GetInfo,
    /// `clientPIN` for the retry counters or the key agreement.
    PinInfo,
    /// `getAssertion` that only tests which credentials exist.
    Probe { rp_id: RpId },
    /// `clientPIN` for a token that is bound to a site. A sign-in token has
    /// only that permission; a registration token may have both.
    Token {
        rp_id: RpId,
        operation: Operation,
        /// The key verifies the person itself, for example by fingerprint.
        built_in_uv: bool,
    },
    /// `clientPIN` for a token of CTAP 2.0, good for any site.
    LegacyToken,
    /// `getAssertion` that takes a touch.
    SignIn { rp_id: RpId, secret: bool },
    /// `makeCredential` that creates a passkey.
    Register { rp_id: RpId },
    /// `getNextAssertion`.
    NextAssertion,
    /// `selection`, or a `makeCredential` used only to collect a touch.
    Select {
        /// A key with built-in verification may ask for that, not for a touch.
        may_verify: bool,
    },
}

/// Why a request must not reach the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Empty,
    /// The command is not on the list.
    Command(u8),
    /// The `clientPIN` subcommand is not on the list.
    PinSubcommand,
    Cbor(cbor::Error),
    /// A parameter is missing, has the wrong type or is not allowed.
    Parameter,
    /// The site is not a valid domain.
    RpId,
    /// Chromium checks for old U2F credentials before registration.
    AppIdProbe,
    /// The token would have other permissions than sign-in and registration.
    Permissions,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Empty => f.write_str("empty request"),
            Refusal::Command(command) => write!(f, "command {command:#04x} is not allowed"),
            Refusal::PinSubcommand => f.write_str("clientPIN subcommand is not allowed"),
            Refusal::Cbor(error) => error.fmt(f),
            Refusal::Parameter => f.write_str("invalid parameter"),
            Refusal::RpId => f.write_str("the site is not a valid domain"),
            Refusal::AppIdProbe => f.write_str("U2F credentials are unavailable"),
            Refusal::Permissions => f.write_str("token permissions are not allowed"),
        }
    }
}

impl std::error::Error for Refusal {}

impl From<cbor::Error> for Refusal {
    fn from(error: cbor::Error) -> Self {
        Refusal::Cbor(error)
    }
}

/// Classifies a request without assuming any key capabilities.
///
/// # Errors
///
/// Answer [`Refusal::AppIdProbe`] with [`ctap2::ERR_NO_CREDENTIALS`] and
/// any other refusal with [`ctap2::ERR_OPERATION_DENIED`].
pub fn classify(request: &[u8]) -> Result<Request, Refusal> {
    classify_for_key(request, false)
}

pub(crate) fn classify_for_key(
    request: &[u8],
    empty_pin_selects: bool,
) -> Result<Request, Refusal> {
    let (command, parameters) = request.split_first().ok_or(Refusal::Empty)?;
    let without_parameters = |request| {
        if parameters.is_empty() {
            Ok(request)
        } else {
            Err(Refusal::Parameter)
        }
    };
    match *command {
        ctap2::GET_INFO => without_parameters(Request::GetInfo),
        ctap2::GET_NEXT_ASSERTION => without_parameters(Request::NextAssertion),
        ctap2::SELECTION => without_parameters(Request::Select { may_verify: false }),
        ctap2::MAKE_CREDENTIAL => make_credential(&cbor::decode(parameters)?, empty_pin_selects),
        ctap2::GET_ASSERTION => get_assertion(&cbor::decode(parameters)?),
        ctap2::CLIENT_PIN => client_pin(&cbor::decode(parameters)?),
        command => Err(Refusal::Command(command)),
    }
}

fn make_credential(parameters: &Value, empty_pin_selects: bool) -> Result<Request, Refusal> {
    // Enterprise attestation (0x0a) identifies the key.
    checked_map(Some(parameters), |k, _| {
        matches!(k, Value::Int(1..=9 | 0x0b))
    })?;
    let rp_id = text(parameters.get(2).and_then(|rp| rp.get("id")))?;
    checked_map(parameters.get(6), |key, _| {
        Operation::Register.allows_extension(key)
    })?;
    let options = options(parameters.get(7), &["rk", "up", "uv"])?;
    // A CTAP 2.0 key may check exclusions first. Selection names no site.
    let no_exclusions = parameters
        .get(5)
        .is_none_or(|value| matches!(value, Value::Array(entries) if entries.is_empty()));
    if rp_id == DUMMY_RP_ID && no_exclusions {
        return if options.contains(&("rk".into(), true.into())) {
            Err(Refusal::RpId)
        } else if options.contains(&("uv".into(), true.into())) {
            // The popup asks for a touch, not for a fingerprint.
            Err(Refusal::Parameter)
        } else {
            // An empty pinUvAuthParam asks for a touch and nothing else.
            // Without one, some keys always verify the person.
            Ok(Request::Select {
                may_verify: !has_empty_param(parameters.get(8))?,
            })
        };
    }
    let rp_id = RpId::new(rp_id).ok_or(Refusal::RpId)?;
    // CTAP 2.1 §6.1.2 stops after the touch with a PIN error on these keys.
    if empty_pin_selects && has_empty_param(parameters.get(8))? && no_exclusions {
        return Ok(Request::Select { may_verify: false });
    }
    Ok(Request::Register { rp_id })
}

fn get_assertion(parameters: &Value) -> Result<Request, Refusal> {
    checked_map(Some(parameters), |k, _| matches!(k, Value::Int(1..=7)))?;
    let site = text(parameters.get(1))?;
    let rp_id = RpId::new(site).ok_or(Refusal::RpId);
    let options = options(parameters.get(5), &["up", "uv"])?;
    let silent = options.contains(&("up".into(), false.into()))
        // The key then verifies the person itself, and that also counts as the
        // touch: the reply is a full sign-in.
        && !options.contains(&("uv".into(), true.into()))
        // An empty pinUvAuthParam makes the key wait for a touch.
        && !has_empty_param(parameters.get(6))?;
    if !silent {
        let extensions = checked_map(parameters.get(4), |key, _| {
            Operation::SignIn.allows_extension(key)
        })?;
        return Ok(Request::SignIn {
            rp_id: rp_id?,
            secret: !extensions.is_empty(),
        });
    }
    // A test for credentials needs no extensions. Older keys release an
    // hmac-secret without a touch. And it names the credentials, or the key
    // lists the accounts that it stores for the site.
    let names_credentials =
        matches!(parameters.get(3), Some(Value::Array(allowed)) if !allowed.is_empty());
    if parameters.get(4).is_some() || !names_credentials {
        return Err(Refusal::Parameter);
    }
    // Browsers probe the AppID URL for old U2F credentials. We hide U2F.
    if site
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
    {
        return Err(Refusal::AppIdProbe);
    }
    Ok(Request::Probe { rp_id: rp_id? })
}

fn client_pin(parameters: &Value) -> Result<Request, Refusal> {
    checked_map(Some(parameters), |k, _| {
        matches!(k, Value::Int(1..=6 | 9 | 0x0a))
    })?;
    let Some(Value::Int(subcommand)) = parameters.get(2) else {
        return Err(Refusal::Parameter);
    };
    let permissions = parameters.get(9);
    let rp_id = parameters.get(10);
    match *subcommand {
        // getPINRetries, getKeyAgreement, getUVRetries
        0x01 | 0x02 | 0x07 => Ok(Request::PinInfo),
        // getPinToken. The specification forbids both parameters here, and the
        // popup says that the token is valid for any site.
        0x05 if permissions.is_none() && rp_id.is_none() => Ok(Request::LegacyToken),
        0x05 => Err(Refusal::Parameter),
        // getPinUvAuthTokenUsingUvWithPermissions and ...UsingPin...
        0x06 | 0x09 => {
            let Some(Value::Int(permissions)) = permissions else {
                return Err(Refusal::Parameter);
            };
            let operation = match *permissions {
                PERMISSION_GET_ASSERTION => Operation::SignIn,
                permissions
                    if permissions & !PERMISSION_GET_ASSERTION == PERMISSION_MAKE_CREDENTIAL =>
                {
                    Operation::Register
                }
                _ => return Err(Refusal::Permissions),
            };
            Ok(Request::Token {
                rp_id: RpId::new(text(rp_id)?).ok_or(Refusal::RpId)?,
                operation,
                built_in_uv: *subcommand == 0x06,
            })
        }
        _ => Err(Refusal::PinSubcommand),
    }
}

fn text(value: Option<&Value>) -> Result<&str, Refusal> {
    match value {
        Some(Value::Text(text)) => Ok(text),
        _ => Err(Refusal::Parameter),
    }
}

/// Whether a `pinUvAuthParam` is there and empty.
fn has_empty_param(value: Option<&Value>) -> Result<bool, Refusal> {
    match value {
        None => Ok(false),
        Some(Value::Bytes(param)) => Ok(param.is_empty()),
        Some(_) => Err(Refusal::Parameter),
    }
}

fn options<'a>(value: Option<&'a Value>, names: &[&str]) -> Result<&'a [(Value, Value)], Refusal> {
    checked_map(value, |key, value| {
        matches!(key, Value::Text(name) if names.contains(&name.as_str()))
            && matches!(value, Value::Bool(_))
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::fixtures::{self, map};

    fn rp(domain: &str) -> RpId {
        RpId::new(domain).unwrap()
    }

    fn assertion_request(secret: bool) -> Request {
        Request::SignIn {
            rp_id: rp("example.com"),
            secret,
        }
    }

    fn select(may_verify: bool) -> Request {
        Request::Select { may_verify }
    }

    /// `getAssertion` for one credential of example.com, with the given extra
    /// parameters.
    fn assertion(extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut entries = vec![
            (1.into(), "example.com".into()),
            (2.into(), vec![0; 32].into()),
            (3.into(), Value::Array(vec![map([])])),
        ];
        entries.extend(extra);
        fixtures::request(ctap2::GET_ASSERTION, &Value::Map(entries))
    }

    fn options(options: Value) -> (Value, Value) {
        (5.into(), options)
    }

    fn token(subcommand: i64, extra: Vec<(Value, Value)>) -> Vec<u8> {
        let mut entries = vec![(1.into(), 2.into()), (2.into(), subcommand.into())];
        entries.extend(extra);
        fixtures::request(ctap2::CLIENT_PIN, &Value::Map(entries))
    }

    fn site_token(subcommand: i64, permissions: i64, rp_id: &str) -> Vec<u8> {
        token(
            subcommand,
            vec![(9.into(), permissions.into()), (10.into(), rp_id.into())],
        )
    }

    #[test]
    fn commands_without_parameters() {
        assert_eq!(classify(&[0x04]), Ok(Request::GetInfo));
        assert_eq!(classify(&[0x08]), Ok(Request::NextAssertion));
        assert_eq!(classify(&[0x0b]), Ok(select(false)));
        for command in [0x04, 0x08, 0x0b] {
            assert_eq!(classify(&[command, 0xa0]), Err(Refusal::Parameter));
        }
    }

    #[test]
    fn everything_else_is_refused() {
        assert_eq!(classify(&[]), Err(Refusal::Empty));
        let allowed = [0x01, 0x02, 0x04, 0x06, 0x08, 0x0b];
        for command in (0..=0xff).filter(|command| !allowed.contains(command)) {
            assert_eq!(classify(&[command]), Err(Refusal::Command(command)));
            assert_eq!(classify(&[command, 0xa0]), Err(Refusal::Command(command)));
        }
    }

    #[test]
    fn unknown_parameters_are_refused() {
        for (cbor, unknown) in [
            (fixtures::make_credential("example.com"), 0x0c),
            (fixtures::dummy(), 0x0c),
            (fixtures::get_assertion("example.com"), 0x08),
            (fixtures::probe("example.com"), 0x08),
            (fixtures::pin_retries(), 0x07),
            (fixtures::pin_retries(), 0x08),
            (fixtures::pin_token("example.com", 2), 0x0b),
        ] {
            for key in [0.into(), unknown.into(), 0x40.into(), "unknown".into()] {
                let Value::Map(mut fields) = cbor::decode(&cbor[1..]).unwrap() else {
                    unreachable!()
                };
                fields.push((key, true.into()));
                let request = fixtures::request(cbor[0], &Value::Map(fields));
                assert_eq!(
                    classify(&request),
                    Err(Refusal::Parameter),
                    "{request:02x?}"
                );
            }
        }
    }

    #[test]
    fn registration_can_ask_for_an_attestation_format() {
        let registration = Value::Map(vec![
            (2.into(), map([("id", "example.com".into())])),
            (
                7.into(),
                map([
                    ("rk", true.into()),
                    ("up", true.into()),
                    ("uv", true.into()),
                ]),
            ),
            (0x0b.into(), Value::Array(vec!["packed".into()])),
        ]);
        assert_eq!(
            classify(&fixtures::request(ctap2::MAKE_CREDENTIAL, &registration)),
            Ok(Request::Register {
                rp_id: rp("example.com")
            })
        );
    }

    #[test]
    fn unknown_options_are_refused() {
        for options in [
            map([("cleanUpAllowed", true.into())]),
            map([("unknown", true.into())]),
            map([("uv", 1.into())]),
            Value::Map(vec![(1.into(), true.into())]),
        ] {
            let registration = Value::Map(vec![
                (2.into(), map([("id", "example.com".into())])),
                (7.into(), options.clone()),
            ]);
            assert_eq!(
                classify(&fixtures::request(ctap2::MAKE_CREDENTIAL, &registration)),
                Err(Refusal::Parameter)
            );
            assert_eq!(
                classify(&assertion(vec![(5.into(), options)])),
                Err(Refusal::Parameter)
            );
        }
    }

    #[test]
    fn requests_of_chromium() {
        use fixtures as f;
        let cases = [
            (
                "sign-in",
                f::get_assertion("example.com"),
                Ok(assertion_request(false)),
            ),
            (
                "probe",
                f::probe("example.com"),
                Ok(Request::Probe {
                    rp_id: rp("example.com"),
                }),
            ),
            (
                "registration",
                f::make_credential("example.com"),
                Ok(Request::Register {
                    rp_id: rp("example.com"),
                }),
            ),
            ("dummy", f::dummy(), Ok(select(false))),
            ("PIN retries", f::pin_retries(), Ok(Request::PinInfo)),
            ("UV retries", token(7, vec![]), Ok(Request::PinInfo)),
            ("key agreement", f::key_agreement(), Ok(Request::PinInfo)),
            ("legacy token", f::legacy_token(), Ok(Request::LegacyToken)),
            (
                "sign-in token",
                f::pin_token("example.com", 2),
                Ok(Request::Token {
                    rp_id: rp("example.com"),
                    operation: Operation::SignIn,
                    built_in_uv: false,
                }),
            ),
            (
                "registration token",
                f::pin_token("example.com", 3),
                Ok(Request::Token {
                    rp_id: rp("example.com"),
                    operation: Operation::Register,
                    built_in_uv: false,
                }),
            ),
            (
                "UV token",
                site_token(6, 1, "example.com"),
                Ok(Request::Token {
                    rp_id: rp("example.com"),
                    operation: Operation::Register,
                    built_in_uv: true,
                }),
            ),
        ];
        for (name, request, want) in cases {
            assert_eq!(classify(&request), want, "{name}");
        }
    }

    #[test]
    fn only_a_silent_assertion_is_a_probe() {
        let param = |bytes: Vec<u8>| (6.into(), bytes.into());
        let up = |up: bool| options(map([("up", up.into())]));
        let up_uv = |up: bool, uv: bool| options(map([("up", up.into()), ("uv", uv.into())]));
        let extensions = || (4.into(), map([("hmac-secret", map([]))]));
        let probe = || {
            Ok(Request::Probe {
                rp_id: rp("example.com"),
            })
        };
        let sign_in = || Ok(assertion_request(false));
        let cases = [
            ("no options", vec![], sign_in()),
            (
                "empty options",
                vec![options(Value::Map(vec![]))],
                sign_in(),
            ),
            ("up", vec![up(true)], sign_in()),
            ("no up", vec![up(false)], probe()),
            ("no up, no uv", vec![up_uv(false, false)], probe()),
            ("no up, token", vec![up(false), param(vec![0; 16])], probe()),
            (
                "uv without up is a sign-in",
                vec![up_uv(false, true)],
                sign_in(),
            ),
            (
                "empty token waits for a touch",
                vec![up(false), param(vec![])],
                sign_in(),
            ),
            (
                "a probe with extensions",
                vec![up(false), extensions()],
                Err(Refusal::Parameter),
            ),
            (
                "a probe with a token and extensions",
                vec![up(false), param(vec![0; 16]), extensions()],
                Err(Refusal::Parameter),
            ),
            (
                "a sign-in with extensions",
                vec![up(true), extensions()],
                Ok(assertion_request(true)),
            ),
            ("empty extensions", vec![(4.into(), map([]))], sign_in()),
            (
                "extensions are not a map",
                vec![(4.into(), true.into())],
                Err(Refusal::Parameter),
            ),
            (
                "up is not a boolean",
                vec![options(map([("up", 0.into())]))],
                Err(Refusal::Parameter),
            ),
            (
                "uv is not a boolean",
                vec![options(map([("up", false.into()), ("uv", 1.into())]))],
                Err(Refusal::Parameter),
            ),
            (
                "options are not a map",
                vec![options(false.into())],
                Err(Refusal::Parameter),
            ),
            (
                "token is not bytes",
                vec![up(false), (6.into(), "".into())],
                Err(Refusal::Parameter),
            ),
        ];
        for (name, extra, want) in cases {
            assert_eq!(classify(&assertion(extra)), want, "{name}");
        }
    }

    #[test]
    fn a_probe_names_its_credentials() {
        let silent = options(map([("up", false.into())]));
        for allowed in [
            None,
            Some(Value::Array(vec![])),
            Some(map([])),
            Some(1.into()),
        ] {
            let mut entries = vec![(1.into(), "example.com".into())];
            entries.extend(allowed.map(|allowed| (3.into(), allowed)));
            entries.push(silent.clone());
            let request = fixtures::request(ctap2::GET_ASSERTION, &Value::Map(entries));
            assert_eq!(classify(&request), Err(Refusal::Parameter));
        }
    }

    #[test]
    fn registration_extensions_must_be_a_map() {
        for site in [".dummy", "example.com"] {
            let registration = Value::Map(vec![
                (2.into(), map([("id", site.into())])),
                (6.into(), true.into()),
            ]);
            assert_eq!(
                classify(&fixtures::request(ctap2::MAKE_CREDENTIAL, &registration)),
                Err(Refusal::Parameter)
            );
        }
    }

    #[test]
    fn enterprise_attestation_is_refused() {
        let registration = Value::Map(vec![
            (2.into(), map([("id", "example.com".into())])),
            (10.into(), 1.into()),
        ]);
        assert_eq!(
            classify(&fixtures::request(ctap2::MAKE_CREDENTIAL, &registration)),
            Err(Refusal::Parameter)
        );
    }

    #[test]
    fn dummy_is_only_a_registration_without_resident_key() {
        let with = |extra: Vec<(Value, Value)>| {
            let mut entries = vec![(2.into(), map([("id", ".dummy".into())]))];
            entries.extend(extra);
            fixtures::request(ctap2::MAKE_CREDENTIAL, &Value::Map(entries))
        };
        let registration = |rk: Value| with(vec![(7.into(), map([("rk", rk)]))]);
        for extra in [
            (6.into(), map([("hmac-secret-mc", map([]))])),
            (7.into(), map([("uv", true.into())])),
            (10.into(), 2.into()),
        ] {
            assert_eq!(classify(&with(vec![extra])), Err(Refusal::Parameter));
        }
        let extensions = (6.into(), map([("hmac-secret", true.into())]));
        assert_eq!(classify(&with(vec![extensions.clone()])), Ok(select(true)));
        assert_eq!(
            classify(&with(vec![extensions, (8.into(), vec![].into())])),
            Ok(select(false))
        );
        assert_eq!(classify(&registration(false.into())), Ok(select(true)));
        for (param, want) in [
            (vec![].into(), Ok(select(false))),
            (vec![0; 16].into(), Ok(select(true))),
            ("".into(), Err(Refusal::Parameter)),
        ] {
            assert_eq!(classify(&with(vec![(8.into(), param)])), want);
        }
        assert_eq!(classify(&registration(true.into())), Err(Refusal::RpId));
        assert_eq!(classify(&registration(1.into())), Err(Refusal::Parameter));
        for request in [
            fixtures::get_assertion(".dummy"),
            fixtures::probe(".dummy"),
            site_token(9, 1, ".dummy"),
        ] {
            assert_eq!(classify(&request), Err(Refusal::RpId));
        }
    }

    #[test]
    fn pin_tokens() {
        for subcommand in [6, 9] {
            for permissions in [0, 4, 5, 0x10, 0x12, 0x40, 0x43, -1, i64::MIN, i64::MAX] {
                assert_eq!(
                    classify(&site_token(subcommand, permissions, "example.com")),
                    Err(Refusal::Permissions),
                    "{permissions}"
                );
            }
            let without_site = token(subcommand, vec![(9.into(), 2.into())]);
            assert_eq!(classify(&without_site), Err(Refusal::Parameter));
            let without_permissions = token(subcommand, vec![(10.into(), "example.com".into())]);
            assert_eq!(classify(&without_permissions), Err(Refusal::Parameter));
        }
        for extra in [(9.into(), 2.into()), (10.into(), "example.com".into())] {
            assert_eq!(classify(&token(5, vec![extra])), Err(Refusal::Parameter));
        }
        // setPIN, changePIN and numbers that do not exist.
        for subcommand in [0, 3, 4, 8, 10, -1] {
            assert_eq!(
                classify(&token(subcommand, vec![])),
                Err(Refusal::PinSubcommand)
            );
        }
        let no_subcommand = fixtures::request(ctap2::CLIENT_PIN, &Value::Map(vec![]));
        assert_eq!(classify(&no_subcommand), Err(Refusal::Parameter));
    }

    #[test]
    fn rp_id_must_be_a_domain() {
        let long_label = "a".repeat(64);
        let long_domain = ["a".repeat(63).as_str(); 4].join(".");
        for bad in [
            "",
            ".",
            "example.com.",
            ".example.com",
            "a..b",
            "Example.com",
            "exämple.com",
            "example.com\n",
            "example.com/",
            "https://example.com",
            "example.com:443",
            "ex ample.com",
            "-a.com",
            "a-.com",
            "a_b.com",
            "[::1]",
            "example\u{202e}.com",
            "example.com\0",
            &long_label,
            &long_domain,
        ] {
            assert_eq!(RpId::new(bad), None, "{bad:?}");
            assert_eq!(classify(&fixtures::get_assertion(bad)), Err(Refusal::RpId));
            assert_eq!(
                classify(&fixtures::make_credential(bad)),
                Err(Refusal::RpId)
            );
            assert_eq!(classify(&site_token(9, 2, bad)), Err(Refusal::RpId));
        }
        for good in [
            "localhost",
            "example.com",
            "xn--exmple-cua.com",
            "a-b.1.example",
            "a--b.no",
        ] {
            assert_eq!(RpId::new(good).unwrap().as_str(), good);
        }
    }

    #[test]
    fn the_site_must_be_there_and_be_text() {
        for (command, parameters) in [
            (ctap2::GET_ASSERTION, Value::Map(vec![])),
            (
                ctap2::GET_ASSERTION,
                Value::Map(vec![(1.into(), vec![b'a'].into())]),
            ),
            (
                ctap2::GET_ASSERTION,
                Value::Array(vec!["example.com".into()]),
            ),
            (ctap2::MAKE_CREDENTIAL, Value::Map(vec![])),
            (
                ctap2::MAKE_CREDENTIAL,
                Value::Map(vec![(2.into(), "example.com".into())]),
            ),
            (
                ctap2::MAKE_CREDENTIAL,
                Value::Map(vec![(2.into(), map([("name", "example.com".into())]))]),
            ),
        ] {
            assert_eq!(
                classify(&fixtures::request(command, &parameters)),
                Err(Refusal::Parameter)
            );
        }
    }

    /// Each of these could make the popup and the key read different sites.
    #[test]
    fn ambiguous_cbor_is_refused() {
        let cases: &[(&str, &[u8], cbor::Error)] = &[
            (
                "two sites",
                b"\x02\xa2\x01\x61a\x01\x61b",
                cbor::Error::DuplicateKey,
            ),
            (
                "two sites in rp",
                b"\x01\xa1\x02\xa2\x62id\x61a\x62id\x61b",
                cbor::Error::DuplicateKey,
            ),
            (
                "padded key",
                b"\x02\xa2\x01\x61a\x18\x01\x61b",
                cbor::Error::NotCanonical,
            ),
            (
                "padded length",
                b"\x02\xa1\x01\x78\x01a",
                cbor::Error::NotCanonical,
            ),
            (
                "unsorted keys",
                b"\x02\xa2\x02\x40\x01\x61a",
                cbor::Error::NotCanonical,
            ),
            (
                "second request behind",
                b"\x02\xa1\x01\x61a\xa1\x01\x61b",
                cbor::Error::TrailingBytes,
            ),
            ("no parameters", b"\x02", cbor::Error::Truncated),
        ];
        for (name, request, want) in cases {
            assert_eq!(classify(request), Err(Refusal::Cbor(*want)), "{name}");
        }
    }

    proptest! {
        #[test]
        fn never_panics(request in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = classify(&request);
        }

        /// Reaches deeper than random bytes: one byte of a valid request
        /// changes.
        #[test]
        fn never_panics_on_damaged_requests(index in 0usize..9, at in any::<proptest::sample::Index>(), byte in any::<u8>()) {
            let mut request = fixtures::all().swap_remove(index);
            let at = at.index(request.len());
            request[at] = byte;
            let _ = classify(&request);
        }
    }
}
