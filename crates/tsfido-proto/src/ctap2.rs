//! Numbers of the CTAP2 specification that more than one part needs.

/// authenticatorMakeCredential
pub const MAKE_CREDENTIAL: u8 = 0x01;
/// authenticatorGetAssertion
pub const GET_ASSERTION: u8 = 0x02;
/// authenticatorGetInfo
pub const GET_INFO: u8 = 0x04;
/// authenticatorClientPIN
pub const CLIENT_PIN: u8 = 0x06;
/// authenticatorGetNextAssertion
pub const GET_NEXT_ASSERTION: u8 = 0x08;
/// authenticatorSelection
pub const SELECTION: u8 = 0x0b;

pub const OK: u8 = 0x00;
pub const ERR_INVALID_CREDENTIAL: u8 = 0x22;
pub const ERR_OPERATION_DENIED: u8 = 0x27;
pub const ERR_KEEPALIVE_CANCEL: u8 = 0x2d;
pub const ERR_NO_CREDENTIALS: u8 = 0x2e;
pub const ERR_USER_ACTION_TIMEOUT: u8 = 0x2f;
pub const ERR_NOT_ALLOWED: u8 = 0x30;
pub const ERR_OTHER: u8 = 0x7f;
