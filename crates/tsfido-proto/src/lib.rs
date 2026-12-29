//! Protocol and policy shared by the daemon and the agent. No I/O, no clock,
//! no threads: the state machines take events and the current time, and return
//! what to do.

#![forbid(unsafe_code)]

pub mod cbor;
pub mod ctap2;
pub mod ctaphid;
pub mod wire;

/// Port the daemon listens on and the agent dials, unless configured.
pub const DEFAULT_PORT: u16 = 7717;

/// Tailscale grant capability a peer needs to attach a key.
pub const CAPABILITY: &str = "kradalby.no/cap/tsfido";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_has_the_form_tailscale_requires() {
        let (domain, name) = CAPABILITY.split_once('/').unwrap();
        assert!(domain.contains('.'));
        assert_ne!(name, "");
        assert!(!CAPABILITY.contains("://"));
    }
}
