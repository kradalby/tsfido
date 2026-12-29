//! Protocol and policy shared by the daemon and the agent. No I/O, no clock,
//! no threads: the state machines take events and the current time, and return
//! what to do.
//!
//! A request passes through the modules in this order:
//!
//! 1. The daemon feeds packets of the browser to [`ctaphid::Device`], which
//!    returns whole CTAP2 requests.
//! 2. [`wire`] carries them to the agent, and the answers back.
//! 3. The agent feeds them to [`ceremony::Ceremony`], which decides what may
//!    reach the key and what the popup asks. It uses [`classify`] and
//!    [`getinfo`]; the driver needs neither.
//! 4. The agent sends what was approved to the real key with
//!    [`ctaphid::Host`].

#![forbid(unsafe_code)]

pub mod cbor;
pub mod ceremony;
pub mod classify;
pub mod ctap2;
pub mod ctaphid;
pub mod getinfo;
pub mod wire;

#[cfg(test)]
mod fixtures;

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
