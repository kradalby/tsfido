//! The parts that only macOS has. `unsafe` is allowed in the modules that call
//! `IOKit` and `AppKit`.

mod keys;
mod network;
mod panel;
mod status_item;

use tsfido_agent::{Agent, Config, Interface, Options};

pub use panel::{look, native_window, present};
pub use status_item::StatusItem;

use crate::shell::Bridge;

/// Starts the agent, and tells it about keys and the network. Call it on the
/// main thread: the notifications arrive in its run loop.
pub fn start(config: Config, bridge: Bridge) -> Result<Agent, String> {
    let options = Options {
        hosts: config.hosts,
        interface: Interface::Tailscale,
        observer: None,
    };
    let agent =
        Agent::start(options, keys::Keys::default(), bridge).map_err(|error| error.to_string())?;
    keys::watch(agent.clone())?;
    network::watch(agent.clone())?;
    // Not before: the menu of an app that failed to start has no way to stop
    // the agent.
    agent.resume();
    Ok(agent)
}
