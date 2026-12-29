//! Tells the agent when the network changes.

use core_foundation::array::CFArray;
use core_foundation::runloop::{CFRunLoop, kCFRunLoopCommonModes};
use core_foundation::string::CFString;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};
use tsfido_agent::Agent;

/// The way to the internet, and the IPv4 address of each interface. The second
/// also shows that Tailscale came up, which leaves the first as it is. The
/// agent finds Tailscale by its IPv6 address, which can come later. Those of
/// other interfaces are left out: the one of `AirDrop` gets a new address each
/// time it wakes up.
const PATTERNS: [&str; 3] = [
    "State:/Network/Global/IPv[46]",
    "State:/Network/Interface/[^/]+/IPv4",
    "State:/Network/Interface/utun[0-9]+/IPv6",
];

/// Runs until the process ends.
pub fn watch(agent: Agent) -> Result<(), String> {
    let store = SCDynamicStoreBuilder::new("no.kradalby.tsfido")
        .callback_context(SCDynamicStoreCallBackContext {
            callout: changed,
            info: agent,
        })
        .build()
        .ok_or("cannot watch the network")?;
    let keys: CFArray<CFString> = CFArray::from_CFTypes(&[]);
    let patterns = CFArray::from_CFTypes(&PATTERNS.map(CFString::from_static_string));
    if !store.set_notification_keys(&keys, &patterns) {
        return Err("cannot watch the network".into());
    }
    let source = store
        .create_run_loop_source()
        .ok_or("cannot watch the network")?;
    // The run loop keeps the source, and the source keeps the store.
    // SAFETY: a constant of the system.
    #[allow(unsafe_code)]
    CFRunLoop::get_main().add_source(&source, unsafe { kCFRunLoopCommonModes });
    Ok(())
}

fn changed(_: SCDynamicStore, _: CFArray<CFString>, agent: &mut Agent) {
    agent.network_changed();
}
