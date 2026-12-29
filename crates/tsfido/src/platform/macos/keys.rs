//! Security keys: `hidapi` to talk to one, `IOKit` notifications to learn that
//! one is plugged in or unplugged.
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_void};
use std::io;
use std::time::Duration;

use hidapi::{HidApi, HidDevice};
use objc2_core_foundation::{
    CFDictionary, CFMutableDictionary, CFNumber, CFRetained, CFRunLoop, CFString,
    kCFRunLoopCommonModes,
};
use objc2_io_kit::{
    IOIteratorNext, IONotificationPort, IONotificationPortRef, IOObjectRelease,
    IORegistryEntryCreateCFProperty, IORegistryEntryGetRegistryEntryID,
    IOServiceAddMatchingNotification, IOServiceMatching, io_iterator_t, io_service_t,
    kIOFirstMatchNotification, kIOHIDDeviceKey, kIOHIDDeviceUsagePageKey,
    kIOHIDMaxInputReportSizeKey, kIOHIDMaxOutputReportSizeKey, kIOReturnSuccess,
    kIOTerminatedNotification,
};
use tsfido_agent::{Agent, KeyBackend, KeyHandle, KeyId, Packet, REPORT_SIZE, read_report};

const FIDO_USAGE_PAGE: i32 = 0xF1D0;
/// `kIOMainPortDefault`.
const MAIN_PORT: u32 = 0;

/// Opens keys. The [`KeyId`] is the registry entry ID of the `IOKit` service.
#[derive(Default)]
pub struct Keys {
    /// Made for the first request, on the thread that uses it.
    api: Option<HidApi>,
}

impl KeyBackend for Keys {
    fn open(&mut self, key: KeyId) -> io::Result<Box<dyn KeyHandle>> {
        let api = match self.api.take() {
            Some(api) => api,
            None => HidApi::new().map_err(io::Error::other)?,
        };
        // How hidapi names devices on macOS.
        let path = CString::new(format!("DevSrvsID:{}", key.0))?;
        let device = self.api.insert(api).open_path(&path);
        Ok(Box::new(Key(device.map_err(io::Error::other)?)))
    }
}

struct Key(HidDevice);

impl KeyHandle for Key {
    fn write(&mut self, report: &Packet) -> io::Result<()> {
        let mut numbered = [0; REPORT_SIZE + 1];
        numbered[1..].copy_from_slice(report);
        self.0.write(&numbered).map_err(io::Error::other)?;
        Ok(())
    }

    fn read(&mut self, timeout: Duration) -> io::Result<Option<Packet>> {
        // Rounded up, since 0 does not wait at all.
        let millis = i32::try_from(timeout.as_millis() + 1).unwrap_or(i32::MAX);
        // One more than there may be, or a longer report would look right.
        let mut buffer = [0; REPORT_SIZE + 1];
        match self.0.read_timeout(&mut buffer, millis) {
            Ok(0) => Ok(None),
            Ok(len) => read_report(&buffer[..len]).map(Some),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

/// Reports the keys that are plugged in, and from then on each change. Runs
/// until the process ends.
pub fn watch(agent: Agent) -> Result<(), String> {
    let port = IONotificationPort::create(MAIN_PORT);
    if port.is_null() {
        return Err("IOKit has no notification port".into());
    }
    // SAFETY: the port was just created and is never destroyed.
    let source = unsafe { IONotificationPort::run_loop_source(port) };
    let run_loop = CFRunLoop::main().ok_or("there is no main run loop")?;
    // SAFETY: a constant of the system.
    run_loop.add_source(source.as_deref(), unsafe { kCFRunLoopCommonModes });

    let agent: *mut c_void = Box::into_raw(Box::new(agent)).cast();
    // SAFETY: a valid C string. The dictionary has strings as keys, and any
    // object as value.
    let fido = unsafe { IOServiceMatching(kIOHIDDeviceKey.as_ptr()) }
        .map(|matching| unsafe {
            CFRetained::cast_unchecked::<CFMutableDictionary<CFString, CFNumber>>(matching)
        })
        .ok_or("IOKit has no memory")?;
    fido.set(
        &CFString::from_static_str(usage_page_key()),
        &CFNumber::new_i32(FIDO_USAGE_PAGE),
    );
    // SAFETY: a dictionary is a dictionary, whatever its contents.
    let fido = unsafe { CFRetained::cast_unchecked::<CFDictionary>(fido) };
    // SAFETY: a valid C string. The mutable dictionary is also a dictionary.
    let any = unsafe {
        IOServiceMatching(kIOHIDDeviceKey.as_ptr())
            .map(|matching| CFRetained::cast_unchecked::<CFDictionary>(matching))
            .ok_or("IOKit has no memory")?
    };

    // The properties of a device may be gone when it is, so this one matches
    // all HID devices. The agent ignores those that it does not know.
    subscribe(port, kIOTerminatedNotification, any, unplugged, agent)?;
    subscribe(port, kIOFirstMatchNotification, fido, plugged, agent)
}

fn usage_page_key() -> &'static str {
    kIOHIDDeviceUsagePageKey.to_str().unwrap_or_default()
}

type Callback = unsafe extern "C-unwind" fn(*mut c_void, io_iterator_t);

fn subscribe(
    port: IONotificationPortRef,
    kind: &CStr,
    matching: CFRetained<CFDictionary>,
    callback: Callback,
    agent: *mut c_void,
) -> Result<(), String> {
    let mut iterator = 0;
    // SAFETY: the port is valid, `kind` is a C string that is only read, and
    // `agent` lives as long as the process, as the callbacks need.
    let result = unsafe {
        IOServiceAddMatchingNotification(
            port,
            kind.as_ptr().cast_mut().cast(),
            Some(matching),
            Some(callback),
            agent,
            &raw mut iterator,
        )
    };
    if result != kIOReturnSuccess {
        return Err(format!("cannot watch for security keys: {result:#x}"));
    }
    // Reports what is there already. IOKit sends notifications only after the
    // iterator was emptied.
    // SAFETY: the same arguments that IOKit will use.
    unsafe { callback(agent, iterator) };
    Ok(())
}

unsafe extern "C-unwind" fn plugged(agent: *mut c_void, iterator: io_iterator_t) {
    // SAFETY: `watch` made this pointer and never frees it.
    let agent = unsafe { &*agent.cast::<Agent>() };
    for_each_key(iterator, |key, service| {
        let sizes = [kIOHIDMaxInputReportSizeKey, kIOHIDMaxOutputReportSizeKey]
            .map(|name| number(service, name));
        // Opening it could still work, but the reports would not fit.
        if sizes.into_iter().flatten().any(|size| size != REPORT_SIZE) {
            log::warn!("ignored a security key with reports of {sizes:?} bytes");
        } else {
            agent.key_plugged(key);
        }
    });
}

unsafe extern "C-unwind" fn unplugged(agent: *mut c_void, iterator: io_iterator_t) {
    // SAFETY: `watch` made this pointer and never frees it.
    let agent = unsafe { &*agent.cast::<Agent>() };
    for_each_key(iterator, |key, _| agent.key_unplugged(key));
}

/// A property of a device. `None` when it is unknown.
fn number(service: io_service_t, name: &CStr) -> Option<usize> {
    let name = CFString::from_str(name.to_str().ok()?);
    // SAFETY: a valid service and key. The default allocator is `None`.
    let value = unsafe { IORegistryEntryCreateCFProperty(service, Some(&name), None, 0) }?;
    let value = value.downcast_ref::<CFNumber>()?.as_i64()?;
    usize::try_from(value).ok()
}

fn for_each_key(iterator: io_iterator_t, report: impl Fn(KeyId, io_service_t)) {
    loop {
        let service = IOIteratorNext(iterator);
        if service == 0 {
            return;
        }
        let mut id = 0;
        // SAFETY: a valid service, and a valid place for the result.
        let result = unsafe { IORegistryEntryGetRegistryEntryID(service, &raw mut id) };
        if result == kIOReturnSuccess {
            report(KeyId(id), service);
        }
        IOObjectRelease(service);
    }
}
