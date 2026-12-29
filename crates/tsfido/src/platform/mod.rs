//! What each system does its own way. Both sides have the same functions.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{StatusItem, look, native_window, present, start};

#[cfg(not(target_os = "macos"))]
mod other;
#[cfg(not(target_os = "macos"))]
pub use other::{StatusItem, look, native_window, present, start};
