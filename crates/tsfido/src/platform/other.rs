//! Enough for the demo to run on Linux.

use std::thread;

use async_channel::Sender;
use gpui::{Window, WindowAppearance};
use tsfido_agent::{Agent, Config};

use crate::popup::Look;
use crate::shell::{Bridge, Event, Menu};
use crate::texts;

/// Prints the menu, and reads the clicks from standard input: `pause`, `quit`.
pub struct StatusItem;

impl StatusItem {
    #[expect(clippy::unnecessary_wraps, reason = "it can fail on macOS")]
    pub fn new(events: Sender<Event>) -> Option<Self> {
        thread::spawn(move || {
            for line in std::io::stdin().lines().map_while(Result::ok) {
                let _ = match line.trim() {
                    "pause" => events.try_send(Event::TogglePause),
                    "quit" => events.try_send(Event::Quit),
                    _ => Ok(()),
                };
            }
        });
        Some(StatusItem)
    }

    #[expect(clippy::unused_self, reason = "macOS needs it")]
    pub fn update(&self, menu: &Menu) {
        if let Some(problem) = &menu.problem {
            println!("menu: {problem}");
        }
        for (host, state) in &menu.hosts {
            println!("menu: {}", texts::host_line(host, state).0);
        }
    }
}

pub fn look(window: &Window) -> Look {
    Look::fixed(matches!(
        window.appearance(),
        WindowAppearance::Dark | WindowAppearance::VibrantDark
    ))
}

pub type NativeWindow = ();

pub fn native_window(_: &Window) -> NativeWindow {}

/// Shows the window, which here it already is.
pub fn present((): NativeWindow) {}

pub fn start(_: Config, _: Bridge) -> Result<Agent, String> {
    Err("security keys are supported on macOS only; try --demo".into())
}
