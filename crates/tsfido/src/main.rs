//! macOS menu bar agent. It also builds on Linux, where only `--demo` works, so
//! that everything outside `platform` is tested there.

mod assets;
mod demo;
mod platform;
mod popup;
mod shell;
mod texts;

use std::path::PathBuf;
use std::process::ExitCode;

use gpui::{App, QuitMode, WindowingRequest};
use tsfido_agent::{Agent, Config};

use crate::shell::{Bridge, Command, Event, Shell};

const USAGE: &str = "\
Usage: tsfido [options]

Lends the security key of this Mac to the hosts of the configuration.

  --config <file>  read the hosts from here
                   (default: ~/.config/tsfido/config.toml)
  --demo           show made-up hosts and popups; uses no network and no key
";

#[derive(Debug, Default, PartialEq, Eq)]
struct Arguments {
    config: Option<PathBuf>,
    demo: bool,
}

/// `None` when the user asks for help.
fn parse(mut arguments: impl Iterator<Item = String>) -> Result<Option<Arguments>, String> {
    let mut parsed = Arguments::default();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--help" | "-h" => return Ok(None),
            "--demo" => parsed.demo = true,
            "--config" => {
                let file = arguments.next().ok_or("--config needs a value")?;
                parsed.config = Some(file.into());
            }
            _ => return Err(format!("unknown argument {argument:?}")),
        }
    }
    Ok(Some(parsed))
}

/// Prints the warnings of the libraries. launchd writes them to a file.
struct Stderr;

impl log::Log for Stderr {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        eprintln!("{}: {}", record.level(), record.args());
    }

    fn flush(&self) {}
}

fn start_agent(config: Option<PathBuf>, bridge: Bridge) -> Result<Agent, String> {
    let path = config
        .or_else(Config::default_path)
        .ok_or("there is no home directory; use --config")?;
    let config = Config::load(&path).map_err(|error| error.to_string())?;
    platform::start(config, bridge)
}

fn launch(arguments: Arguments, cx: &mut App) {
    let (events, received) = async_channel::unbounded();
    let Some(status_item) = platform::StatusItem::new(events.clone()) else {
        log::error!("the menu bar has no room for this app");
        return cx.quit();
    };
    let command: Box<dyn Fn(Command)> = if arguments.demo {
        demo::start(events)
    } else {
        match start_agent(arguments.config, Bridge(events.clone())) {
            Ok(agent) => {
                let sleeper = agent.clone();
                cx.on_system_sleep(move |_| sleeper.slept()).detach();
                let sleeper = agent.clone();
                cx.on_system_wake(move |_| {
                    // Again, because the first notice may have come too late.
                    sleeper.slept();
                    sleeper.network_changed();
                })
                .detach();
                Box::new(move |command| match command {
                    Command::Pause => agent.pause(),
                    Command::Resume => agent.resume(),
                })
            }
            // Nobody sees the output of a menu bar app, so the menu says it.
            Err(problem) => {
                log::error!("{problem}");
                let _ = events.try_send(Event::Problem(problem));
                Box::new(|_| {})
            }
        }
    };
    let mut shell = Shell::new(status_item, command);
    cx.spawn(async move |cx| {
        while let Ok(event) = received.recv().await {
            shell.handle(event, cx).await;
        }
    })
    .detach();
}

fn main() -> ExitCode {
    log::set_max_level(log::LevelFilter::Warn);
    let _ = log::set_logger(&Stderr);
    let arguments = match parse(std::env::args().skip(1)) {
        Ok(Some(arguments)) => arguments,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            eprintln!("tsfido: {error}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    let mut app = gpui_platform::application()
        .with_assets(assets::Assets)
        // The popup is the only window, and it comes and goes.
        .with_quit_mode(QuitMode::Explicit);
    if cfg!(target_os = "macos") {
        // ActivationPolicy::Accessory before launch. GPUI's default overrides
        // LSUIElement and would flash a Dock icon. Windows still work.
        app = app.with_windowing(WindowingRequest::Headless);
    }
    app.run(move |cx| launch(arguments, cx));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(arguments: &[&str]) -> Result<Option<Arguments>, String> {
        parse(arguments.iter().map(ToString::to_string))
    }

    #[test]
    fn arguments() {
        assert_eq!(parse_all(&[]), Ok(Some(Arguments::default())));
        assert_eq!(
            parse_all(&["--demo", "--config", "x.toml"]),
            Ok(Some(Arguments {
                config: Some("x.toml".into()),
                demo: true,
            }))
        );
        assert_eq!(parse_all(&["--demo", "--help"]), Ok(None));
        assert!(parse_all(&["--config"]).is_err());
        assert!(parse_all(&["demo"]).is_err());
    }
}
