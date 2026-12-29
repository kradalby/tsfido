//! Agent with a software key and a scripted approver, for the VM tests and for
//! tests by hand. See [`USAGE`].

mod trace;

use std::fs::File;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use tsfido_agent::software_key::SoftwareKey;
use tsfido_agent::{
    Agent, Config, HostAddress, HostState, Interface, Options, POPUP_DWELL, Prompt, Question, Ui,
};

const USAGE: &str = "\
Usage: test-agent [options]

Lends a software security key to tsfidod and answers the popups by itself.

  --host <host[:port]>       dial this host; may be repeated
  --config <file>            read the hosts from here when there is no --host
                             (default: ~/.config/tsfido/config.toml)
  --any-interface            do not insist on Tailscale; for loopback tests
  --approver <approve|deny|never>
                             answer to each popup (default: approve)
  --approver-delay <ms>      wait before that answer (default: 0, but approve
                             waits until the popup takes an approval)
  --touch <ms|never>         when the key gets its touch (default: 0)
  --pin <pin>                give the key a PIN (default: no PIN support)
  --unplugged                start without the key
  --trace <file>             record requests and replies for tsfido-proto

Commands on standard input, one on each line:
  unplug  plug  replug  network-changed  pause  resume  exit

Events on standard output, one on each line:
  key <plugged|unplugged>
  host=<host> state <connecting|attached|refused: ...|offline: ...|paused>
  prompt <kind> host=<host> rp=<site>
  decision <approve|deny|none> <kind> host=<host> rp=<site>
  touch <kind> host=<host> rp=<site>
  dismiss
with <kind> one of sign-in, register, probe, select, legacy-token, and `-` for
the site of the last two.
";

#[derive(Clone, Copy)]
enum Answer {
    Approve,
    Deny,
    Never,
}

/// The number of a popup, and the popup while it waits.
type Pending = Arc<Mutex<(u64, Option<Question>)>>;

struct Script {
    answer: Answer,
    delay: Duration,
    pending: Pending,
}

fn describe(host: &str, prompt: &Prompt) -> String {
    let (kind, site) = match prompt {
        Prompt::SignIn { site, .. } => ("sign-in", site.as_str()),
        Prompt::Register(site) => ("register", site.as_str()),
        Prompt::Probe(site) => ("probe", site.as_str()),
        Prompt::Select => ("select", "-"),
        Prompt::LegacyToken => ("legacy-token", "-"),
    };
    format!("{kind} host={host} rp={site}")
}

fn decide(answer: Answer, question: Question) {
    let text = describe(&question.host, &question.prompt);
    if matches!(answer, Answer::Approve) {
        println!("decision approve {text}");
        question.approve();
    } else {
        println!("decision deny {text}");
        question.deny();
    }
}

impl Ui for Script {
    fn ask(&mut self, question: Question) {
        let text = describe(&question.host, &question.prompt);
        let delay = match self.answer {
            Answer::Approve => self.delay.max(POPUP_DWELL),
            Answer::Deny | Answer::Never => self.delay,
        };
        println!("prompt {text}");
        if matches!(self.answer, Answer::Never) {
            println!("decision none {text}");
        } else if delay.is_zero() {
            return decide(self.answer, question);
        }
        let mut pending = lock(&self.pending);
        pending.0 += 1;
        pending.1 = Some(question);
        if matches!(self.answer, Answer::Never) {
            return;
        }
        let (number, answer) = (pending.0, self.answer);
        let pending = Arc::clone(&self.pending);
        thread::spawn(move || {
            thread::sleep(delay);
            let mut pending = lock(&pending);
            if pending.0 == number
                && let Some(question) = pending.1.take()
            {
                decide(answer, question);
            }
        });
    }

    fn show_touch(&mut self, host: &str, prompt: &Prompt) {
        println!("touch {}", describe(host, prompt));
    }

    fn dismiss(&mut self) {
        println!("dismiss");
        lock(&self.pending).1 = None;
    }

    fn host_state(&mut self, host: &str, state: &HostState) {
        println!("host={host} state {state}");
    }
}

fn lock(pending: &Pending) -> std::sync::MutexGuard<'_, (u64, Option<Question>)> {
    pending.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Prints the warnings of the library.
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

struct Arguments {
    hosts: Vec<HostAddress>,
    config: Option<PathBuf>,
    interface: Interface,
    answer: Answer,
    delay: Duration,
    touch: Option<Duration>,
    pin: Option<String>,
    plugged: bool,
    trace: Option<PathBuf>,
}

/// `None` when the user asks for help.
fn parse(mut arguments: impl Iterator<Item = String>) -> Result<Option<Arguments>, String> {
    let mut parsed = Arguments {
        hosts: Vec::new(),
        config: None,
        interface: Interface::Tailscale,
        answer: Answer::Approve,
        delay: Duration::ZERO,
        touch: Some(Duration::ZERO),
        pin: None,
        plugged: true,
        trace: None,
    };
    let millis = |text: &str| {
        let millis = text.parse().map(Duration::from_millis);
        millis.map_err(|_| format!("{text:?} is not a number of milliseconds"))
    };
    while let Some(flag) = arguments.next() {
        let mut value = || {
            arguments
                .next()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--help" | "-h" => return Ok(None),
            "--host" => parsed.hosts.push(value()?.parse()?),
            "--config" => parsed.config = Some(value()?.into()),
            "--any-interface" => parsed.interface = Interface::Any,
            "--approver" => {
                parsed.answer = match value()?.as_str() {
                    "approve" => Answer::Approve,
                    "deny" => Answer::Deny,
                    "never" => Answer::Never,
                    other => return Err(format!("unknown approver {other:?}")),
                }
            }
            "--approver-delay" => parsed.delay = millis(&value()?)?,
            "--touch" => {
                parsed.touch = match value()?.as_str() {
                    "never" => None,
                    delay => Some(millis(delay)?),
                }
            }
            "--pin" => parsed.pin = Some(value()?),
            "--unplugged" => parsed.plugged = false,
            "--trace" => parsed.trace = Some(value()?.into()),
            _ => return Err(format!("unknown argument {flag:?}")),
        }
    }
    Ok(Some(parsed))
}

fn plug(key: &SoftwareKey, agent: &Agent) {
    println!("key plugged");
    agent.key_plugged(key.plug());
}

fn unplug(key: &SoftwareKey, agent: &Agent) {
    if let Some(id) = key.unplug() {
        println!("key unplugged");
        agent.key_unplugged(id);
    }
}

fn run(arguments: Arguments) -> Result<(), String> {
    let hosts = if arguments.hosts.is_empty() {
        let path = arguments.config.or_else(Config::default_path);
        let path = path.ok_or("there is no home directory; use --config")?;
        Config::load(&path)
            .map_err(|error| error.to_string())?
            .hosts
    } else {
        arguments.hosts
    };
    let observer = match arguments.trace {
        None => None,
        Some(path) => {
            let file =
                File::create(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            Some(trace::recorder(file))
        }
    };
    let options = Options {
        hosts,
        interface: arguments.interface,
        observer,
    };
    let script = Script {
        answer: arguments.answer,
        delay: arguments.delay,
        pending: Pending::default(),
    };
    let key = SoftwareKey::new(arguments.pin.as_deref(), arguments.touch);
    let agent = Agent::start(options, key.clone(), script).map_err(|error| error.to_string())?;
    if arguments.plugged {
        plug(&key, &agent);
    }
    agent.resume();

    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        match line.trim() {
            "" => {}
            "plug" => plug(&key, &agent),
            "unplug" => unplug(&key, &agent),
            "replug" => {
                unplug(&key, &agent);
                plug(&key, &agent);
            }
            "network-changed" => agent.network_changed(),
            "pause" => agent.pause(),
            "resume" => agent.resume(),
            "exit" => return Ok(()),
            other => eprintln!("unknown command {other:?}"),
        }
    }
    // Without a terminal the agent runs until a signal ends it.
    loop {
        thread::park();
    }
}

fn main() -> ExitCode {
    log::set_max_level(log::LevelFilter::Info);
    let _ = log::set_logger(&Stderr);
    let error = match parse(std::env::args().skip(1)) {
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Some(arguments)) => match run(arguments) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => error,
        },
        Err(error) => format!("{error}\n\n{USAGE}"),
    };
    eprintln!("test-agent: {error}");
    ExitCode::FAILURE
}
