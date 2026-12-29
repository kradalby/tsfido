//! Connects the agent, or the demo, to the popup and the menu.
//!
//! Everything arrives as an [`Event`] on one channel, whose only reader is a
//! task on the main thread. The task sleeps while the channel is empty.

use async_channel::Sender;
use gpui::{AppContext, AsyncApp, WindowHandle};
use tsfido_agent::{HostState, Prompt, Question, Ui};

use crate::platform::{self, StatusItem};
use crate::popup::{self, Popup};
use crate::texts::{self, Texts};

pub enum Event {
    Ask {
        host: String,
        prompt: Prompt,
        /// Takes `true` for Approve. Dropping it denies.
        answer: Box<dyn FnOnce(bool) + Send>,
    },
    Touch {
        host: String,
        prompt: Prompt,
    },
    Dismiss,
    Host {
        host: String,
        state: HostState,
    },
    /// Something that keeps the agent from working.
    Problem(String),
    /// From the menu.
    TogglePause,
    Quit,
}

/// What the shell asks of the agent or the demo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Pause,
    Resume,
}

/// The interface that the agent sees.
pub struct Bridge(pub Sender<Event>);

impl Bridge {
    fn send(&self, event: Event) {
        // The channel has no limit, and is closed only when the app ends.
        let _ = self.0.try_send(event);
    }
}

impl Ui for Bridge {
    fn ask(&mut self, question: Question) {
        self.send(Event::Ask {
            host: question.host.clone(),
            prompt: question.prompt.clone(),
            answer: Box::new(move |approve| {
                if approve {
                    question.approve();
                } else {
                    question.deny();
                }
            }),
        });
    }

    fn show_touch(&mut self, host: &str, prompt: &Prompt) {
        self.send(Event::Touch {
            host: host.to_owned(),
            prompt: prompt.clone(),
        });
    }

    fn dismiss(&mut self) {
        self.send(Event::Dismiss);
    }

    fn host_state(&mut self, host: &str, state: &HostState) {
        self.send(Event::Host {
            host: host.to_owned(),
            state: state.clone(),
        });
    }
}

/// What the menu shows.
#[derive(Clone, Debug, Default)]
pub struct Menu {
    /// In the order of the configuration.
    pub hosts: Vec<(String, HostState)>,
    pub problem: Option<String>,
    pub paused: bool,
}

impl Menu {
    fn set_host(&mut self, host: String, state: HostState) {
        match self.hosts.iter_mut().find(|(name, _)| *name == host) {
            Some(entry) => entry.1 = state,
            None => self.hosts.push((host, state)),
        }
    }
}

pub struct Shell {
    menu: Menu,
    status_item: StatusItem,
    command: Box<dyn Fn(Command)>,
    popup: Option<WindowHandle<Popup>>,
}

impl Shell {
    pub fn new(status_item: StatusItem, command: Box<dyn Fn(Command)>) -> Self {
        let menu = Menu::default();
        status_item.update(&menu);
        Shell {
            menu,
            status_item,
            command,
            popup: None,
        }
    }

    pub async fn handle(&mut self, event: Event, cx: &mut AsyncApp) {
        match event {
            Event::Ask {
                host,
                prompt,
                answer,
            } => {
                let texts = texts::question(&host, &prompt);
                self.open(texts, Some(answer), cx).await;
            }
            Event::Touch { host, prompt } => {
                let texts = texts::touch(&host, &prompt);
                let changed = self.popup.and_then(|window| {
                    let texts = texts.clone();
                    window
                        .update(cx, |popup, window, cx| popup.show_touch(texts, window, cx))
                        .ok()
                });
                if changed.is_none() {
                    self.open(texts, None, cx).await;
                }
            }
            Event::Dismiss => self.close(cx),
            Event::Host { host, state } => {
                self.menu.set_host(host, state);
                self.status_item.update(&self.menu);
            }
            Event::Problem(problem) => {
                self.menu.problem = Some(problem);
                self.status_item.update(&self.menu);
            }
            Event::TogglePause => {
                self.menu.paused = !self.menu.paused;
                (self.command)(if self.menu.paused {
                    Command::Pause
                } else {
                    Command::Resume
                });
                self.status_item.update(&self.menu);
            }
            Event::Quit => cx.update(|cx| cx.quit()),
        }
    }

    async fn open(
        &mut self,
        texts: Texts,
        answer: Option<Box<dyn FnOnce(bool) + Send>>,
        cx: &mut AsyncApp,
    ) {
        self.close(cx);
        let opening = cx.update(|cx| {
            let size = popup::content_size(&texts, answer.is_some(), cx);
            let options = popup::window_options(size, cx);
            let answer = answer.map(|answer| answer as popup::Answer);
            cx.open_window(options, move |window, cx| {
                cx.new(|cx| Popup::new(texts, answer, platform::look, window, cx))
            })
        });
        // Without a popup the answer is dropped, which denies.
        self.popup = opening
            .await
            .inspect_err(|error| log::error!("cannot open the popup: {error}"))
            .ok();
        if let Some(window) = self.popup {
            if let Ok(native) = window.update(cx, |_, window, _| platform::native_window(window)) {
                platform::present(native);
            }
            let _ = window.update(cx, |popup, _, cx| popup.presented(cx));
        }
    }

    fn close(&mut self, cx: &mut AsyncApp) {
        if let Some(window) = self.popup.take() {
            cx.update(|cx| popup::close(window.into(), cx));
        }
    }
}

#[cfg(all(test, not(target_os = "macos")))]
#[gpui::test]
async fn the_popup_shows_the_current_request(cx: &mut gpui::TestAppContext) {
    let mut shell = Shell::new(StatusItem, Box::new(|_| {}));
    let mut app = cx.to_async();
    let check = |shell: &Shell, expected: Texts| {
        assert_eq!(cx.windows().len(), 1);
        cx.read(|cx| assert_eq!(shell.popup.unwrap().read(cx).unwrap().texts(), &expected));
    };

    let sign_in = Prompt::SignIn {
        site: tsfido_agent::RpId::new("example.com").unwrap(),
        secret: true,
    };
    for (host, prompt) in [("build", &Prompt::Select), ("dev", &sign_in)] {
        let ask = Event::Ask {
            host: host.into(),
            prompt: prompt.clone(),
            answer: Box::new(|_| {}),
        };
        shell.handle(ask, &mut app).await;
        check(&shell, texts::question(host, prompt));
    }

    let expected = texts::touch("dev", &sign_in);
    let touch = Event::Touch {
        host: "dev".into(),
        prompt: sign_in,
    };
    shell.handle(touch, &mut app).await;
    check(&shell, expected);
    shell.handle(Event::Dismiss, &mut app).await;
    assert_eq!(cx.windows(), []);
}

#[test]
fn bridge_passes_the_answer_to_the_agent() {
    let (events, receiver) = async_channel::unbounded();
    let mut bridge = Bridge(events);
    for approve in [false, true] {
        let (question, approved) = Question::for_test();
        bridge.ask(question);
        let Event::Ask { answer, .. } = receiver.try_recv().unwrap() else {
            panic!("expected a question");
        };
        answer(approve);
        assert_eq!(approved(tsfido_agent::POPUP_DWELL), approve);
    }
}
