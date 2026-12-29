//! The popup, laid out like a permission alert of macOS. Escape denies. Only a
//! click or a press through assistive technology can approve. The button starts
//! disabled so that a popup under a stray click takes no approval from it.

use gpui::{
    AnyWindowHandle, App, Bounds, ClickEvent, Context, FocusHandle, FontWeight, Hsla, KeyDownEvent,
    Pixels, Role, SharedString, Size, TextRun, Window, WindowBackgroundAppearance, WindowBounds,
    WindowKind, WindowOptions, WindowTextSystem, div, font, linear_color_stop, linear_gradient,
    prelude::*, px, size, svg,
};

use tsfido_agent::POPUP_DWELL;

use crate::texts::Texts;

const WIDTH: Pixels = px(300.);
const PADDING: Pixels = px(20.);
const ICON: Pixels = px(48.);
const ICON_GAP: Pixels = px(14.);
const TITLE_SIZE: Pixels = px(13.);
const TITLE_LINE: Pixels = px(17.);
const TEXT_GAP: Pixels = px(5.);
const DETAIL_SIZE: Pixels = px(12.);
const DETAIL_LINE: Pixels = px(16.);
const BUTTONS_GAP: Pixels = px(20.);
const BUTTON_GAP: Pixels = px(8.);
const BUTTON: Pixels = px(28.);

/// What the system decides about the look.
#[derive(Clone, Copy, Debug)]
pub struct Look {
    pub text: Hsla,
    pub secondary_text: Hsla,
    pub accent: Hsla,
    pub button: Hsla,
    pub pressed_button: Hsla,
    pub button_radius: Pixels,
    /// `None` when the window has a material of the system behind it.
    pub background: Option<Hsla>,
}

#[cfg(any(test, not(target_os = "macos")))]
impl Look {
    /// For systems without semantic colours: the values that macOS has for its semantic colours.
    pub fn fixed(dark: bool) -> Self {
        let (ink, background, accent): (f32, _, _) = if dark {
            (1., gpui::rgb(0x002a_2a2c), gpui::rgb(0x000a_84ff))
        } else {
            (0., gpui::rgb(0x00f3_f3f3), gpui::rgb(0x0000_7aff))
        };
        let ink = |alpha| -> Hsla { gpui::hsla(0., 0., ink, alpha) };
        Look {
            text: ink(0.85),
            secondary_text: ink(if dark { 0.55 } else { 0.5 }),
            accent: accent.into(),
            button: ink(if dark { 0.12 } else { 0.08 }),
            pressed_button: ink(if dark { 0.22 } else { 0.16 }),
            button_radius: px(14.),
            background: Some(background.into()),
        }
    }
}

/// Takes `true` for Approve. Dropping it denies.
pub type Answer = Box<dyn FnOnce(bool)>;

pub struct Popup {
    texts: Texts,
    /// The popup has buttons.
    question: bool,
    /// Until a button is clicked.
    answer: Option<Answer>,
    /// Approve works, see [`POPUP_DWELL`].
    approvable: bool,
    look: fn(&Window) -> Look,
    focus: FocusHandle,
    deny_focus: FocusHandle,
    approve_focus: FocusHandle,
}

impl Popup {
    #[cfg(all(test, not(target_os = "macos")))]
    pub fn texts(&self) -> &Texts {
        &self.texts
    }

    pub fn new(
        texts: Texts,
        answer: Option<Answer>,
        look: fn(&Window) -> Look,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        // Not on a button: a stray key press must not answer.
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        cx.observe_window_appearance(window, |_, _, cx| cx.notify())
            .detach();
        Popup {
            texts,
            question: answer.is_some(),
            answer,
            approvable: false,
            look,
            focus,
            deny_focus: cx.focus_handle().tab_stop(true).tab_index(0),
            approve_focus: cx.focus_handle().tab_stop(true).tab_index(1),
        }
    }

    /// A slow window must still give the person time to see the question.
    pub fn presented(&mut self, cx: &mut Context<Self>) {
        if self.answer.is_some() {
            cx.spawn(async move |popup, cx| {
                cx.background_executor().timer(POPUP_DWELL).await;
                // An error means that the popup is closed.
                let _ = popup.update(cx, |popup, cx| {
                    popup.approvable = true;
                    cx.notify();
                });
            })
            .detach();
        }
    }

    /// Turns the question into the request for a touch.
    pub fn show_touch(&mut self, texts: Texts, window: &mut Window, cx: &mut Context<Self>) {
        window.resize(content_size(&texts, false, cx));
        self.texts = texts;
        self.question = false;
        self.answer = None;
        window.focus(&self.focus, cx);
        cx.notify();
    }

    fn reply(&mut self, approve: bool) {
        if let Some(answer) = self.answer.take() {
            answer(approve);
        }
    }

    fn key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        match event.keystroke.key.as_str() {
            "escape" => self.reply(false),
            "tab" if event.keystroke.modifiers.shift => window.focus_prev(cx),
            "tab" => window.focus_next(cx),
            // Kept from the buttons, which would take it for a click.
            "enter" => {}
            "space" if self.approve_focus.is_focused(window) => {}
            _ => return,
        }
        cx.stop_propagation();
    }

    fn button(
        label: &'static str,
        focus: &FocusHandle,
        approve: bool,
        enabled: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        div()
            .id(label)
            .role(Role::Button)
            .aria_label(label)
            .track_focus(focus)
            .flex_1()
            .h(BUTTON)
            .flex()
            .items_center()
            .justify_center()
            .rounded(look.button_radius)
            .border_2()
            .border_color(gpui::transparent_black())
            .bg(look.button)
            .focus_visible(|style| style.border_color(look.accent))
            .child(label)
            .when(!enabled, |button| button.opacity(0.4))
            // Without a listener, a press from before the button was enabled
            // does not become a click either.
            .when(enabled, |button| {
                button
                    .active(|style| style.bg(look.pressed_button))
                    .on_click(cx.listener(move |popup, _: &ClickEvent, _, _| popup.reply(approve)))
            })
    }
}

impl Render for Popup {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let look = (self.look)(window);
        let label = SharedString::from(format!("{} {}", self.texts.title, self.texts.detail));
        div()
            .id("popup")
            .role(Role::AlertDialog)
            .aria_label(label)
            .track_focus(&self.focus)
            .capture_key_down(cx.listener(Self::key_down))
            .size_full()
            .p(PADDING)
            .flex()
            .flex_col()
            .text_size(TITLE_SIZE)
            .line_height(TITLE_LINE)
            .text_color(look.text)
            .when_some(look.background, gpui::Styled::bg)
            .child(icon(look.accent))
            .child(
                div()
                    .mt(ICON_GAP)
                    .font_weight(FontWeight::BOLD)
                    .child(SharedString::from(&self.texts.title)),
            )
            .child(
                div()
                    .mt(TEXT_GAP)
                    .text_size(DETAIL_SIZE)
                    .line_height(DETAIL_LINE)
                    .text_color(look.secondary_text)
                    .child(SharedString::from(&self.texts.detail)),
            )
            .when(self.question, |popup| {
                popup.child(
                    div()
                        .mt(BUTTONS_GAP)
                        .flex()
                        .gap(BUTTON_GAP)
                        .child(Self::button(
                            "Deny",
                            &self.deny_focus,
                            false,
                            true,
                            look,
                            cx,
                        ))
                        .child(Self::button(
                            "Approve",
                            &self.approve_focus,
                            true,
                            self.approvable,
                            look,
                            cx,
                        )),
                )
            })
    }
}

fn icon(accent: Hsla) -> impl IntoElement {
    let top = Hsla {
        l: (accent.l + 0.12).min(1.),
        ..accent
    };
    div()
        .size(ICON)
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(11.))
        .bg(linear_gradient(
            180.,
            linear_color_stop(top, 0.),
            linear_color_stop(accent, 1.),
        ))
        .child(
            svg()
                .path(crate::assets::KEY)
                .size(px(32.))
                .text_color(gpui::white()),
        )
}

/// The size of the window. The site is shown in full, however long it is, so
/// the height follows the text.
pub fn content_size(texts: &Texts, question: bool, cx: &App) -> Size<Pixels> {
    let title = lines(&texts.title, TITLE_SIZE, FontWeight::BOLD, cx);
    let detail = lines(&texts.detail, DETAIL_SIZE, FontWeight::NORMAL, cx);
    let buttons = if question {
        BUTTONS_GAP + BUTTON
    } else {
        px(0.)
    };
    let height =
        PADDING * 2. + ICON + ICON_GAP + TITLE_LINE * title + TEXT_GAP + DETAIL_LINE * detail;
    size(WIDTH, height + buttons)
}

/// Counts the lines that a text wraps into.
fn lines(text: &str, font_size: Pixels, weight: FontWeight, cx: &App) -> usize {
    let mut font = font(".SystemUIFont");
    font.weight = weight;
    let run = TextRun {
        len: text.len(),
        font,
        color: Hsla::default(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    WindowTextSystem::new(cx.text_system().clone())
        .shape_text(
            text.to_owned().into(),
            font_size,
            &[run],
            Some(WIDTH - PADDING * 2.),
            None,
        )
        .map_or(1, |lines| {
            lines
                .iter()
                .map(|line| line.wrap_boundaries().len() + 1)
                .sum()
        })
}

pub fn window_options(size: Size<Pixels>, cx: &App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size, cx))),
        titlebar: None,
        // On macOS `platform::present` shows the window.
        focus: !cfg!(target_os = "macos"),
        show: !cfg!(target_os = "macos"),
        kind: WindowKind::PopUp,
        is_resizable: false,
        is_minimizable: false,
        window_background: if cfg!(target_os = "macos") {
            WindowBackgroundAppearance::Transparent
        } else {
            WindowBackgroundAppearance::Opaque
        },
        app_id: Some("no.kradalby.tsfido".into()),
        ..Default::default()
    }
}

pub fn close(window: AnyWindowHandle, cx: &mut App) {
    // An error means that it is closed already.
    let _ = window.update(cx, |_, window, _| window.remove_window());
}

#[cfg(test)]
#[path = "popup_tests.rs"]
mod tests;
