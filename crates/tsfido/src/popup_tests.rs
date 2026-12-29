use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use gpui::{Entity, KeyUpEvent, Keystroke, Modifiers, TestAppContext, VisualTestContext, point};
use tsfido_agent::{Prompt, RpId};

use super::*;
use crate::texts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Waiting,
    Approved,
    Denied,
}

fn sign_in(site: &str) -> Texts {
    texts::question(
        "dev",
        &Prompt::SignIn {
            site: RpId::new(site).unwrap(),
            secret: false,
        },
    )
}

fn open_popup(
    cx: &mut TestAppContext,
) -> (Rc<Cell<Outcome>>, Entity<Popup>, &mut VisualTestContext) {
    let outcome = Rc::new(Cell::new(Outcome::Waiting));
    let answer: Answer = Box::new({
        let outcome = Rc::clone(&outcome);
        move |approve| {
            outcome.set(if approve {
                Outcome::Approved
            } else {
                Outcome::Denied
            });
        }
    });
    let texts = sign_in("example.com");
    let size = cx.update(|cx| content_size(&texts, true, cx));
    let (popup, cx) = cx.add_window_view(|window, cx| {
        Popup::new(texts, Some(answer), |_| Look::fixed(false), window, cx)
    });
    cx.simulate_resize(size);
    (outcome, popup, cx)
}

/// Waits until Approve is enabled.
fn dwell(popup: &Entity<Popup>, cx: &mut VisualTestContext) {
    popup.update(cx, Popup::presented);
    cx.executor().advance_clock(POPUP_DWELL);
    cx.run_until_parked();
}

/// Clicks the middle of the left or the right button of [`open_popup`].
fn click(cx: &mut VisualTestContext, right: bool) {
    let size = cx.update(|_, cx| content_size(&sign_in("example.com"), true, cx));
    let x = size.width * if right { 0.75 } else { 0.25 };
    let y = size.height - PADDING - BUTTON / 2.;
    cx.simulate_click(point(x, y), Modifiers::default());
}

fn press(cx: &mut VisualTestContext, key: &'static str) {
    let keystroke = Keystroke::parse(key).unwrap();
    cx.simulate_event(KeyDownEvent {
        keystroke: keystroke.clone(),
        is_held: false,
        prefer_character_input: false,
    });
    cx.simulate_event(KeyUpEvent { keystroke });
    cx.run_until_parked();
}

#[gpui::test]
fn keys(cx: &mut TestAppContext) {
    for (keys, outcome) in [
        ("enter", Outcome::Waiting),
        ("space", Outcome::Waiting),
        ("y", Outcome::Waiting),
        ("escape", Outcome::Denied),
        ("tab space", Outcome::Denied),
        ("tab escape", Outcome::Denied),
        ("tab tab enter", Outcome::Waiting),
        ("tab tab escape", Outcome::Denied),
        ("tab tab space", Outcome::Waiting),
        ("shift-tab space", Outcome::Waiting),
    ] {
        let (result, popup, cx) = open_popup(cx);
        dwell(&popup, cx);
        for key in keys.split(' ') {
            press(cx, key);
        }
        assert_eq!(result.get(), outcome, "{keys}");
    }
}

#[gpui::test]
fn clicks(cx: &mut TestAppContext) {
    for (right, outcome) in [(false, Outcome::Denied), (true, Outcome::Approved)] {
        let (result, popup, cx) = open_popup(cx);
        dwell(&popup, cx);
        click(cx, right);
        assert_eq!(result.get(), outcome);
    }
}

#[gpui::test]
fn a_new_popup_takes_no_approval(cx: &mut TestAppContext) {
    let (result, popup, cx) = open_popup(cx);
    cx.executor().advance_clock(POPUP_DWELL * 5);
    cx.run_until_parked();
    click(cx, true);
    assert_eq!(result.get(), Outcome::Waiting, "not yet presented");

    popup.update(cx, Popup::presented);
    cx.executor().advance_clock(Duration::from_millis(999));
    cx.run_until_parked();
    click(cx, true);
    for key in ["tab", "tab", "space"] {
        press(cx, key);
    }
    assert_eq!(result.get(), Outcome::Waiting);
    cx.executor().advance_clock(Duration::from_millis(1));
    cx.run_until_parked();
    click(cx, true);
    assert_eq!(result.get(), Outcome::Approved);

    let (result, _, cx) = open_popup(cx);
    click(cx, false);
    assert_eq!(result.get(), Outcome::Denied, "a denial needs no wait");
}

#[gpui::test]
fn the_touch_takes_no_answer(cx: &mut TestAppContext) {
    let (result, popup, cx) = open_popup(cx);
    popup.update_in(cx, |popup, window, cx| {
        let site = RpId::new("example.com").unwrap();
        popup.show_touch(
            texts::touch(
                "dev",
                &Prompt::SignIn {
                    site,
                    secret: false,
                },
            ),
            window,
            cx,
        );
    });
    cx.run_until_parked();
    click(cx, true);
    for key in ["escape", "tab", "tab", "space"] {
        press(cx, key);
    }
    assert_eq!(result.get(), Outcome::Waiting);
}

/// Draws all popups of the demo into the directory `SCREENSHOTS`:
///
/// `SCREENSHOTS=/tmp/x cargo test -p tsfido -- --ignored screenshots`
///
/// Needs fonts and a Vulkan driver.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "writes files and needs a Vulkan driver"]
fn screenshots() {
    use std::sync::Arc;

    use gpui::HeadlessAppContext;

    let directory = std::path::PathBuf::from(std::env::var_os("SCREENSHOTS").unwrap());
    let font = std::env::var("SCREENSHOTS_FONT").unwrap_or_else(|_| "Inter".into());
    let text_system = Arc::new(gpui_renderer_wgpu::CosmicTextSystem::new(&font));
    let mut cx =
        HeadlessAppContext::with_platform(text_system, Arc::new(crate::assets::Assets), || {
            gpui_platform::current_headless_renderer()
        });
    let light: fn(&Window) -> Look = |_| Look::fixed(false);
    let dark: fn(&Window) -> Look = |_| Look::fixed(true);
    for (name, look) in [("light", light), ("dark", dark)] {
        for (index, prompt) in crate::demo::prompts().iter().enumerate() {
            for (kind, texts, question) in [
                ("question", texts::question("dev", prompt), true),
                ("touch", texts::touch("dev", prompt), false),
            ] {
                let size = cx.update(|cx| content_size(&texts, question, cx));
                let window = cx
                    .open_window(size, |window, cx| {
                        let answer = question.then(|| Box::new(|_| {}) as Answer);
                        cx.new(|cx| Popup::new(texts, answer, look, window, cx))
                    })
                    .unwrap();
                window
                    .update(&mut cx, |popup, _, cx| popup.presented(cx))
                    .unwrap();
                cx.simulate_window_scale_factor_change(window.into(), 2.);
                cx.advance_clock(POPUP_DWELL);
                cx.run_until_parked();
                let image = cx.capture_screenshot(window.into()).unwrap();
                image
                    .save(directory.join(format!("{name}-{index}-{kind}.png")))
                    .unwrap();
            }
        }
    }
}
