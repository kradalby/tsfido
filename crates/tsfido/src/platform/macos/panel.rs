//! What the popup needs from `AppKit` besides the window that GPUI makes.
#![allow(unsafe_code)]

use std::cell::Cell;

use block2::StackBlock;
use gpui::{Hsla, Rgba, Window, px};
use objc2::rc::Retained;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSAutoresizingMaskOptions, NSColor, NSColorSpace, NSScreen, NSView,
    NSVisualEffectBlendingMode, NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView,
    NSWindow, NSWindowOrderingMode,
};
use objc2_foundation::{NSOperatingSystemVersion, NSPoint, NSProcessInfo};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

use crate::popup::Look;

/// The semantic colours of the system, as they are now.
pub fn look(_: &Window) -> Look {
    let look = Cell::new(None);
    let read = || {
        look.set(Some(Look {
            text: color(&NSColor::labelColor()),
            secondary_text: color(&NSColor::secondaryLabelColor()),
            accent: color(&NSColor::controlAccentColor()),
            button: color(&NSColor::tertiarySystemFillColor()),
            pressed_button: color(&NSColor::systemFillColor()),
            button_radius: button_radius(),
            background: None,
        }));
    };
    if let Some(main) = MainThreadMarker::new() {
        // Semantic colours have no fixed value outside of an appearance.
        NSApplication::sharedApplication(main)
            .effectiveAppearance()
            .performAsCurrentDrawingAppearance(&StackBlock::new(&read));
    }
    look.take().unwrap_or_else(|| {
        read();
        look.take().expect("read sets it")
    })
}

#[expect(clippy::cast_possible_truncation, reason = "GPUI uses f32")]
fn color(color: &NSColor) -> Hsla {
    let Some(color) = color.colorUsingColorSpace(&NSColorSpace::sRGBColorSpace()) else {
        return gpui::black();
    };
    Rgba {
        r: color.redComponent() as f32,
        g: color.greenComponent() as f32,
        b: color.blueComponent() as f32,
        a: color.alphaComponent() as f32,
    }
    .into()
}

/// Buttons are capsules since macOS 26.
fn button_radius() -> gpui::Pixels {
    let capsules =
        NSProcessInfo::processInfo().isOperatingSystemAtLeastVersion(NSOperatingSystemVersion {
            majorVersion: 26,
            minorVersion: 0,
            patchVersion: 0,
        });
    if capsules { px(14.) } else { px(6.) }
}

pub type NativeWindow = Option<Retained<NSWindow>>;

pub fn native_window(window: &Window) -> NativeWindow {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
        return None;
    };
    // SAFETY: GPUI gives a pointer to the view of a window that is open.
    unsafe { handle.ns_view.cast::<NSView>().as_ref() }.window()
}

/// Shows the popup above other apps, without making this app the active one.
///
/// Must not run inside an update of GPUI: moving a window calls back into it.
pub fn present(window: NativeWindow) {
    let (Some(window), Some(main)) = (window, MainThreadMarker::new()) else {
        return log::error!("the popup has no window");
    };
    // The default of a panel, which would hide it: this app is never active.
    window.setHidesOnDeactivate(false);
    if let Some(content) = window.contentView() {
        // The real material, with its tint. The blur of GPUI has none.
        let material =
            NSVisualEffectView::initWithFrame(NSVisualEffectView::alloc(main), content.bounds());
        material.setMaterial(NSVisualEffectMaterial::Popover);
        material.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
        material.setState(NSVisualEffectState::Active);
        material.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );
        content.addSubview_positioned_relativeTo(&material, NSWindowOrderingMode::Below, None);
    }
    // Where alerts are: on the screen in use, a third of the way down.
    if let Some(screen) = NSScreen::mainScreen(main) {
        let area = screen.visibleFrame();
        let size = window.frame().size;
        window.setFrameOrigin(NSPoint::new(
            area.origin.x + (area.size.width - size.width) / 2.,
            area.origin.y + (area.size.height - size.height) * 2. / 3.,
        ));
    }
    window.orderFrontRegardless();
    // For Escape and VoiceOver.
    window.makeKeyWindow();
}
