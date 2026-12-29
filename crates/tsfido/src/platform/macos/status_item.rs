//! The item in the menu bar, with a native menu.
#![allow(unsafe_code)]

use async_channel::Sender;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSImage, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::NSString;

use crate::shell::{Event, Menu};
use crate::texts;

const SYMBOL: &str = "key.fill";

define_class!(
    /// Receives the clicks of the menu.
    // SAFETY: NSObject has no rules for subclasses, and this one has no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Sender<Event>]
    struct MenuTarget;

    impl MenuTarget {
        #[unsafe(method(togglePause:))]
        fn toggle_pause(&self, _: Option<&AnyObject>) {
            let _ = self.ivars().try_send(Event::TogglePause);
        }

        #[unsafe(method(quit:))]
        fn quit(&self, _: Option<&AnyObject>) {
            let _ = self.ivars().try_send(Event::Quit);
        }
    }
);

impl MenuTarget {
    fn new(events: Sender<Event>, main: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(events);
        // SAFETY: the initialiser of NSObject has this signature.
        unsafe { msg_send![super(this), init] }
    }
}

pub struct StatusItem {
    item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
    target: Retained<MenuTarget>,
    main: MainThreadMarker,
}

impl StatusItem {
    /// `None` when this is not the main thread.
    pub fn new(events: Sender<Event>) -> Option<Self> {
        let main = MainThreadMarker::new()?;
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        if let Some(button) = item.button(main) {
            button.setImage(symbol(SYMBOL, Some("tsfido")).as_deref());
        }
        let menu = NSMenu::new(main);
        // Items without an action are information.
        menu.setAutoenablesItems(false);
        item.setMenu(Some(&menu));
        Some(StatusItem {
            item,
            menu,
            target: MenuTarget::new(events, main),
            main,
        })
    }

    pub fn update(&self, menu: &Menu) {
        if let Some(button) = self.item.button(self.main) {
            button.setAppearsDisabled(menu.paused || menu.problem.is_some());
        }
        self.menu.removeAllItems();
        if let Some(problem) = &menu.problem {
            self.information(problem, "exclamationmark.triangle");
        } else {
            for (host, state) in &menu.hosts {
                let (line, symbol) = texts::host_line(host, state);
                self.information(&line, symbol);
            }
            if menu.hosts.is_empty() {
                self.information("No hosts", "network.slash");
            }
            self.separator();
            let title = if menu.paused { "Resume" } else { "Pause" };
            self.command(title, sel!(togglePause:), "");
        }
        self.separator();
        self.command("Quit tsfido", sel!(quit:), "q");
    }

    fn separator(&self) {
        self.menu.addItem(&NSMenuItem::separatorItem(self.main));
    }

    fn information(&self, text: &str, symbol_name: &str) {
        let item = NSMenuItem::new(self.main);
        item.setTitle(&NSString::from_str(text));
        item.setImage(symbol(symbol_name, None).as_deref());
        item.setEnabled(false);
        self.menu.addItem(&item);
    }

    fn command(&self, title: &str, action: objc2::runtime::Sel, key: &str) {
        let item = NSMenuItem::new(self.main);
        item.setTitle(&NSString::from_str(title));
        item.setKeyEquivalent(&NSString::from_str(key));
        // SAFETY: `target` has both actions, with this signature, and lives as
        // long as the menu.
        unsafe {
            item.setTarget(Some(&self.target));
            item.setAction(Some(action));
        }
        self.menu.addItem(&item);
    }
}

/// A template image, which the system draws in the colour of the menu bar.
fn symbol(name: &str, description: Option<&str>) -> Option<Retained<NSImage>> {
    let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(name),
        description.map(NSString::from_str).as_deref(),
    )?;
    image.setTemplate(true);
    Some(image)
}
