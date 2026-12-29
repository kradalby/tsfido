use std::borrow::Cow;

use gpui::{AssetSource, SharedString};

pub const KEY: &str = "key.svg";

/// The images of the popup, inside the binary.
pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        let key: &[u8] = include_bytes!("../assets/key.svg");
        Ok((path == KEY).then_some(Cow::Borrowed(key)))
    }

    fn list(&self, _: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(vec![KEY.into()])
    }
}
