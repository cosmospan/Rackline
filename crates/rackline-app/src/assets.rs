//! Assets compiled into the binary: the few Lucide icons we use and Geist.
//! Nothing is loaded from the network or from disk at runtime.

use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        const ICONS: &[(&str, &[u8])] = &[
            $((concat!("icons/", $name, ".svg"), include_bytes!(concat!("../assets/icons/", $name, ".svg"))),)*
        ];
    };
}

icons!(
    "server",
    "square-terminal",
    "folder-tree",
    "shield-half",
    "container",
    "cable",
    "scroll-text",
    "sun",
    "moon",
    "monitor",
    "search",
    "key-round",
    "lock",
    "bot",
    "database-backup",
    "package-check",
    "chevron-down",
    "chevron-right",
    "rows-3",
    "plug-zap",
    "shield-check",
    "arrow-down-wide-narrow",
    "gauge",
    "loader",
    "shield-alert",
    "laptop",
    "fingerprint",
    "folder",
    "file-lock",
    "file-text",
    "check",
    "triangle-alert",
    "timer",
    "sparkles",
    "plus",
    "usb",
    "orbit",
    "upload",
    "arrow-down",
    "arrow-up",
    "lock-keyhole",
    "file-code-2",
    "scan-line",
    "hard-drive",
    "eye-off",
    "eye",
    "shield",
    "chevrons-up-down",
    "minus",
    "x",
    "user-x",
    "server-off",
    "git-branch",
    "file-cog",
    "file-plus-2",
    "file-pen",
    "corner-down-left",
    "radar",
    "refresh-cw",
    "database",
    "cloud",
    "circle-check",
    "circle-x",
    "circle-alert",
    "flask-conical",
    "user",
    "key",
    "laptop-minimal",
    "hand",
    "scroll",
    "palette",
    "sliders-horizontal",
    "keyboard",
    "settings",
    "arrow-right",
    "undo-2",
    "radio",
    "sparkle",
    "send",
    "square-pen",
    "github",
    "trash-2",
    "info",
    "play",
    "network",
    "circle-help",
    "link-2",
    "rotate-ccw",
    "activity",
    "pause",
);

pub const FONTS: &[&[u8]] = &[
    include_bytes!("../assets/fonts/Geist-Regular.ttf"),
    include_bytes!("../assets/fonts/Geist-Medium.ttf"),
    include_bytes!("../assets/fonts/Geist-SemiBold.ttf"),
    include_bytes!("../assets/fonts/GeistMono-Regular.ttf"),
    include_bytes!("../assets/fonts/GeistMono-Medium.ttf"),
    include_bytes!("../assets/fonts/GeistMono-SemiBold.ttf"),
];

/// The app icon (Keyhole Unit), drawn at 2-3x so it stays crisp.
const BRAND: &[(&str, &[u8])] = &[
    (
        "brand/app-64.png",
        include_bytes!("../assets/brand/app-64.png"),
    ),
    (
        "brand/app-128.png",
        include_bytes!("../assets/brand/app-128.png"),
    ),
];

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(ICONS
            .iter()
            .chain(BRAND)
            .find(|(p, _)| *p == path)
            .map(|(_, b)| Cow::Borrowed(*b)))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(ICONS
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, _)| (*p).into())
            .collect())
    }
}
