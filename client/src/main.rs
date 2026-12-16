#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod store;
mod app;
mod model;
mod net;
mod theme;
mod ui;

use gpui_kit::{
    App, AppContext, Bounds, WindowBackgroundAppearance, WindowBounds, WindowOptions,
    component::{Theme, ThemeMode, TitleBar},
    px, size,
};

fn apply_theme(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    let theme = Theme::global_mut(cx);
    theme.colors.primary = theme::blue();
    theme.colors.ring = theme::blue();
    theme.colors.caret = theme::blue();
    theme.colors.selection = theme::tint(theme::blue(), 0.35);
    theme.colors.input = theme::separator();
    theme.colors.background = theme::surface();
    theme.radius = px(8.);
}

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            apply_theme(cx);

            let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(900.), px(560.))),
                window_background: WindowBackgroundAppearance::MicaBackdrop,
                ..TitleBar::window_options()
            };
            gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| app::Workspace::new(window, cx))
            })
            .detach();
        });
}
