#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod client;
mod mndp;
mod store;
mod theme;

fn main() -> eframe::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("OpenROS Desk — Pure Rust Management Client")
            .with_inner_size([1280.0, 780.0])
            .with_min_inner_size([920.0, 580.0]),
        ..Default::default()
    };

    eframe::run_native(
        "OpenROS Desk",
        options,
        Box::new(|cc| Ok(Box::new(app::OpenRosDeskApp::new(cc)))),
    )
}
