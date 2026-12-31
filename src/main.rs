#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod client;
mod mndp;
mod store;
mod telemetry;
mod theme;
mod windows;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("OpenROS Desk — Multi-Window Management Client")
            .with_inner_size([1360.0, 820.0])
            .with_min_inner_size([960.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "OpenROS Desk",
        options,
        Box::new(|cc| Ok(Box::new(app::OpenRosDeskApp::new(cc)))),
    )
}
