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
        renderer: eframe::Renderer::Wgpu,
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("OpenROS Desk")
            .with_inner_size([1380.0, 840.0])
            .with_min_inner_size([980.0, 620.0])
            .with_visible(true),
        ..Default::default()
    };

    eframe::run_native(
        "OpenROS Desk",
        options,
        Box::new(|cc| Ok(Box::new(app::OpenRosDeskApp::new(cc)))),
    )
}
