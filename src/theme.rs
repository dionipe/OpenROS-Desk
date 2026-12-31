//! Brand palette and egui visual theme matching OpenROS-Rust.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle};

/// Warm charcoal background (`#15100E` — `--arang`).
pub const BG: Color32 = Color32::from_rgb(0x15, 0x10, 0x0E);
/// Panel / card surface (`#1F1917` — `--panel`).
pub const PANEL: Color32 = Color32::from_rgb(0x1F, 0x19, 0x17);
/// Hover / elevated surface (`#27201D`).
pub const PANEL_HOVER: Color32 = Color32::from_rgb(0x27, 0x20, 0x1D);
/// Input / code background (`#120E0C`).
pub const INPUT_BG: Color32 = Color32::from_rgb(0x12, 0x0E, 0x0C);
/// Primary rust-orange accent (`#F27A35` — `--karat`).
pub const ORANGE: Color32 = Color32::from_rgb(0xF2, 0x7A, 0x35);
/// Orange hover (`#FF8C49`).
pub const ORANGE_HOVER: Color32 = Color32::from_rgb(0xFF, 0x8C, 0x49);
/// Cream primary text (`#F6EDE6` — `--krem`).
pub const CREAM: Color32 = Color32::from_rgb(0xF6, 0xED, 0xE6);
/// Muted secondary text (`#B6AAA1`).
pub const MUTED: Color32 = Color32::from_rgb(0xB6, 0xAA, 0xA1);
/// Subtle divider / border (`#302723`).
pub const BORDER: Color32 = Color32::from_rgb(0x30, 0x27, 0x23);
/// Stronger border (`#463A34`).
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x46, 0x3A, 0x34);
/// Success / running state green.
pub const OK_GREEN: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
/// Warning amber.
pub const WARN_AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
/// Error / critical red.
pub const ERR_RED: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = INPUT_BG;
    visuals.faint_bg_color = Color32::from_rgb(0x1B, 0x15, 0x13);
    visuals.code_bg_color = INPUT_BG;

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0xF2, 0x7A, 0x35, 0x55);
    visuals.selection.stroke = Stroke::new(1.0_f32, ORANGE);

    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_STRONG);

    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, CREAM);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = PANEL_HOVER;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, CREAM);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x32, 0x28, 0x24);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ORANGE);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, CREAM);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = ORANGE;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ORANGE_HOVER);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, BG);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 7.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(20.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.5, FontFamily::Monospace),
    );
    ctx.set_style(style);
}
