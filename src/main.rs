mod gui;
mod password_manager;

use eframe::egui;
use gui::PasswordManagerApp;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        initial_window_size: Some(egui::vec2(480.0, 640.0)),
        ..Default::default()
    };

    eframe::run_native(
        "Password Manager",
        native_options,
        Box::new(|cc| {
            let visuals = egui::Visuals {
                dark_mode: true,
                panel_fill: egui::Color32::from_rgb(32, 33, 36),
                window_fill: egui::Color32::from_rgb(40, 41, 45),
                faint_bg_color: egui::Color32::from_rgb(45, 46, 50),
                extreme_bg_color: egui::Color32::from_rgb(25, 26, 30),
                code_bg_color: egui::Color32::from_rgb(35, 36, 40),
                hyperlink_color: egui::Color32::from_rgb(90, 170, 255),
                ..Default::default()
            };
            cc.egui_ctx.set_visuals(visuals);
            Box::new(PasswordManagerApp::default())
        }),
    )
}
