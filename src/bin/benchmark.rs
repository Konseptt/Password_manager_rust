use eframe::egui;
use std::time::Instant;

fn main() {
    let ctx = egui::Context::default();
    let iters = 100_000;

    // Baseline: doing it per frame
    let start = Instant::now();
    for _ in 0..iters {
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
        ctx.set_visuals(visuals);
    }
    let elapsed = start.elapsed();
    let time_per_iter = elapsed.as_nanos() as f64 / iters as f64;
    println!(
        "Allocating/Setting visuals per frame: {} ns/iter",
        time_per_iter
    );

    let start = Instant::now();
    for _ in 0..iters {
        // Just reading context or similar non-op instead of setting visuals
    }
    let elapsed = start.elapsed();
    let time_per_iter_fast = elapsed.as_nanos() as f64 / iters as f64;
    println!(
        "Doing nothing per frame (optimized): {} ns/iter",
        time_per_iter_fast
    );
}
