#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// The SSH/system core is shared with earlier builds and keeps a few helpers
// the native UI does not call (yet).
#![allow(dead_code)]

mod backend;
mod brand;
mod error;
mod files;
mod hostkeys;
mod import;
mod mcp;
mod monitor;
mod paths;
mod rt;
mod session;
mod settings;
mod shortcut;
mod ssh;
mod store;
mod system;
mod ui;
mod update;
mod vault;
#[cfg(test)]
mod test_support;

fn main() -> eframe::Result {
    if std::env::args().any(|a| a == "--mcp") {
        mcp::stdio_bridge();
        return Ok(());
    }
    // After an update the new version waits for the old one to close.
    let args: Vec<String> = std::env::args().collect();
    if let Some(ms) = args.iter().position(|a| a == "--delay").and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<u64>().ok()) {
        std::thread::sleep(std::time::Duration::from_millis(ms.min(10_000)));
    }
    update::clean_up();
    let icon = egui::IconData { rgba: ui::icons::logo_rgba(256), width: 256, height: 256 };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(brand::APP_NAME)
            .with_app_id("vps-studio")
            .with_icon(std::sync::Arc::new(icon))
            .with_inner_size([1360.0, 860.0])
            .with_min_inner_size([900.0, 560.0]),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(brand::APP_NAME, options, Box::new(|cc| Ok(Box::new(ui::app::App::new(cc)))))
}
