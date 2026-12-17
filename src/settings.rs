//! User preferences, stored as JSON next to the server list.

use serde::{Deserialize, Serialize};

use crate::store;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    // Interface
    pub ui_scale: f32,
    pub terminal_font_size: f32,
    pub editor_font_size: f32,
    pub show_hidden_files: bool,
    pub confirm_delete: bool,
    pub editor_word_wrap: bool,

    // Connections
    pub connect_timeout: u64,
    pub keepalive: u64,
    pub use_openssh_known_hosts: bool,
    pub try_agent: bool,

    // Monitoring
    pub sample_seconds: u64,
    pub cpu_warn: f64,
    pub cpu_crit: f64,
    pub mem_warn: f64,
    pub mem_crit: f64,
    pub disk_warn: f64,
    pub disk_crit: f64,
    pub notify_alerts: bool,

    // AI / MCP
    pub mcp_enabled: bool,
    pub mcp_port: u16,
    pub mcp_token: String,
    pub mcp_allow_commands: bool,
    pub mcp_allow_file_writes: bool,

    // App
    pub check_updates: bool,
    /// The first-start question about shortcuts was answered.
    pub shortcut_asked: bool,

    pub imported_legacy: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            ui_scale: 1.0,
            terminal_font_size: 13.5,
            editor_font_size: 13.5,
            show_hidden_files: false,
            confirm_delete: true,
            editor_word_wrap: false,
            connect_timeout: 15,
            keepalive: 20,
            use_openssh_known_hosts: true,
            try_agent: true,
            sample_seconds: 1,
            cpu_warn: 85.0,
            cpu_crit: 95.0,
            mem_warn: 85.0,
            mem_crit: 95.0,
            disk_warn: 85.0,
            disk_crit: 95.0,
            notify_alerts: true,
            mcp_enabled: false,
            mcp_port: 7337,
            mcp_token: String::new(),
            mcp_allow_commands: false,
            mcp_allow_file_writes: false,
            check_updates: true,
            shortcut_asked: false,
            imported_legacy: false,
        }
    }
}

impl Settings {
    pub fn load() -> Settings {
        let mut settings: Settings = store::load_settings().ok().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        if settings.mcp_token.len() < 32 {
            settings.mcp_token = new_token();
            settings.save();
        }
        settings
    }

    pub fn save(&self) {
        if let Ok(value) = serde_json::to_value(self) {
            let _ = store::save_settings(&value);
        }
    }
}

pub fn new_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
