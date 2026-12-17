//! Settings: interface, connections, monitoring, AI (MCP) and the activity log.

use std::sync::Arc;

use egui::{vec2, Align, Frame, Id, Layout, Margin, RichText, ScrollArea, Sense};

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Kind};
use super::fmt;
use crate::backend::Backend;
use crate::settings::Settings;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Section {
    #[default]
    General,
    Connections,
    Monitoring,
    Ai,
    Activity,
    About,
}

impl Section {
    const ALL: [Section; 6] = [Section::General, Section::Connections, Section::Monitoring, Section::Ai, Section::Activity, Section::About];
    fn label(self) -> &'static str {
        match self {
            Section::General => "General",
            Section::Connections => "Connections",
            Section::Monitoring => "Monitoring & alerts",
            Section::Ai => "AI assistants (MCP)",
            Section::Activity => "Activity log",
            Section::About => "About",
        }
    }
    fn icon(self) -> Icon {
        match self {
            Section::General => Icon::Settings,
            Section::Connections => Icon::Plug,
            Section::Monitoring => Icon::Bell,
            Section::Ai => Icon::Sparkles,
            Section::Activity => Icon::Logs,
            Section::About => Icon::Info,
        }
    }
}

#[derive(Default)]
pub struct SettingsView {
    pub open: bool,
    pub section: Section,
    draft: Option<Settings>,
    show_token: bool,
    audit: Option<Vec<crate::store::AuditEntry>>,
}

fn num_field(ui: &mut egui::Ui, value: &mut f64, range: std::ops::RangeInclusive<f64>, suffix: &str) {
    ui.add(egui::DragValue::new(value).range(range).suffix(suffix).speed(0.5));
}

impl SettingsView {
    /// Returns true when settings were saved.
    pub fn ui(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) -> bool {
        if !self.open {
            self.draft = None;
            self.audit = None;
            return false;
        }
        let draft = self.draft.get_or_insert_with(|| backend.settings.read().clone());
        let mut saved = false;
        let mut close = false;
        let screen = ctx.content_rect();
        let size = vec2(860.0f32.min(screen.width() - 60.0), 600.0f32.min(screen.height() - 60.0));
        let modal = egui::Modal::new(Id::unique("settings")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::ZERO).corner_radius(R_LG)).show(ctx, |ui| {
            ui.set_min_size(size);
            ui.set_max_size(size);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                // Sidebar
                let side = vec2(220.0, size.y);
                ui.allocate_ui_with_layout(side, Layout::top_down(Align::Min), |ui| {
                    let rect = ui.max_rect();
                    ui.painter().rect_filled(rect, egui::CornerRadius { nw: R_LG as u8, sw: R_LG as u8, ne: 0, se: 0 }, BG);
                    ui.set_min_size(side);
                    ui.add_space(18.0);
                    ui.horizontal(|ui| {
                        ui.add_space(18.0);
                        ui.label(RichText::new("Settings").font(strong(15.0)).color(TEXT));
                    });
                    ui.add_space(12.0);
                    for s in Section::ALL {
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            let (rect, r) = ui.allocate_exact_size(vec2(200.0, 32.0), Sense::click());
                            let active = self.section == s;
                            if active || r.hovered() {
                                ui.painter().rect_filled(rect, R_SM, if active { SURFACE_3 } else { SURFACE_2 });
                            }
                            icons::paint(ui.painter(), egui::Rect::from_center_size(egui::pos2(rect.left() + 18.0, rect.center().y), vec2(15.0, 15.0)), s.icon(), if active { ACCENT_HOVER } else { TEXT_3 });
                            ui.painter().text(egui::pos2(rect.left() + 36.0, rect.center().y), egui::Align2::LEFT_CENTER, s.label(), body(13.0), if active { TEXT } else { TEXT_2 });
                            if r.clicked() {
                                self.section = s;
                            }
                        });
                        ui.add_space(2.0);
                    }
                });
                // Content
                let content = vec2(size.x - 220.0, size.y);
                ui.allocate_ui_with_layout(content, Layout::top_down(Align::Min), |ui| {
                    ui.set_min_size(content);
                    Frame::new().inner_margin(Margin::symmetric(24, 18)).show(ui, |ui| {
                        ui.set_width(content.x - 48.0);
                        ui.horizontal(|ui| {
                            w::title(ui, self.section.label());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if w::icon_button(ui, Icon::X, "Close (Esc)").clicked() {
                                    close = true;
                                }
                            });
                        });
                        ui.add_space(12.0);
                        ScrollArea::vertical().max_height(size.y - 140.0).auto_shrink([false, false]).show(ui, |ui| {
                            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                            match self.section {
                                Section::General => {
                                    w::setting_row(ui, "Interface size", "Scales the whole window.", |ui| {
                                        let mut pick = (draft.ui_scale * 100.0).round() as u32;
                                        if w::segmented(ui, &mut pick, &[(150, "150%"), (125, "125%"), (110, "110%"), (100, "100%"), (90, "90%")]) {
                                            draft.ui_scale = pick as f32 / 100.0;
                                        }
                                    });
                                    w::setting_row(ui, "Terminal font size", "", |ui| {
                                        ui.add(egui::DragValue::new(&mut draft.terminal_font_size).range(9.0..=28.0).speed(0.25));
                                    });
                                    w::setting_row(ui, "Editor font size", "", |ui| {
                                        ui.add(egui::DragValue::new(&mut draft.editor_font_size).range(9.0..=28.0).speed(0.25));
                                    });
                                    w::setting_row(ui, "Show hidden files", "Files starting with a dot.", |ui| {
                                        w::switch(ui, &mut draft.show_hidden_files);
                                    });
                                    w::setting_row(ui, "Ask before deleting", "Confirm before files are deleted.", |ui| {
                                        w::switch(ui, &mut draft.confirm_delete);
                                    });
                                    super::updates::shortcut_rows(ui, backend);
                                }
                                Section::Connections => {
                                    w::setting_row(ui, "Connect timeout", "Seconds to wait for a server to answer.", |ui| {
                                        ui.add(egui::DragValue::new(&mut draft.connect_timeout).range(3..=120).suffix(" s"));
                                    });
                                    w::setting_row(ui, "Keep-alive", "Seconds between keep-alive messages; 0 turns it off.", |ui| {
                                        ui.add(egui::DragValue::new(&mut draft.keepalive).range(0..=600).suffix(" s"));
                                    });
                                    w::setting_row(ui, "Trust OpenSSH known_hosts", "Also accept host keys already in ~/.ssh/known_hosts.", |ui| {
                                        w::switch(ui, &mut draft.use_openssh_known_hosts);
                                    });
                                    w::setting_row(ui, "Use SSH agent", "Try keys from Pageant or the OpenSSH agent.", |ui| {
                                        w::switch(ui, &mut draft.try_agent);
                                    });
                                }
                                Section::Monitoring => {
                                    w::setting_row(ui, "Sample every", "How often live metrics are read (1 s like Netdata).", |ui| {
                                        ui.add(egui::DragValue::new(&mut draft.sample_seconds).range(1..=30).suffix(" s"));
                                    });
                                    w::setting_row(ui, "Notify on alerts", "Show a message when an alert is raised or cleared.", |ui| {
                                        w::switch(ui, &mut draft.notify_alerts);
                                    });
                                    ui.add_space(8.0);
                                    w::section(ui, "Thresholds (warning / critical)");
                                    w::setting_row(ui, "CPU (1 minute average)", "", |ui| {
                                        num_field(ui, &mut draft.cpu_crit, 1.0..=100.0, " %");
                                        num_field(ui, &mut draft.cpu_warn, 1.0..=100.0, " %");
                                    });
                                    w::setting_row(ui, "Memory", "", |ui| {
                                        num_field(ui, &mut draft.mem_crit, 1.0..=100.0, " %");
                                        num_field(ui, &mut draft.mem_warn, 1.0..=100.0, " %");
                                    });
                                    w::setting_row(ui, "Disk space", "The fullest mount counts.", |ui| {
                                        num_field(ui, &mut draft.disk_crit, 1.0..=100.0, " %");
                                        num_field(ui, &mut draft.disk_warn, 1.0..=100.0, " %");
                                    });
                                }
                                Section::Ai => {
                                    ui.add(egui::Label::new(RichText::new("Let AI assistants such as Claude read your servers' health, alerts, logs and files through the Model Context Protocol. The server only listens on this computer (127.0.0.1) and every request needs the token below. Every call is written to the activity log.").color(TEXT_2)).wrap());
                                    ui.add_space(10.0);
                                    w::setting_row(ui, "Enable MCP server", "", |ui| {
                                        w::switch(ui, &mut draft.mcp_enabled);
                                    });
                                    w::setting_row(ui, "Port", "", |ui| {
                                        ui.add(egui::DragValue::new(&mut draft.mcp_port).range(1024..=65535));
                                    });
                                    w::setting_row(ui, "Allow running commands", "Lets the assistant run shell commands. Off by default.", |ui| {
                                        w::switch(ui, &mut draft.mcp_allow_commands);
                                    });
                                    w::setting_row(ui, "Allow file changes", "Lets the assistant write files. Off by default.", |ui| {
                                        w::switch(ui, &mut draft.mcp_allow_file_writes);
                                    });
                                    let status = backend.mcp_status.lock().clone();
                                    if !status.is_empty() {
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(status).color(TEXT_3));
                                    }
                                    ui.add_space(10.0);
                                    w::section(ui, "Connect an assistant");
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Token").color(TEXT_3));
                                        let shown = if self.show_token { draft.mcp_token.clone() } else { "•".repeat(24) };
                                        ui.label(RichText::new(shown).font(mono(12.0)).color(TEXT));
                                        if w::icon_button(ui, Icon::Eye, "Show").clicked() {
                                            self.show_token = !self.show_token;
                                        }
                                        if w::icon_button(ui, Icon::Copy, "Copy token").clicked() {
                                            ui.ctx().copy_text(draft.mcp_token.clone());
                                        }
                                        if w::button(ui, Kind::Ghost, Some(Icon::Refresh), "New token").clicked() {
                                            draft.mcp_token = crate::settings::new_token();
                                        }
                                    });
                                    let exe = std::env::current_exe().map(|p| p.display().to_string().replace('\\', "\\\\")).unwrap_or_else(|_| "vps-studio.exe".into());
                                    let config = format!("{{\n  \"mcpServers\": {{\n    \"vps-studio\": {{\n      \"command\": \"{exe}\",\n      \"args\": [\"--mcp\"]\n    }}\n  }}\n}}");
                                    ui.add_space(6.0);
                                    w::muted(ui, "Claude Desktop and other stdio clients (the app must be running):");
                                    code_block(ui, &config);
                                    let http = format!("claude mcp add --transport http vps-studio http://127.0.0.1:{}/mcp --header \"Authorization: Bearer <token>\"", draft.mcp_port);
                                    w::muted(ui, "Claude Code and other HTTP clients:");
                                    code_block(ui, &http);
                                    let events = backend.ai_events.lock().iter().rev().take(30).cloned().collect::<Vec<_>>();
                                    if !events.is_empty() {
                                        ui.add_space(8.0);
                                        w::section(ui, "Recent requests");
                                        for e in events {
                                            ui.horizontal(|ui| {
                                                w::dot(ui, if e.ok { OK } else { DANGER });
                                                ui.label(RichText::new(fmt::clock(e.time_ms)).font(mono(11.5)).color(TEXT_4));
                                                ui.label(RichText::new(&e.tool).font(mono(12.0)).color(ACCENT_HOVER));
                                                ui.label(RichText::new(&e.server).color(TEXT_2));
                                                ui.add(egui::Label::new(RichText::new(&e.detail).size(12.0).color(TEXT_3)).truncate());
                                            });
                                        }
                                    }
                                }
                                Section::Activity => {
                                    let audit = self.audit.get_or_insert_with(|| crate::store::read_audit(300));
                                    ui.horizontal(|ui| {
                                        w::muted(ui, "Changes made from this app, newest first.");
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if w::button(ui, Kind::Ghost, Some(Icon::Trash), "Clear").clicked() {
                                                let _ = crate::store::clear_audit();
                                                audit.clear();
                                            }
                                        });
                                    });
                                    ui.add_space(6.0);
                                    if audit.is_empty() {
                                        w::muted(ui, "Nothing yet.");
                                    }
                                    for e in audit.iter() {
                                        ui.horizontal(|ui| {
                                            w::dot(ui, if e.ok { OK } else { DANGER });
                                            ui.label(RichText::new(fmt::datetime(e.time / 1000)).font(mono(11.5)).color(TEXT_4));
                                            ui.label(RichText::new(&e.server).color(TEXT_2));
                                            ui.label(RichText::new(&e.action).font(mono(12.0)).color(ACCENT_HOVER));
                                            ui.add(egui::Label::new(RichText::new(&e.target).size(12.0).color(TEXT_3)).truncate());
                                        });
                                    }
                                }
                                Section::About => {
                                    ui.horizontal(|ui| {
                                        let (rect, _) = ui.allocate_exact_size(vec2(56.0, 56.0), Sense::hover());
                                        icons::logo(ui.painter(), rect);
                                        ui.add_space(10.0);
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(crate::brand::APP_NAME).font(strong(20.0)).color(TEXT));
                                            ui.label(RichText::new(format!("Version {}", crate::brand::VERSION)).color(TEXT_3));
                                        });
                                    });
                                    ui.add_space(12.0);
                                    ui.add(egui::Label::new(RichText::new("A native server control panel: terminal, files, an editor for files of any size, live metrics with alerts and anomaly detection, processes, services, logs, security checks and tunnels. Built in Rust with egui and russh.").color(TEXT_2)).wrap());
                                    ui.add_space(10.0);
                                    {
                                        let dir = crate::paths::data_dir();
                                        w::kv(ui, "Data folder", &dir.display().to_string());
                                    }
                                    ui.add_space(14.0);
                                    w::section(ui, "Updates");
                                    w::setting_row(ui, "Check for updates", "Asks GitHub for the newest release now and then. Nothing is installed until you press Update.", |ui| {
                                        w::switch(ui, &mut draft.check_updates);
                                    });
                                    ui.horizontal(|ui| {
                                        let checking = super::updates::is_checking();
                                        if w::button_enabled(ui, Kind::Secondary, Some(Icon::Refresh), "Check now", !checking).clicked() {
                                            super::updates::check_now(ui.ctx());
                                        }
                                        let (text, color) = super::updates::status_text();
                                        ui.label(RichText::new(text).color(color));
                                    });
                                }
                            }
                        });
                    });
                    ui.with_layout(Layout::right_to_left(Align::Max), |ui| {
                        Frame::new().inner_margin(Margin::symmetric(24, 14)).show(ui, |ui| {
                            ui.set_height(32.0);
                            let changed = Some(&*draft) != Some(&*backend.settings.read());
                            if w::button_enabled(ui, Kind::Primary, None, "Save", changed).clicked() {
                                if draft.cpu_warn > draft.cpu_crit {
                                    std::mem::swap(&mut draft.cpu_warn, &mut draft.cpu_crit);
                                }
                                if draft.mem_warn > draft.mem_crit {
                                    std::mem::swap(&mut draft.mem_warn, &mut draft.mem_crit);
                                }
                                if draft.disk_warn > draft.disk_crit {
                                    std::mem::swap(&mut draft.disk_warn, &mut draft.disk_crit);
                                }
                                draft.save();
                                *backend.settings.write() = draft.clone();
                                saved = true;
                            }
                            if changed && w::button(ui, Kind::Ghost, None, "Discard changes").clicked() {
                                *draft = backend.settings.read().clone();
                            }
                        });
                    });
                });
            });
        });
        if modal.should_close() || close {
            self.open = false;
        }
        saved
    }
}

fn code_block(ui: &mut egui::Ui, text: &str) {
    Frame::new().fill(BG).corner_radius(R_SM).inner_margin(Margin::same(10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            let text_w = (ui.available_width() - 36.0).max(120.0);
            w::column(ui, text_w, |ui| {
                ui.add(egui::Label::new(RichText::new(text).font(mono(11.5)).color(TEXT)).wrap());
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if w::icon_button(ui, Icon::Copy, "Copy").clicked() {
                    ui.ctx().copy_text(text.to_owned());
                }
            });
        });
    });
    ui.add_space(6.0);
}
