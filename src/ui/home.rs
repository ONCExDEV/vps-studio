//! The server list: saved servers, quick connect, import, and the server editor.

use std::sync::Arc;

use egui::{vec2, Align, Align2, Color32, Frame, Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, Ui};

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Kind};
use crate::backend::{Backend, Live, Notice};
use crate::error::AppResult;
use crate::rt::Task;
use crate::store::{self, AuthMethod, Connection};

const COLORS: [&str; 8] = ["#8b5cf6", "#60a5fa", "#34d399", "#fbbf24", "#f87171", "#f472b6", "#22d3ee", "#a1a7b3"];

pub fn parse_color(hex: &str) -> Color32 {
    let h = hex.trim_start_matches('#');
    if h.len() == 6 {
        if let Ok(v) = u32::from_str_radix(h, 16) {
            return Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8);
        }
    }
    ACCENT
}

struct Editor {
    connection: Connection,
    port_text: String,
    password: String,
    passphrase: String,
    clear_password: bool,
    sudo: String,
    clear_sudo: bool,
    error: Option<String>,
}

pub struct Home {
    servers: Vec<Connection>,
    load_error: Option<String>,
    filter: String,
    quick: String,
    connecting: Option<(String, Task<AppResult<Arc<Live>>>)>,
    editor: Option<Editor>,
    confirm_delete: Option<Connection>,
    import_hosts: Option<Vec<(crate::import::SshConfigHost, bool)>>,
    /// Set when the user picks a server that is already connected; the app switches to it.
    pub switch_to: Option<String>,
}

impl Home {
    pub fn new(backend: &Arc<Backend>) -> Self {
        let mut home = Home { servers: Vec::new(), load_error: None, filter: String::new(), quick: String::new(), connecting: None, editor: None, confirm_delete: None, import_hosts: None, switch_to: None };
        home.import_legacy_once(backend);
        home.reload();
        home
    }

    fn reload(&mut self) {
        match store::list_connections() {
            Ok(list) => {
                self.servers = list;
                self.load_error = None;
            }
            Err(e) => self.load_error = Some(e.to_string()),
        }
    }

    /// Brings servers over from the Electron version on first start.
    fn import_legacy_once(&mut self, backend: &Arc<Backend>) {
        if backend.settings.read().imported_legacy {
            return;
        }
        let mut imported = 0;
        if let Some(dir) = crate::import::legacy_dir() {
            if let Ok(list) = crate::import::read_legacy(&dir) {
                let existing = store::list_connections().unwrap_or_default();
                for item in list {
                    let c = &item.connection;
                    if existing.iter().any(|e| e.host == c.host && e.username == c.username && e.port == c.port) {
                        continue;
                    }
                    if let Ok(saved) = store::save_connection(item.connection.clone()) {
                        imported += 1;
                        if let Some(p) = &item.password {
                            let _ = backend.save_secret(&saved.id, "password", Some(p));
                        }
                        if let Some(p) = &item.passphrase {
                            let _ = backend.save_secret(&saved.id, "passphrase", Some(p));
                        }
                    }
                }
            }
        }
        {
            let mut s = backend.settings.write();
            s.imported_legacy = true;
            s.save();
        }
        if imported > 0 {
            backend.notify(Notice::Success(format!("Imported {imported} server{} from the previous VPS Studio", if imported == 1 { "" } else { "s" })));
        }
    }

    pub fn add_server(&mut self) {
        let connection = Connection { port: 22, username: "root".into(), color: COLORS[0].into(), start_path: "~".into(), ..Default::default() };
        self.editor = Some(Editor { port_text: "22".into(), connection, password: String::new(), passphrase: String::new(), clear_password: false, sudo: String::new(), clear_sudo: false, error: None });
    }

    fn edit(&mut self, connection: &Connection) {
        self.editor = Some(Editor {
            port_text: connection.port.to_string(),
            connection: connection.clone(),
            password: String::new(),
            passphrase: String::new(),
            clear_password: false,
            sudo: String::new(),
            clear_sudo: false,
            error: None,
        });
    }

    pub fn connect_saved(&mut self, backend: &Arc<Backend>, id: &str) {
        self.reload();
        if let Some(c) = self.servers.iter().find(|c| c.id == id).cloned() {
            self.connect(backend, c, None);
        }
    }

    fn connect(&mut self, backend: &Arc<Backend>, connection: Connection, password: Option<String>) {
        if self.connecting.is_some() {
            return;
        }
        let name = if connection.name.is_empty() { connection.host.clone() } else { connection.name.clone() };
        let b = backend.clone();
        let task = Task::spawn(&backend.ctx, async move { b.connect(connection, password).await });
        self.connecting = Some((name, task));
    }

    fn quick_connect(&mut self, backend: &Arc<Backend>) {
        let text = self.quick.trim().trim_start_matches("ssh ").trim();
        if text.is_empty() {
            return;
        }
        let (user, rest) = match text.split_once('@') {
            Some((u, r)) => (u.to_owned(), r.to_owned()),
            None => ("root".to_owned(), text.to_owned()),
        };
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_owned(), p.parse().unwrap_or(22)),
            _ => (rest.clone(), 22),
        };
        let connection = Connection { name: host.clone(), host, port, username: user, ..Default::default() };
        if let Err(e) = store::validate(&connection) {
            backend.notify(Notice::Error(e.to_string()));
            return;
        }
        self.connect(backend, connection, None);
    }

    pub fn ui(&mut self, ui: &mut Ui, backend: &Arc<Backend>) {
        if let Some((name, task)) = &mut self.connecting {
            if let Some(result) = task.poll() {
                match result {
                    Ok(_) => {}
                    Err(crate::error::AppError::Cancelled) => {}
                    Err(e) => backend.notify(Notice::Error(format!("{name}: {e}"))),
                }
                self.connecting = None;
                self.reload();
            }
        }

        let connected: Vec<String> = backend.sessions.read().iter().map(|l| l.connection.id.clone()).collect();
        let mut connect: Option<Connection> = None;
        let mut edit: Option<Connection> = None;
        let mut delete: Option<Connection> = None;
        let mut duplicate: Option<Connection> = None;
        let mut reload_after = false;

        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let max_w = 1080.0f32.min(ui.available_width() - 64.0);
            let side = ((ui.available_width() - max_w) / 2.0).max(32.0);
            Frame::new().inner_margin(Margin { left: side as i8, right: side as i8, top: 36, bottom: 32 }).show(ui, |ui| {
                ui.set_max_width(max_w);
                // Header
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Servers").font(strong(24.0)).color(TEXT));
                        let n = self.servers.len();
                        w::muted(ui, &if n == 0 { "Connect to a server to get started".to_owned() } else { format!("{n} saved · {} connected", connected.len()) });
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if w::button(ui, Kind::Primary, Some(Icon::Plus), "Add server").clicked() {
                            self.add_server();
                        }
                        let r = w::button(ui, Kind::Secondary, Some(Icon::Download), "Import");
                        egui::Popup::menu(&r).show(|ui| {
                            ui.set_min_width(220.0);
                            if ui.button("From ~/.ssh/config…").clicked() {
                                let existing = &self.servers;
                                self.import_hosts = Some(
                                    crate::import::read_ssh_config()
                                        .into_iter()
                                        .map(|h| {
                                            let new = !existing.iter().any(|e| e.host == h.host && (h.user.is_empty() || e.username == h.user));
                                            (h, new)
                                        })
                                        .collect(),
                                );
                            }
                            if ui.button("From the previous VPS Studio").clicked() {
                                backend.settings.write().imported_legacy = false;
                                self.import_legacy_once(backend);
                                self.reload();
                            }
                        });
                    });
                });
                ui.add_space(18.0);

                // Quick connect
                ui.horizontal(|ui| {
                    let width = ui.available_width() - 250.0;
                    let r = w::input(ui, &mut self.quick, "Quick connect:  user@host:port", width.max(200.0));
                    let enter = w::submitted(ui, &r);
                    if w::button(ui, Kind::Secondary, Some(Icon::Plug), "Connect").clicked() || enter {
                        self.quick_connect(backend);
                    }
                    w::search(ui, &mut self.filter, "Filter", ui.available_width());
                });
                ui.add_space(18.0);

                if let Some(e) = &self.load_error {
                    w::error_box(ui, e);
                    ui.add_space(12.0);
                }

                if self.servers.is_empty() {
                    welcome(ui);
                    return;
                }

                let needle = self.filter.to_lowercase();
                let mut list: Vec<&Connection> = self
                    .servers
                    .iter()
                    .filter(|c| needle.is_empty() || c.name.to_lowercase().contains(&needle) || c.host.to_lowercase().contains(&needle) || c.group.to_lowercase().contains(&needle))
                    .collect();
                list.sort_by_key(|c| (!c.favorite, std::cmp::Reverse(c.last_used_at.unwrap_or(0))));

                let gap = 12.0;
                let cols = ((ui.available_width() + gap) / (300.0 + gap)).floor().max(1.0) as usize;
                let card_w = (ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32;
                for chunk in list.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for c in chunk {
                            let is_connected = connected.contains(&c.id);
                            let busy = self.connecting.as_ref().map(|(n, _)| n == &c.name).unwrap_or(false);
                            match server_card(ui, c, card_w, is_connected, busy, backend) {
                                CardAction::None => {}
                                CardAction::Connect => connect = Some((*c).clone()),
                                CardAction::Edit => edit = Some((*c).clone()),
                                CardAction::Delete => delete = Some((*c).clone()),
                                CardAction::Duplicate => duplicate = Some((*c).clone()),
                                CardAction::Favorite => {
                                    let mut copy = (*c).clone();
                                    copy.favorite = !copy.favorite;
                                    let _ = store::save_connection(copy);
                                    reload_after = true;
                                }
                            }
                        }
                    });
                    ui.add_space(gap);
                }
            });
        });

        if let Some(c) = connect {
            let open = backend.sessions.read().iter().find(|l| l.connection.id == c.id).map(|l| l.id().to_owned());
            if let Some(id) = open {
                self.switch_to = Some(id);
            } else {
                self.connect(backend, c, None);
            }
        }
        if let Some(c) = edit {
            self.edit(&c);
        }
        if let Some(c) = duplicate {
            let mut copy = c.clone();
            copy.id.clear();
            copy.name = format!("{} (copy)", c.name);
            let _ = store::save_connection(copy);
            self.reload();
        }
        if let Some(c) = delete {
            self.confirm_delete = Some(c);
        }
        if reload_after {
            self.reload();
        }

        self.connecting_overlay(ui.ctx(), backend);
        self.editor_dialog(ui.ctx(), backend);
        self.delete_dialog(ui.ctx(), backend);
        self.import_dialog(ui.ctx());
    }

    fn connecting_overlay(&mut self, ctx: &egui::Context, backend: &Backend) {
        let Some((name, _)) = &self.connecting else { return };
        if !backend.prompts.lock().is_empty() {
            return;
        }
        let name = name.clone();
        let progress = backend.progress.lock().clone().unwrap_or_else(|| "Connecting".into());
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("connecting")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(18.0).color(ACCENT_HOVER));
                ui.label(RichText::new(format!("Connecting to {name}")).font(strong(15.0)).color(TEXT));
            });
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(progress).color(TEXT_3)).wrap());
            ui.add_space(14.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if w::button(ui, Kind::Secondary, None, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            if let Some((_, task)) = self.connecting.take() {
                task.abort();
            }
            backend.prompts.lock().clear();
            *backend.progress.lock() = None;
        }
    }

    fn delete_dialog(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) {
        let Some(c) = self.confirm_delete.clone() else { return };
        let mut close = false;
        egui::Modal::new(egui::Id::unique("delete-server")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(360.0);
            w::title(ui, &format!("Remove {}?", c.name));
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new("The server and its saved passwords are removed from this computer. Nothing changes on the server.").color(TEXT_2)).wrap());
            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if w::button(ui, Kind::Danger, Some(Icon::Trash), "Remove").clicked() {
                    let _ = store::delete_connection(&c.id);
                    let _ = backend.with_vault(|v| v.remove_prefix(&format!("conn:{}:", c.id)));
                    close = true;
                }
                if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                    close = true;
                }
            });
        });
        if close {
            self.confirm_delete = None;
            self.reload();
        }
    }

    fn import_dialog(&mut self, ctx: &egui::Context) {
        let Some(hosts) = &mut self.import_hosts else { return };
        let mut close = false;
        let mut import = false;
        egui::Modal::new(egui::Id::unique("import-ssh")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(460.0);
            w::title(ui, "Import from ~/.ssh/config");
            ui.add_space(8.0);
            if hosts.is_empty() {
                w::muted(ui, "No hosts were found in ~/.ssh/config.");
            } else {
                ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    for (h, selected) in hosts.iter_mut() {
                        ui.horizontal(|ui| {
                            ui.checkbox(selected, "");
                            ui.label(RichText::new(&h.alias).color(TEXT));
                            ui.label(RichText::new(format!("{}@{}:{}", if h.user.is_empty() { "?" } else { &h.user }, h.host, h.port)).font(mono(12.0)).color(TEXT_3));
                        });
                    }
                });
            }
            ui.add_space(14.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !hosts.is_empty() && w::button(ui, Kind::Primary, None, "Import selected").clicked() {
                    import = true;
                }
                if w::button(ui, Kind::Ghost, None, "Close").clicked() {
                    close = true;
                }
            });
        });
        if import {
            let user = std::env::var("USERNAME").unwrap_or_else(|_| "root".into());
            for (h, selected) in hosts.iter() {
                if *selected {
                    let _ = store::save_connection(crate::import::to_connection(h, &user));
                }
            }
            close = true;
        }
        if close {
            self.import_hosts = None;
            self.reload();
        }
    }

    fn editor_dialog(&mut self, ctx: &egui::Context, backend: &Arc<Backend>) {
        let Some(ed) = &mut self.editor else { return };
        let mut close = false;
        let mut save = false;
        let mut save_connect = false;
        let others: Vec<Connection> = self.servers.iter().filter(|c| c.id != ed.connection.id).cloned().collect();
        let modal = egui::Modal::new(egui::Id::unique("server-editor")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(480.0);
            w::title(ui, if ed.connection.id.is_empty() { "Add server" } else { "Edit server" });
            ui.add_space(14.0);
            let c = &mut ed.connection;
            let full = ui.available_width();
            w::field(ui, "Name", |ui| {
                w::input(ui, &mut c.name, "My server", full);
            });
            ui.horizontal(|ui| {
                let host_w = full - 108.0;
                ui.vertical(|ui| {
                    ui.set_width(host_w);
                    w::field(ui, "Host", |ui| {
                        w::input(ui, &mut c.host, "203.0.113.10 or server.example.com", host_w);
                    });
                });
                ui.vertical(|ui| {
                    w::field(ui, "Port", |ui| {
                        w::input(ui, &mut ed.port_text, "22", 92.0);
                    });
                });
            });
            w::field(ui, "User", |ui| {
                w::input(ui, &mut c.username, "root", full);
            });
            w::field(ui, "Sign in with", |ui| {
                w::segmented(ui, &mut c.auth, &[(AuthMethod::Password, "Password"), (AuthMethod::Key, "Key file"), (AuthMethod::Agent, "SSH agent")]);
            });
            match c.auth {
                AuthMethod::Password => {
                    let saved = !c.id.is_empty() && backend.has_secret(&c.id, "password");
                    w::field(ui, if saved { "Password (saved — leave empty to keep)" } else { "Password (optional, asked when empty)" }, |ui| {
                        w::password(ui, &mut ed.password, "", full);
                    });
                    if saved {
                        ui.checkbox(&mut ed.clear_password, RichText::new("Forget the saved password").color(TEXT_2));
                        ui.add_space(6.0);
                    }
                }
                AuthMethod::Key => {
                    w::field(ui, "Key file (empty: try ~/.ssh/id_ed25519, id_ecdsa, id_rsa)", |ui| {
                        ui.horizontal(|ui| {
                            w::input(ui, &mut c.key_path, "~/.ssh/id_ed25519", full - 90.0);
                            if w::button(ui, Kind::Secondary, None, "Browse").clicked() {
                                let start = dirs::home_dir().map(|h| h.join(".ssh")).unwrap_or_default();
                                if let Some(p) = rfd::FileDialog::new().set_directory(start).pick_file() {
                                    c.key_path = p.display().to_string();
                                }
                            }
                        });
                    });
                    w::field(ui, "Passphrase (optional)", |ui| {
                        w::password(ui, &mut ed.passphrase, "", full);
                    });
                }
                AuthMethod::Agent => {
                    w::muted(ui, "Uses the keys loaded in the Windows OpenSSH agent or Pageant.");
                    ui.add_space(8.0);
                }
            }
            egui::CollapsingHeader::new(RichText::new("More options").color(TEXT_2)).show(ui, |ui| {
                if c.username != "root" {
                    let saved = !c.id.is_empty() && backend.has_secret(&c.id, "sudo");
                    w::field(ui, if saved { "sudo password (saved — leave empty to keep)" } else { "sudo password (optional, used for admin tasks)" }, |ui| {
                        w::password(ui, &mut ed.sudo, "", full - 20.0);
                    });
                    if saved {
                        ui.checkbox(&mut ed.clear_sudo, RichText::new("Forget the saved sudo password").color(TEXT_2));
                        ui.add_space(6.0);
                    }
                }
                w::field(ui, "Jump host", |ui| {
                    let label = c.jump_id.as_ref().and_then(|id| others.iter().find(|o| &o.id == id)).map(|o| o.name.clone()).unwrap_or_else(|| "None".into());
                    egui::ComboBox::from_id_salt("jump").selected_text(label).width(full - 20.0).show_ui(ui, |ui| {
                        ui.selectable_value(&mut c.jump_id, None, "None");
                        for o in &others {
                            ui.selectable_value(&mut c.jump_id, Some(o.id.clone()), &o.name);
                        }
                    });
                });
                w::field(ui, "Start folder", |ui| {
                    w::input(ui, &mut c.start_path, "~", full - 20.0);
                });
                w::field(ui, "Group", |ui| {
                    w::input(ui, &mut c.group, "Production, Home lab…", full - 20.0);
                });
                w::field(ui, "Colour", |ui| {
                    ui.horizontal(|ui| {
                        for hex in COLORS {
                            let color = parse_color(hex);
                            let (rect, r) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::click());
                            ui.painter().circle_filled(rect.center(), 9.0, color);
                            if c.color == hex {
                                ui.painter().circle_stroke(rect.center(), 11.0, Stroke::new(1.5, TEXT));
                            }
                            if r.clicked() {
                                c.color = hex.into();
                            }
                        }
                    });
                });
                w::field(ui, "Notes", |ui| {
                    ui.add(egui::TextEdit::multiline(&mut c.notes).desired_rows(2).desired_width(full - 20.0).background_color(BG));
                });
            });
            if let Some(e) = &ed.error {
                ui.add_space(6.0);
                w::error_box(ui, e);
            }
            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if w::button(ui, Kind::Primary, None, "Save and connect").clicked() {
                    save_connect = true;
                }
                if w::button(ui, Kind::Secondary, None, "Save").clicked() {
                    save = true;
                }
                if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                    close = true;
                }
            });
        });
        if modal.should_close() {
            close = true;
        }
        if save || save_connect {
            ed.connection.port = ed.port_text.trim().parse().unwrap_or(0);
            match store::save_connection(ed.connection.clone()) {
                Ok(saved) => {
                    if !ed.password.is_empty() {
                        let _ = backend.save_secret(&saved.id, "password", Some(&ed.password));
                    } else if ed.clear_password {
                        let _ = backend.save_secret(&saved.id, "password", None);
                    }
                    if !ed.passphrase.is_empty() {
                        let _ = backend.save_secret(&saved.id, "passphrase", Some(&ed.passphrase));
                    }
                    if !ed.sudo.is_empty() {
                        let _ = backend.save_secret(&saved.id, "sudo", Some(&ed.sudo));
                    } else if ed.clear_sudo {
                        let _ = backend.save_secret(&saved.id, "sudo", None);
                    }
                    zeroize::Zeroize::zeroize(&mut ed.sudo);
                    zeroize::Zeroize::zeroize(&mut ed.password);
                    zeroize::Zeroize::zeroize(&mut ed.passphrase);
                    self.editor = None;
                    self.reload();
                    if save_connect {
                        self.connect(backend, saved, None);
                    }
                    return;
                }
                Err(e) => ed.error = Some(e.to_string()),
            }
        }
        if close {
            self.editor = None;
        }
    }
}

enum CardAction {
    None,
    Connect,
    Edit,
    Delete,
    Duplicate,
    Favorite,
}

fn server_card(ui: &mut Ui, c: &Connection, width: f32, connected: bool, busy: bool, backend: &Backend) -> CardAction {
    let mut action = CardAction::None;
    let (rect, response) = ui.allocate_exact_size(vec2(width, 96.0), Sense::click());
    let hovered = response.hovered();
    let painter = ui.painter();
    painter.rect(rect, R_LG, if hovered { SURFACE_3 } else { SURFACE_2 }, Stroke::new(1.0, if hovered { BORDER_STRONG } else { BORDER }), StrokeKind::Inside);

    let color = parse_color(&c.color);
    let avatar = Rect::from_min_size(rect.min + vec2(16.0, 18.0), vec2(36.0, 36.0));
    painter.rect_filled(avatar, R, alpha(color, 36));
    let initial: String = c.name.chars().find(|ch| ch.is_alphanumeric()).map(|ch| ch.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
    painter.text(avatar.center(), Align2::CENTER_CENTER, initial, strong(15.0), color);

    let text_left = avatar.right() + 12.0;
    let text_rect = Rect::from_min_max(Pos2::new(text_left, rect.top() + 16.0), Pos2::new(rect.right() - 70.0, rect.top() + 36.0));
    w::clipped_text(ui, text_rect, &c.name, strong(14.0), TEXT, false);
    let sub_rect = Rect::from_min_max(Pos2::new(text_left, rect.top() + 36.0), Pos2::new(rect.right() - 16.0, rect.top() + 54.0));
    let port = if c.port == 22 { String::new() } else { format!(":{}", c.port) };
    w::clipped_text(ui, sub_rect, &format!("{}@{}{}", c.username, c.host, port), mono(12.0), TEXT_3, false);

    // Footer
    let fy = rect.bottom() - 22.0;
    let mut x = rect.left() + 16.0;
    let pill = |x: &mut f32, text: &str, color: Color32| {
        let g = ui.painter().layout_no_wrap(text.to_owned(), body(11.0), color);
        let r = Rect::from_min_size(Pos2::new(*x, fy - 9.0), vec2(g.size().x + 12.0, 18.0));
        ui.painter().rect_filled(r, 9.0, if color == TEXT_3 { SURFACE_1 } else { soft(color) });
        ui.painter().galley(r.center() - g.size() / 2.0, g, color);
        *x += r.width() + 6.0;
    };
    if connected {
        pill(&mut x, "Connected", OK);
    } else if busy {
        pill(&mut x, "Connecting…", ACCENT_HOVER);
    }
    if !c.group.is_empty() {
        pill(&mut x, &c.group, TEXT_3);
    }
    let auth = match c.auth {
        AuthMethod::Password => {
            if backend.has_secret(&c.id, "password") {
                "Password saved"
            } else {
                "Password"
            }
        }
        AuthMethod::Key => "Key",
        AuthMethod::Agent => "Agent",
    };
    pill(&mut x, auth, TEXT_3);
    if let Some(t) = c.last_used_at {
        ui.painter().text(Pos2::new(rect.right() - 16.0, fy), Align2::RIGHT_CENTER, super::fmt::ago(t), body(11.0), TEXT_4);
    }

    // Hover actions
    let mut over_button = false;
    if hovered || c.favorite {
        let star = Rect::from_min_size(Pos2::new(rect.right() - 64.0, rect.top() + 12.0), vec2(24.0, 24.0));
        let r = ui.interact(star, ui.scope_id().with(("star", &c.id)), Sense::click());
        over_button |= r.hovered();
        icons::paint(ui.painter(), star.shrink(5.0), Icon::Star, if c.favorite { WARN } else if r.hovered() { TEXT } else { TEXT_4 });
        if r.on_hover_text(if c.favorite { "Unpin" } else { "Pin to top" }).clicked() {
            action = CardAction::Favorite;
        }
    }
    if hovered || egui::Popup::is_id_open(ui.ctx(), ui.scope_id().with(("more", &c.id)).with("popup")) {
        let more = Rect::from_min_size(Pos2::new(rect.right() - 38.0, rect.top() + 12.0), vec2(24.0, 24.0));
        let r = ui.interact(more, ui.scope_id().with(("more", &c.id)), Sense::click());
        over_button |= r.hovered();
        if r.hovered() {
            ui.painter().rect_filled(more, R_SM, SURFACE_1);
        }
        icons::paint(ui.painter(), more.shrink(5.0), Icon::More, TEXT_2);
        egui::Popup::menu(&r).id(ui.scope_id().with(("more", &c.id)).with("popup")).show(|ui| card_menu(ui, &mut action));
    }
    response.context_menu(|ui| card_menu(ui, &mut action));
    if response.clicked() && !over_button {
        action = CardAction::Connect;
    }
    if response.double_clicked() {
        action = CardAction::Connect;
    }
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response.on_hover_text(if c.notes.is_empty() { "Click to connect" } else { &c.notes });
    action
}

fn card_menu(ui: &mut Ui, action: &mut CardAction) {
    ui.set_min_width(160.0);
    if ui.button("Connect").clicked() {
        *action = CardAction::Connect;
    }
    if ui.button("Edit…").clicked() {
        *action = CardAction::Edit;
    }
    if ui.button("Duplicate").clicked() {
        *action = CardAction::Duplicate;
    }
    ui.separator();
    if ui.button(RichText::new("Remove…").color(DANGER)).clicked() {
        *action = CardAction::Delete;
    }
}

fn welcome(ui: &mut Ui) {
    w::card_padded(ui, 28, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(56.0, 56.0), Sense::hover());
            icons::logo(ui.painter(), rect);
            ui.add_space(12.0);
            ui.label(RichText::new("Welcome to VPS Studio").font(strong(18.0)).color(TEXT));
            ui.add_space(4.0);
            ui.label(RichText::new("Add a server, or type user@host above to connect once.").color(TEXT_3));
            ui.label(RichText::new("Everything runs over your own SSH connection. Nothing is installed on the server.").color(TEXT_3));
        });
    });
}
