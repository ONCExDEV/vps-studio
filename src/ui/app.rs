//! The window: top bar with sessions, the panel rail, the status bar, and the
//! overlays (command palette, prompts, settings, toasts).

use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{vec2, Align, Align2, CentralPanel, Color32, Frame, Key, KeyboardShortcut, Layout, Margin, Modifiers, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Ui};

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w};
use super::{editor, files, fmt, home, logs, overview, palette, processes, prompts, security, services, settings_view, terminal, tunnels, updates, Action, Ctx, Panel};
use crate::backend::{Backend, Live, Notice};
use crate::monitor::Level;

pub struct Workspace {
    pub live: Arc<Live>,
    pub panel: Panel,
    pub overview: overview::View,
    pub terminal: terminal::View,
    pub files: files::View,
    pub editor: editor::View,
    pub processes: processes::View,
    pub services: services::View,
    pub logs: logs::View,
    pub security: security::View,
    pub tunnels: tunnels::View,
    pub unlock_open: bool,
    pub unlock_password: String,
    pub unlock_remember: bool,
    pub unlock_task: Option<crate::rt::Task<crate::error::AppResult<()>>>,
}

impl Workspace {
    fn new(live: Arc<Live>, start_path: String) -> Self {
        Workspace {
            panel: Panel::Overview,
            overview: overview::View::default(),
            terminal: terminal::View::default(),
            files: files::View::new(start_path),
            editor: editor::View::default(),
            processes: processes::View::default(),
            services: services::View::default(),
            logs: logs::View::default(),
            security: security::View::default(),
            tunnels: tunnels::View::default(),
            unlock_open: false,
            unlock_password: String::new(),
            unlock_remember: true,
            unlock_task: None,
            live,
        }
    }
}

struct Toast {
    notice: Notice,
    at: Instant,
}

pub struct App {
    backend: Arc<Backend>,
    home: home::Home,
    workspaces: Vec<Workspace>,
    active: Option<String>,
    palette: palette::Palette,
    prompts: prompts::Prompts,
    settings: settings_view::SettingsView,
    toasts: Vec<Toast>,
    mcp_started: Option<u16>,
    updates: updates::Updates,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        super::theme::install_fonts(&cc.egui_ctx);
        super::theme::apply(&cc.egui_ctx);
        let backend = Backend::new(cc.egui_ctx.clone());
        let scale = backend.settings.read().ui_scale;
        cc.egui_ctx.set_zoom_factor(scale.clamp(0.75, 2.0));
        let mut app = App {
            home: home::Home::new(&backend),
            backend,
            workspaces: Vec::new(),
            active: None,
            palette: palette::Palette::default(),
            prompts: prompts::Prompts::default(),
            settings: settings_view::SettingsView::default(),
            toasts: Vec::new(),
            mcp_started: None,
            updates: updates::Updates::default(),
        };
        app.sync_mcp();
        app
    }

    fn sync_mcp(&mut self) {
        let (enabled, port) = {
            let s = self.backend.settings.read();
            (s.mcp_enabled, s.mcp_port)
        };
        if enabled && self.mcp_started != Some(port) {
            crate::mcp::start(self.backend.clone());
            self.mcp_started = Some(port);
        } else if !enabled && self.mcp_started.is_some() {
            crate::mcp::stop(&self.backend);
            self.mcp_started = None;
        }
    }

    fn workspace(&mut self) -> Option<&mut Workspace> {
        let id = self.active.clone()?;
        self.workspaces.iter_mut().find(|w| w.live.id() == id)
    }

    /// Keeps the workspaces in step with the backend's live sessions.
    fn sync_sessions(&mut self) {
        let live: Vec<Arc<Live>> = self.backend.sessions.read().clone();
        self.workspaces.retain(|w| live.iter().any(|l| l.id() == w.live.id()));
        for l in live {
            if !self.workspaces.iter().any(|w| w.live.id() == l.id()) {
                let start = if l.connection.start_path.trim().is_empty() { "~".to_owned() } else { l.connection.start_path.clone() };
                self.workspaces.push(Workspace::new(l.clone(), start));
                self.active = Some(l.id().to_owned());
            }
        }
        if let Some(id) = &self.active {
            if !self.workspaces.iter().any(|w| w.live.id() == id) {
                self.active = self.workspaces.last().map(|w| w.live.id().to_owned());
            }
        }
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let terminal_focused = self.workspace().map(|w| w.panel == Panel::Terminal && w.terminal.has_focus(ctx)).unwrap_or(false);
        let palette_short = KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::SHIFT, Key::P);
        let palette_k = KeyboardShortcut::new(Modifiers::COMMAND, Key::K);
        if ctx.input_mut(|i| i.consume_shortcut(&palette_short)) || (!terminal_focused && ctx.input_mut(|i| i.consume_shortcut(&palette_k))) {
            self.palette.toggle();
        }
        if ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::Comma))) {
            self.settings.open = true;
        }
        if !terminal_focused {
            let keys = [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5, Key::Num6, Key::Num7, Key::Num8, Key::Num9];
            for (i, key) in keys.iter().enumerate() {
                if ctx.input_mut(|inp| inp.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, *key))) {
                    if let Some(ws) = self.workspace() {
                        ws.panel = Panel::ALL[i];
                    }
                }
            }
        }
        if ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::CTRL, Key::Tab))) && !self.workspaces.is_empty() {
            let pos = self.active.as_ref().and_then(|id| self.workspaces.iter().position(|w| w.live.id() == id)).map(|p| p + 1).unwrap_or(0);
            self.active = Some(self.workspaces[pos % self.workspaces.len()].live.id().to_owned());
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        egui::Panel::top("top").exact_size(46.0).frame(Frame::new().fill(BG).inner_margin(Margin { left: 12, right: 10, top: 0, bottom: 0 })).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                // Logo doubles as the home button.
                let (rect, response) = ui.allocate_exact_size(vec2(26.0, 26.0), Sense::click());
                icons::logo(ui.painter(), rect.shrink(1.0));
                if response.on_hover_text("Servers").clicked() {
                    self.active = None;
                }
                ui.add_space(6.0);
                if self.active.is_none() {
                    ui.label(RichText::new("VPS Studio").font(strong(14.0)).color(TEXT));
                    ui.add_space(8.0);
                }
                let mut close = None;
                let mut select = None;
                for ws in &self.workspaces {
                    let selected = self.active.as_deref() == Some(ws.live.id());
                    let level = ws.live.monitor.state.read().worst();
                    let (sel, cls) = session_tab(ui, ws.live.name(), selected, level);
                    if sel {
                        select = Some(ws.live.id().to_owned());
                    }
                    if cls {
                        close = Some(ws.live.id().to_owned());
                    }
                }
                if let Some(id) = select {
                    self.active = Some(id);
                }
                if let Some(id) = close {
                    self.backend.disconnect(&id);
                }
                if !self.workspaces.is_empty() && w::icon_button(ui, Icon::Plus, "Connect to another server").clicked() {
                    self.active = None;
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if w::icon_button(ui, Icon::Settings, &format!("Settings ({}+,)", fmt::MOD)).clicked() {
                        self.settings.open = true;
                    }
                    let mcp_on = self.backend.settings.read().mcp_enabled;
                    self.updates.top_button(ui);
                    if mcp_on {
                        let r = w::icon_button_sized(ui, Icon::Sparkles, "", 28.0, true);
                        let status = self.backend.mcp_status.lock().clone();
                        if r.on_hover_text(format!("AI access (MCP) is on. {status}")).clicked() {
                            self.settings.open = true;
                            self.settings.section = settings_view::Section::Ai;
                        }
                    }
                    ui.add_space(4.0);
                    // Palette trigger styled as a search field.
                    let (rect, response) = ui.allocate_exact_size(vec2(260.0, 30.0), Sense::click());
                    let hovered = response.hovered();
                    ui.painter().rect(rect, R_SM, if hovered { SURFACE_2 } else { SURFACE_1 }, Stroke::new(1.0, BORDER), StrokeKind::Inside);
                    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 16.0, rect.center().y), vec2(14.0, 14.0)), Icon::Search, TEXT_3);
                    ui.painter().text(Pos2::new(rect.left() + 30.0, rect.center().y), Align2::LEFT_CENTER, "Search or run a command", body(12.5), TEXT_3);
                    let kbd = Rect::from_min_max(Pos2::new(rect.right() - 50.0, rect.top() + 6.0), Pos2::new(rect.right() - 6.0, rect.bottom() - 6.0));
                    ui.painter().rect_filled(kbd, 4.0, SURFACE_3);
                    ui.painter().text(kbd.center(), Align2::CENTER_CENTER, &format!("{} K", fmt::MOD), mono(10.5), TEXT_3);
                    if response.clicked() {
                        self.palette.toggle();
                    }
                });
            });
        });
    }

    fn rail(&mut self, ui: &mut Ui) {
        let Some(ws) = self.workspace() else { return };
        let mut chosen = None;
        let mut disconnect = false;
        let current = ws.panel;
        let dirty = ws.editor.dirty_count();
        let alerts = ws.live.monitor.state.read().worst();
        egui::Panel::left("rail").exact_size(56.0).resizable(false).frame(Frame::new().fill(BG).inner_margin(Margin::symmetric(8, 8))).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                for (i, panel) in Panel::ALL.into_iter().enumerate() {
                    let r = w::icon_button_sized(ui, panel.icon(), "", 40.0, current == panel);
                    if panel == Panel::Editor && dirty > 0 {
                        ui.painter().circle_filled(r.rect.right_top() + vec2(-9.0, 9.0), 3.5, ACCENT_HOVER);
                    }
                    if panel == Panel::Overview && alerts != Level::Clear {
                        let color = if alerts == Level::Critical { DANGER } else { WARN };
                        ui.painter().circle_filled(r.rect.right_top() + vec2(-9.0, 9.0), 3.5, color);
                    }
                    if r.on_hover_text(format!("{}  ({}+{})", panel.label(), fmt::MOD, i + 1)).clicked() {
                        chosen = Some(panel);
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
                    if w::icon_button_sized(ui, Icon::Power, "Disconnect", 40.0, false).clicked() {
                        disconnect = true;
                    }
                });
            });
        });
        if let Some(ws) = self.workspace() {
            if let Some(p) = chosen {
                ws.panel = p;
            }
            if disconnect {
                let id = ws.live.id().to_owned();
                self.backend.disconnect(&id);
            }
        }
    }

    fn status_bar(&mut self, ui: &mut Ui) {
        let backend = self.backend.clone();
        let mut unlock = false;
        egui::Panel::bottom("status").exact_size(26.0).frame(Frame::new().fill(BG).inner_margin(Margin::symmetric(12, 0))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                let small = |ui: &mut Ui, text: String, color: Color32| {
                    ui.label(RichText::new(text).size(11.5).color(color));
                };
                match self.active.as_ref().and_then(|id| backend.session(id)) {
                    Some(live) => {
                        small(ui, live.session.target.clone(), TEXT_3);
                        let profile = live.session.profile.try_read().map(|p| p.pretty_name.clone()).unwrap_or_default();
                        if !profile.is_empty() {
                            small(ui, profile, TEXT_3);
                        }
                        let state = live.monitor.state.read();
                        if let Some(o) = &state.latest {
                            small(ui, format!("CPU {}", super::fmt::percent(o.cpu_percent)), TEXT_3);
                            small(ui, format!("RAM {}", super::fmt::percent(o.memory.percent)), TEXT_3);
                        }
                        drop(state);
                        let status = live.session.privilege.try_lock().map(|p| p.status());
                        if let Ok(status) = status {
                            let (text, color) = if status.elevated {
                                ("Admin", OK)
                            } else if status.can_unlock {
                                ("Admin locked — click to unlock", WARN)
                            } else {
                                ("No admin rights", TEXT_4)
                            };
                            let r = ui.add(egui::Label::new(RichText::new(text).size(11.5).color(color)).sense(Sense::click()));
                            if status.can_unlock && r.clicked() {
                                unlock = true;
                            }
                        }
                    }
                    None => {
                        let count = backend.sessions.read().len();
                        small(ui, if count == 0 { "Not connected".into() } else { format!("{count} connected") }, TEXT_3);
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    small(ui, format!("v{}", crate::brand::VERSION), TEXT_4);
                    if backend.settings.read().mcp_enabled {
                        small(ui, backend.mcp_status.lock().clone(), ACCENT_HOVER);
                    }
                });
            });
        });
        if unlock {
            if let Some(ws) = self.workspace() {
                ws.unlock_open = true;
            }
        }
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        for notice in std::mem::take(&mut *self.backend.notices.lock()) {
            self.toasts.push(Toast { notice, at: Instant::now() });
        }
        self.toasts.retain(|t| t.at.elapsed() < Duration::from_millis(4800));
        if self.toasts.len() > 4 {
            let excess = self.toasts.len() - 4;
            self.toasts.drain(..excess);
        }
        if self.toasts.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let screen = ctx.content_rect();
        let mut y = screen.bottom() - 40.0;
        let mut dismiss = None;
        for (i, toast) in self.toasts.iter().enumerate().rev() {
            let (icon, color, text) = match &toast.notice {
                Notice::Info(t) => (Icon::Info, INFO, t),
                Notice::Success(t) => (Icon::Check, OK, t),
                Notice::Warning(t) => (Icon::Alert, WARN, t),
                Notice::Error(t) => (Icon::Alert, DANGER, t),
            };
            let area = egui::Area::new(egui::Id::unique(("toast", i, toast.at))).order(egui::Order::Tooltip).pivot(Align2::RIGHT_BOTTOM).fixed_pos(Pos2::new(screen.right() - 16.0, y));
            let r = area.show(ctx, |ui| {
                Frame::new().fill(SURFACE_3).stroke(Stroke::new(1.0, BORDER_STRONG)).corner_radius(R).inner_margin(Margin::symmetric(12, 10)).shadow(ctx.global_style().visuals.popup_shadow).show(ui, |ui| {
                    ui.set_max_width(360.0);
                    ui.horizontal(|ui| {
                        icons::show(ui, icon, 16.0, color);
                        ui.add(egui::Label::new(RichText::new(text).color(TEXT)).wrap());
                    });
                })
            });
            if r.response.interact(Sense::click()).clicked() {
                dismiss = Some(i);
            }
            y -= r.response.rect.height() + 8.0;
        }
        if let Some(i) = dismiss {
            self.toasts.remove(i);
        }
    }

    fn unlock_dialog(&mut self, ctx: &egui::Context) {
        let backend = self.backend.clone();
        let Some(ws) = self.workspace() else { return };
        if let Some(result) = crate::rt::take(&mut ws.unlock_task) {
            match result {
                Ok(()) => {
                    ws.unlock_open = false;
                    ws.unlock_password.clear();
                    backend.notify(Notice::Success(if ws.unlock_remember && !ws.live.connection.id.is_empty() { "Admin rights unlocked and saved for this server" } else { "Admin rights unlocked for this session" }.into()));
                }
                Err(e) => backend.notify(Notice::Error(e.to_string())),
            }
        }
        if !ws.unlock_open {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("unlock")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(20))).show(ctx, |ui| {
            ui.set_width(360.0);
            w::title(ui, "Unlock admin rights");
            ui.add_space(4.0);
            let saved_server = !ws.live.connection.id.is_empty();
            w::muted(ui, if saved_server && ws.unlock_remember {
                "Saved in the encrypted vault and used automatically the next time you connect."
            } else {
                "Kept in memory for this session only."
            });
            ui.add_space(12.0);
            let r = w::password(ui, &mut ws.unlock_password, "sudo password", 360.0);
            r.request_focus();
            let enter = w::submitted(ui, &r);
            if saved_server {
                ui.add_space(10.0);
                ui.checkbox(&mut ws.unlock_remember, RichText::new("Remember for this server").color(TEXT_2));
            }
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let busy = ws.unlock_task.is_some();
                    if (w::button_enabled(ui, w::Kind::Primary, None, if busy { "Checking…" } else { "Unlock" }, !busy).clicked() || enter) && !busy {
                        let fut = backend.privilege_unlock(&ws.live, ws.unlock_password.clone(), ws.unlock_remember);
                        ws.unlock_task = Some(crate::rt::Task::spawn(ctx, fut));
                    }
                    if w::button(ui, w::Kind::Ghost, None, "Cancel").clicked() {
                        ws.unlock_open = false;
                    }
                });
            });
        });
        if modal.should_close() {
            ws.unlock_open = false;
        }
    }

    fn run_actions(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Notice(n) => self.backend.notify(n),
                Action::OpenFile(path) => {
                    let ctx = self.backend.ctx.clone();
                    if let Some(ws) = self.workspace() {
                        let live = ws.live.clone();
                        ws.editor.open(&ctx, &live, path);
                        ws.panel = Panel::Editor;
                    }
                }
                Action::Show(panel) => {
                    if let Some(ws) = self.workspace() {
                        ws.panel = panel;
                    }
                }
                Action::TerminalAt(path) => {
                    if let Some(ws) = self.workspace() {
                        ws.terminal.open_at(path);
                        ws.panel = Panel::Terminal;
                    }
                }
                Action::LogsFor(unit) => {
                    if let Some(ws) = self.workspace() {
                        ws.logs.select_unit(unit);
                        ws.panel = Panel::Logs;
                    }
                }
                Action::UnlockPrivilege => {
                    if let Some(ws) = self.workspace() {
                        ws.unlock_open = true;
                    }
                }
            }
        }
    }
}

/// A session tab in the top bar. Returns (selected, closed).
fn session_tab(ui: &mut Ui, name: &str, selected: bool, level: Level) -> (bool, bool) {
    let galley = ui.painter().layout_no_wrap(name.to_owned(), body(13.0), TEXT);
    let width = galley.size().x + 56.0;
    let (rect, response) = ui.allocate_exact_size(vec2(width.min(220.0), 30.0), Sense::click());
    let hovered = response.hovered();
    let fill = if selected { SURFACE_2 } else if hovered { SURFACE_1 } else { Color32::TRANSPARENT };
    ui.painter().rect(rect, R_SM, fill, if selected { Stroke::new(1.0, BORDER) } else { Stroke::NONE }, StrokeKind::Inside);
    let dot = match level {
        Level::Critical => DANGER,
        Level::Warning => WARN,
        Level::Clear => OK,
    };
    ui.painter().circle_filled(Pos2::new(rect.left() + 14.0, rect.center().y), 3.5, dot);
    let text_rect = Rect::from_min_max(Pos2::new(rect.left() + 24.0, rect.top()), Pos2::new(rect.right() - 26.0, rect.bottom()));
    w::clipped_text(ui, text_rect, name, body(13.0), if selected { TEXT } else { TEXT_2 }, false);
    let close_rect = Rect::from_center_size(Pos2::new(rect.right() - 14.0, rect.center().y), vec2(18.0, 18.0));
    let close = ui.interact(close_rect, ui.scope_id().with(("close", name)), Sense::click());
    if hovered || selected {
        if close.hovered() {
            ui.painter().rect_filled(close_rect, 4.0, SURFACE_3);
        }
        icons::paint(ui.painter(), close_rect.shrink(4.0), Icon::X, if close.hovered() { TEXT } else { TEXT_3 });
    }
    (response.clicked() && !close.clicked(), close.on_hover_text("Disconnect").clicked())
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.sync_sessions();
        self.shortcuts(&ctx);

        self.top_bar(ui);
        self.status_bar(ui);
        self.rail(ui);

        let mut actions = Vec::new();
        let backend = self.backend.clone();
        let active = self.active.clone();
        CentralPanel::default().frame(Frame::new().fill(SURFACE_1).inner_margin(Margin::same(0)).corner_radius(egui::CornerRadius { nw: if active.is_some() { R_LG } else { 0 }, ..Default::default() })).show(ui, |ui| {
            match active.and_then(|id| self.workspaces.iter_mut().find(|w| w.live.id() == id)) {
                Some(ws) => {
                    let live = ws.live.clone();
                    let panel = ws.panel;
                    let mut cx = Ctx { backend: &backend, live: &live, actions: &mut actions, visible: true };
                    match panel {
                        Panel::Overview => ws.overview.ui(ui, &mut cx),
                        Panel::Terminal => ws.terminal.ui(ui, &mut cx),
                        Panel::Files => ws.files.ui(ui, &mut cx),
                        Panel::Editor => ws.editor.ui(ui, &mut cx),
                        Panel::Processes => ws.processes.ui(ui, &mut cx),
                        Panel::Services => ws.services.ui(ui, &mut cx),
                        Panel::Logs => ws.logs.ui(ui, &mut cx),
                        Panel::Security => ws.security.ui(ui, &mut cx),
                        Panel::Tunnels => ws.tunnels.ui(ui, &mut cx),
                    }
                    // Background work for panels that are not visible (transfers, log follow, terminals).
                    let mut bg = Ctx { backend: &backend, live: &live, actions: &mut actions, visible: false };
                    if panel != Panel::Files {
                        ws.files.background(&mut bg);
                    }
                    if panel != Panel::Editor {
                        ws.editor.background(&mut bg);
                    }
                    if panel != Panel::Terminal {
                        ws.terminal.background(&mut bg);
                    }
                }
                None => {
                    self.home.ui(ui, &backend);
                    if let Some(id) = self.home.switch_to.take() {
                        self.active = Some(id);
                    }
                }
            }
        });
        self.run_actions(actions);

        // Overlays.
        let palette_cmds = palette::commands(&self.backend, self.active.as_deref(), &self.workspaces);
        if let Some(cmd) = self.palette.ui(&ctx, palette_cmds) {
            match cmd {
                palette::Command::Panel(p) => {
                    if let Some(ws) = self.workspace() {
                        ws.panel = p;
                    }
                }
                palette::Command::Connect(id) => {
                    self.active = None;
                    self.home.connect_saved(&self.backend, &id);
                }
                palette::Command::Switch(id) => self.active = Some(id),
                palette::Command::Home => self.active = None,
                palette::Command::NewTerminal => {
                    if let Some(ws) = self.workspace() {
                        ws.terminal.new_tab();
                        ws.panel = Panel::Terminal;
                    }
                }
                palette::Command::OpenPath(path) => self.run_actions(vec![Action::OpenFile(path)]),
                palette::Command::Disconnect => {
                    if let Some(id) = self.active.clone() {
                        self.backend.disconnect(&id);
                    }
                }
                palette::Command::Settings => self.settings.open = true,
                palette::Command::AddServer => {
                    self.active = None;
                    self.home.add_server();
                }
            }
        }
        self.prompts.ui(&ctx, &self.backend);
        self.unlock_dialog(&ctx);
        self.updates.tick(&ctx, &self.backend);
        self.updates.ui(&ctx, &self.backend);
        if self.settings.ui(&ctx, &self.backend) {
            self.sync_mcp();
            let scale = self.backend.settings.read().ui_scale;
            ctx.set_zoom_factor(scale.clamp(0.75, 2.0));
        }
        self.toasts(&ctx);

        // Keep live charts moving while connected.
        if !self.workspaces.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(1000));
        }
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::from(BG).to_array()
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        let lives: Vec<_> = self.backend.sessions.read().clone();
        for live in lives {
            live.monitor.stop();
            let session = live.session.clone();
            let _ = crate::rt::rt().block_on(async move { tokio::time::timeout(Duration::from_millis(500), session.shutdown()).await });
        }
    }
}
