//! The command palette (Ctrl+K): jump anywhere by typing.

use std::sync::Arc;

use egui::{vec2, Align2, Frame, Id, Key, Margin, Pos2, Rect, RichText, Sense};

use super::app::Workspace;
use super::icons::{self, Icon};
use super::theme::*;
use super::Panel;
use crate::backend::Backend;

#[derive(Clone, Debug, PartialEq)]
pub enum Command {
    Panel(Panel),
    Connect(String),
    Switch(String),
    Home,
    NewTerminal,
    OpenPath(String),
    Disconnect,
    Settings,
    AddServer,
}

pub struct Item {
    pub icon: Icon,
    pub label: String,
    pub hint: String,
    pub command: Command,
}

#[derive(Default)]
pub struct Palette {
    open: bool,
    query: String,
    selected: usize,
    focus: bool,
}

pub fn commands(backend: &Arc<Backend>, active: Option<&str>, workspaces: &[Workspace]) -> Vec<Item> {
    let mut out = Vec::new();
    if active.is_some() {
        for p in Panel::ALL {
            out.push(Item { icon: p.icon(), label: format!("Go to {}", p.label()), hint: "Panel".into(), command: Command::Panel(p) });
        }
        out.push(Item { icon: Icon::Plus, label: "New terminal tab".into(), hint: "Terminal".into(), command: Command::NewTerminal });
        out.push(Item { icon: Icon::Power, label: "Disconnect".into(), hint: "Session".into(), command: Command::Disconnect });
    }
    for ws in workspaces {
        if Some(ws.live.id()) != active {
            out.push(Item { icon: Icon::Server, label: format!("Switch to {}", ws.live.name()), hint: "Open session".into(), command: Command::Switch(ws.live.id().to_owned()) });
        }
    }
    let open: Vec<Option<String>> = backend.sessions.read().iter().map(|l| l.session.connection_id.clone()).collect();
    if let Ok(list) = crate::store::list_connections() {
        for c in list {
            if open.contains(&Some(c.id.clone())) {
                continue;
            }
            out.push(Item { icon: Icon::Plug, label: format!("Connect to {}", c.name), hint: format!("{}@{}", c.username, c.host), command: Command::Connect(c.id) });
        }
    }
    out.push(Item { icon: Icon::Home, label: "Servers".into(), hint: "Home".into(), command: Command::Home });
    out.push(Item { icon: Icon::Plus, label: "Add a server".into(), hint: "Home".into(), command: Command::AddServer });
    out.push(Item { icon: Icon::Settings, label: "Settings".into(), hint: format!("{}+,", super::fmt::MOD), command: Command::Settings });
    out
}

/// Subsequence match with a score that prefers word starts and contiguous runs.
fn score(label: &str, query: &str) -> Option<i32> {
    if query.is_empty() {
        return Some(0);
    }
    let l: Vec<char> = label.to_lowercase().chars().collect();
    let mut s = 0;
    let mut li = 0;
    let mut last: Option<usize> = None;
    for q in query.to_lowercase().chars() {
        if q == ' ' {
            continue;
        }
        let mut found = None;
        while li < l.len() {
            if l[li] == q {
                found = Some(li);
                li += 1;
                break;
            }
            li += 1;
        }
        let i = found?;
        if i == 0 || !l[i - 1].is_alphanumeric() {
            s += 8;
        }
        if last.map(|p| p + 1 == i).unwrap_or(false) {
            s += 5;
        }
        s -= i as i32 / 8;
        last = Some(i);
    }
    Some(s)
}

impl Palette {
    pub fn toggle(&mut self) {
        self.open = !self.open;
        self.query.clear();
        self.selected = 0;
        self.focus = true;
    }

    pub fn ui(&mut self, ctx: &egui::Context, items: Vec<Item>) -> Option<Command> {
        if !self.open {
            return None;
        }
        let query = self.query.trim().to_owned();
        let mut matches: Vec<(i32, &Item)> = items.iter().filter_map(|i| score(&i.label, &query).map(|s| (s, i))).collect();
        matches.sort_by(|a, b| b.0.cmp(&a.0));
        let mut extra = None;
        if query.starts_with('/') || query.starts_with('~') {
            extra = Some(Item { icon: Icon::FileText, label: format!("Open {query}"), hint: "Editor".into(), command: Command::OpenPath(query.clone()) });
        }
        let mut list: Vec<&Item> = extra.iter().collect();
        list.extend(matches.into_iter().map(|(_, i)| i).take(40));
        self.selected = self.selected.min(list.len().saturating_sub(1));

        let mut chosen = None;
        let mut close = false;
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            close = true;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::ArrowDown)) {
            self.selected = (self.selected + 1).min(list.len().saturating_sub(1));
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::ArrowUp)) {
            self.selected = self.selected.saturating_sub(1);
        }
        if ctx.input(|i| i.key_pressed(Key::Enter)) {
            chosen = list.get(self.selected).map(|i| i.command.clone());
        }

        let screen = ctx.content_rect();
        let width = 560.0f32.min(screen.width() - 40.0);
        egui::Area::new(Id::unique("palette-dim")).order(egui::Order::Foreground).fixed_pos(screen.min).show(ctx, |ui| {
            let r = ui.allocate_rect(screen, Sense::click());
            ui.painter().rect_filled(screen, 0.0, alpha(egui::Color32::BLACK, 120));
            if r.clicked() {
                close = true;
            }
        });
        egui::Area::new(Id::unique("palette")).order(egui::Order::Tooltip).fixed_pos(Pos2::new(screen.center().x - width / 2.0, screen.top() + 90.0)).show(ctx, |ui| {
            Frame::new().fill(SURFACE_1).stroke(egui::Stroke::new(1.0, BORDER_STRONG)).corner_radius(R_LG).shadow(egui::Shadow { offset: [0, 12], blur: 40, spread: 0, color: alpha(egui::Color32::BLACK, 150) }).show(ui, |ui| {
                ui.set_width(width);
                Frame::new().inner_margin(Margin::symmetric(14, 12)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        icons::show(ui, Icon::Search, 16.0, TEXT_3);
                        let r = ui.add(egui::TextEdit::singleline(&mut self.query).frame(Frame::NONE).hint_text("Type a command, a server, or a path like /etc/hosts").font(body(15.0)).desired_width(f32::INFINITY));
                        if self.focus {
                            r.request_focus();
                            self.focus = false;
                        }
                        if r.changed() {
                            self.selected = 0;
                        }
                    });
                });
                ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), egui::Stroke::new(1.0, BORDER));
                Frame::new().inner_margin(Margin::same(6)).show(ui, |ui| {
                    if list.is_empty() {
                        ui.add_space(10.0);
                        ui.vertical_centered(|ui| ui.label(RichText::new("No matches").color(TEXT_3)));
                        ui.add_space(10.0);
                    }
                    egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                        for (i, item) in list.iter().enumerate() {
                            let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), Sense::click());
                            if r.hovered() && ui.input(|i| i.pointer.delta().length() > 0.0) {
                                self.selected = i;
                            }
                            let sel = i == self.selected;
                            if sel {
                                ui.painter().rect_filled(rect, R_SM, SURFACE_3);
                                r.scroll_to_me(None);
                            }
                            icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 18.0, rect.center().y), vec2(15.0, 15.0)), item.icon, if sel { ACCENT_HOVER } else { TEXT_3 });
                            ui.painter().text(Pos2::new(rect.left() + 38.0, rect.center().y), Align2::LEFT_CENTER, &item.label, body(13.5), TEXT);
                            ui.painter().text(Pos2::new(rect.right() - 10.0, rect.center().y), Align2::RIGHT_CENTER, &item.hint, body(12.0), TEXT_4);
                            if r.clicked() {
                                chosen = Some(item.command.clone());
                            }
                        }
                    });
                });
            });
        });
        if chosen.is_some() || close {
            self.open = false;
        }
        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::score;

    #[test]
    fn fuzzy() {
        assert!(score("Go to Files", "files").is_some());
        assert!(score("Go to Files", "gtf").is_some());
        assert!(score("Go to Files", "xyz").is_none());
        assert!(score("Go to Files", "fil").unwrap() > score("Go to Logs", "o").unwrap() - 100);
    }
}
