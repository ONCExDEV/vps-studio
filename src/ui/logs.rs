//! Logs: the journal (per service, with real priorities), /var/log files or
//! logread, with live follow and a filter.

use std::collections::VecDeque;
use std::sync::Arc;

use egui::{vec2, Align, Color32, Frame, Layout, Margin, Pos2, Rect, ScrollArea, Sense, Ui};
use parking_lot::Mutex;

use super::icons::Icon;
use super::theme::*;
use super::widgets::{self as w, Kind};
use super::{fmt, Ctx};
use crate::error::AppResult;
use crate::rt::{take, Task};
use crate::system::logs::{self, LogEntry, LogQuery, LogResult, LogSource};

const MAX_LINES: usize = 20_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    All,
    Warnings,
    Errors,
}

pub struct View {
    sources: Vec<LogSource>,
    sources_task: Option<Task<AppResult<Vec<LogSource>>>>,
    source: Option<LogSource>,
    wanted_unit: Option<String>,
    entries: VecDeque<LogEntry>,
    task: Option<Task<AppResult<LogResult>>>,
    notice: Option<String>,
    error: Option<String>,
    filter: String,
    level: Level,
    lines: u32,
    follow: Option<String>,
    follow_task: Option<Task<AppResult<String>>>,
    incoming: Arc<Mutex<Vec<LogEntry>>>,
    stick_bottom: bool,
    started: bool,
    /// Goes up when the lines change; the visible ones are only looked up again
    /// when this, the filter or the level is different.
    revision: u64,
    shown_for: Option<(u64, String, Level)>,
    shown: Vec<usize>,
}

impl Default for View {
    fn default() -> Self {
        View {
            sources: Vec::new(),
            sources_task: None,
            source: None,
            wanted_unit: None,
            entries: VecDeque::new(),
            task: None,
            notice: None,
            error: None,
            filter: String::new(),
            level: Level::All,
            lines: 500,
            follow: None,
            follow_task: None,
            incoming: Arc::new(Mutex::new(Vec::new())),
            stick_bottom: true,
            started: false,
            revision: 0,
            shown_for: None,
            shown: Vec::new(),
        }
    }
}

fn priority_color(p: u8) -> Color32 {
    match p {
        0..=3 => DANGER,
        4 => WARN,
        5 => INFO,
        7 => TEXT_3,
        _ => TEXT,
    }
}

impl View {
    pub fn select_unit(&mut self, unit: String) {
        self.wanted_unit = Some(unit);
        self.started = false;
    }

    fn query(&self) -> Option<LogQuery> {
        let s = self.source.as_ref()?;
        // Asked from the server, so rare errors show up however long ago they were.
        let max_priority = match self.level {
            Level::All => None,
            Level::Warnings => Some(4),
            Level::Errors => Some(3),
        };
        Some(LogQuery { kind: s.kind.clone(), id: s.id.clone(), lines: self.lines, max_priority, since: String::new(), boot: false })
    }

    fn load(&mut self, ctx: &egui::Context, cx: &Ctx) {
        self.stop_follow(cx);
        let Some(query) = self.query() else { return };
        let session = cx.live.session.clone();
        self.task = Some(Task::spawn(ctx, async move {
            let privilege = session.privilege.lock().await.clone();
            logs::read(session.ssh.as_ref(), &privilege, &query).await
        }));
    }

    fn stop_follow(&mut self, cx: &Ctx) {
        if let Some(id) = self.follow.take() {
            let session = cx.live.session.clone();
            crate::rt::rt().spawn(async move { session.stop_stream(&id).await });
        }
        self.follow_task = None;
    }

    fn start_follow(&mut self, ctx: &egui::Context, cx: &Ctx) {
        let Some(query) = self.query() else { return };
        let command = match logs::follow_command(&query) {
            Ok(c) => c,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        let session = cx.live.session.clone();
        let incoming = self.incoming.clone();
        let kind = query.kind.clone();
        let repaint = ctx.clone();
        self.follow_task = Some(Task::spawn(ctx, async move {
            session
                .stream_lines(command, move |line| {
                    if let Some(entry) = logs::parse_line(&kind, &line) {
                        incoming.lock().push(entry);
                        repaint.request_repaint();
                    }
                })
                .await
        }));
        self.stick_bottom = true;
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let ctx = ui.ctx().clone();
        if !self.started {
            self.started = true;
            if self.sources.is_empty() {
                let session = cx.live.session.clone();
                self.sources_task = Some(Task::spawn(&ctx, async move {
                    let privilege = session.privilege.lock().await.clone();
                    let profile = session.profile.read().await.clone();
                    logs::sources(session.ssh.as_ref(), &privilege, &profile).await
                }));
            } else if let Some(unit) = self.wanted_unit.take() {
                if let Some(s) = self.sources.iter().find(|s| s.id == unit) {
                    self.source = Some(s.clone());
                    self.load(&ctx, cx);
                }
            }
        }
        if let Some(r) = take(&mut self.sources_task) {
            match r {
                Ok(list) => {
                    self.sources = list;
                    let wanted = self.wanted_unit.take();
                    self.source = wanted.and_then(|u| self.sources.iter().find(|s| s.id == u).cloned()).or_else(|| self.sources.first().cloned());
                    self.load(&ctx, cx);
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if let Some(r) = take(&mut self.task) {
            match r {
                Ok(result) => {
                    self.entries = result.entries.into();
                    self.revision += 1;
                    self.notice = result.notice;
                    self.error = None;
                    self.stick_bottom = true;
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if let Some(r) = take(&mut self.follow_task) {
            match r {
                Ok(id) => self.follow = Some(id),
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        let new: Vec<LogEntry> = std::mem::take(&mut *self.incoming.lock());
        if !new.is_empty() {
            self.entries.extend(new);
            self.revision += 1;
            while self.entries.len() > MAX_LINES {
                self.entries.pop_front();
            }
        }

        Frame::new().inner_margin(Margin { left: 20, right: 20, top: 16, bottom: 10 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                w::title(ui, "Logs");
                ui.add_space(8.0);
                let label = self.source.as_ref().map(|s| s.label.clone()).unwrap_or_else(|| "Choose a log".into());
                let mut chosen = None;
                egui::ComboBox::from_id_salt("log-source").selected_text(label).width(260.0).height(400.0).show_ui(ui, |ui| {
                    for s in &self.sources {
                        let prefix = match s.kind.as_str() {
                            "file" => "file · ",
                            "logread" => "",
                            _ if s.id.is_empty() => "",
                            _ => "service · ",
                        };
                        if ui.selectable_label(self.source.as_ref() == Some(s), format!("{prefix}{}", s.label)).clicked() {
                            chosen = Some(s.clone());
                        }
                    }
                });
                if let Some(s) = chosen {
                    self.source = Some(s);
                    self.load(&ctx, cx);
                }
                let changed = w::segmented(ui, &mut self.level, &[(Level::All, "All"), (Level::Warnings, "Warnings+"), (Level::Errors, "Errors")]);
                let following = self.follow.is_some() || self.follow_task.is_some();
                if changed && !following && self.source.as_ref().is_some_and(|s| s.kind == "journal") {
                    self.load(&ctx, cx);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if following {
                        if w::button(ui, Kind::Primary, Some(Icon::Stop), "Stop").clicked() {
                            self.stop_follow(cx);
                        }
                    } else if w::button(ui, Kind::Secondary, Some(Icon::Play), "Follow").clicked() {
                        self.start_follow(&ctx, cx);
                    }
                    if w::icon_button(ui, Icon::Refresh, "Reload").clicked() {
                        self.load(&ctx, cx);
                    }
                    if w::icon_button(ui, Icon::Copy, "Copy visible lines").clicked() {
                        let text: Vec<String> = self.shown.iter().filter_map(|i| self.entries.get(*i)).map(plain_line).collect();
                        ui.ctx().copy_text(text.join("\n"));
                        cx.success("Copied");
                    }
                    w::search(ui, &mut self.filter, "Filter", 220.0);
                });
            });
            if let Some(n) = &self.notice {
                ui.add_space(6.0);
                w::note_box(ui, INFO, Icon::Info, n);
            }
            if let Some(e) = &self.error {
                ui.add_space(6.0);
                w::error_box(ui, e);
            }
        });

        if self.task.is_some() {
            w::loading(ui, "Reading log…");
            return;
        }
        self.find_visible();
        if self.shown.is_empty() {
            w::empty(ui, Icon::Logs, "No log lines", match (self.filter.is_empty(), self.level) {
                    (false, _) => "Nothing matches the filter.",
                    (true, Level::All) => "",
                    (true, _) => "Nothing at this level. That is good news.",
                });
            return;
        }
        let row_h = 22.0;
        Frame::new().fill(super::terminal::TERM_BG).show(ui, |ui| {
            let output = ScrollArea::both().auto_shrink([false, false]).stick_to_bottom(self.stick_bottom).show_rows(ui, row_h, self.shown.len(), |ui, range| {
                for e in self.shown[range].iter().filter_map(|i| self.entries.get(*i)) {
                    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width().max(1400.0), row_h), Sense::click());
                    if r.hovered() {
                        ui.painter().rect_filled(rect, 0.0, SURFACE_1);
                    }
                    let color = priority_color(e.priority);
                    if e.priority <= 4 {
                        ui.painter().rect_filled(Rect::from_min_size(rect.min, vec2(3.0, row_h)), 0.0, color);
                    }
                    let time = e.timestamp.map(|t| fmt::datetime(t / 1000).chars().skip(5).collect::<String>()).unwrap_or_else(|| e.time_text.clone());
                    ui.painter().text(Pos2::new(rect.left() + 12.0, rect.center().y), egui::Align2::LEFT_CENTER, time, mono(12.0), TEXT_4);
                    w::clipped_text(ui, Rect::from_min_size(Pos2::new(rect.left() + 130.0, rect.top()), vec2(150.0, row_h)), &e.source, mono(12.0), ACCENT_HOVER, false);
                    ui.painter().text(Pos2::new(rect.left() + 290.0, rect.center().y), egui::Align2::LEFT_CENTER, e.summary.as_ref().unwrap_or(&e.message), mono(12.0), if e.priority >= 6 { TEXT } else { color });
                    r.context_menu(|ui| {
                        if ui.button("Copy line").clicked() {
                            ui.ctx().copy_text(plain_line(e));
                        }
                    });
                }
            });
            // Following sticks to the bottom until the user scrolls up.
            let at_bottom = output.state.unclamped_offset().y + output.inner_rect.height() >= output.content_size.y - row_h * 2.0;
            self.stick_bottom = at_bottom;
        });
    }

    fn find_visible(&mut self) {
        let key = (self.revision, self.filter.clone(), self.level);
        if self.shown_for.as_ref() == Some(&key) {
            return;
        }
        let needle = self.filter.to_lowercase();
        let has = |text: &str| text.to_lowercase().contains(&needle);
        self.shown = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| match self.level {
                Level::All => true,
                Level::Warnings => e.priority <= 4,
                Level::Errors => e.priority <= 3,
            })
            .filter(|(_, e)| needle.is_empty() || has(&e.message) || has(&e.source) || e.summary.as_deref().is_some_and(has))
            .map(|(i, _)| i)
            .collect();
        self.shown_for = Some(key);
    }
}

fn time_of(e: &LogEntry) -> String {
    e.timestamp.map(|t| fmt::datetime(t / 1000)).unwrap_or_else(|| e.time_text.clone())
}

/// A line as it is copied: always the server's own words.
fn plain_line(e: &LogEntry) -> String {
    format!("{} {} {}", time_of(e), e.source, e.message)
}
