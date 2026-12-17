//! Running processes with live CPU (like `top`), memory, sorting and signals.

use std::time::{Duration, Instant};

use egui::{vec2, Align, Frame, Id, Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense, Ui};

use super::theme::*;
use super::widgets::{self as w, Kind};
use super::{fmt, Ctx};
use crate::error::AppResult;
use crate::rt::{take, Task};
use crate::system::processes::{self, Process};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Cpu,
    Memory,
    Pid,
    Name,
    User,
}

pub struct View {
    list: Vec<Process>,
    task: Option<Task<AppResult<Vec<Process>>>>,
    action: Option<Task<AppResult<String>>>,
    last: Option<Instant>,
    error: Option<String>,
    filter: String,
    sort: Sort,
    descending: bool,
    paused: bool,
    confirm: Option<(Process, &'static str)>,
    selected: Option<u32>,
}

impl Default for View {
    fn default() -> Self {
        View { list: Vec::new(), task: None, action: None, last: None, error: None, filter: String::new(), sort: Sort::Cpu, descending: true, paused: false, confirm: None, selected: None }
    }
}

impl View {
    fn refresh(&mut self, ctx: &egui::Context, cx: &Ctx) {
        let session = cx.live.session.clone();
        self.task = Some(Task::spawn(ctx, async move {
            let previous = session.process_sample.lock().await.clone();
            let (list, sample) = processes::read(session.ssh.as_ref(), previous.as_ref()).await?;
            *session.process_sample.lock().await = Some(sample);
            Ok(list)
        }));
        self.last = Some(Instant::now());
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let ctx = ui.ctx().clone();
        if let Some(r) = take(&mut self.task) {
            match r {
                Ok(list) => {
                    self.list = list;
                    self.error = None;
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if let Some(r) = take(&mut self.action) {
            match r {
                Ok(m) => cx.success(m),
                Err(e) => cx.error(e.to_string()),
            }
            self.refresh(&ctx, cx);
        }
        if self.task.is_none() && !self.paused && self.last.map(|t| t.elapsed() > Duration::from_secs(2)).unwrap_or(true) {
            self.refresh(&ctx, cx);
        }
        ctx.request_repaint_after(Duration::from_millis(500));

        let needle = self.filter.to_lowercase();
        let mut list: Vec<Process> = self.list.iter().filter(|p| needle.is_empty() || p.name.to_lowercase().contains(&needle) || p.command.to_lowercase().contains(&needle) || p.user.to_lowercase().contains(&needle) || p.pid.to_string() == needle).cloned().collect();
        list.sort_by(|a, b| {
            let o = match self.sort {
                Sort::Cpu => a.cpu.total_cmp(&b.cpu),
                Sort::Memory => a.memory.cmp(&b.memory),
                Sort::Pid => a.pid.cmp(&b.pid),
                Sort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                Sort::User => a.user.cmp(&b.user),
            };
            if self.descending {
                o.reverse()
            } else {
                o
            }
        });

        Frame::new().inner_margin(Margin { left: 20, right: 20, top: 16, bottom: 8 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                w::title(ui, "Processes");
                ui.label(RichText::new(format!("{} running", self.list.len())).color(TEXT_3));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = if self.paused { "Resume" } else { "Pause" };
                    if w::button(ui, Kind::Secondary, None, label).clicked() {
                        self.paused = !self.paused;
                    }
                    w::search(ui, &mut self.filter, "Filter by name, user or PID", 260.0);
                });
            });
            if let Some(e) = &self.error {
                ui.add_space(6.0);
                w::error_box(ui, e);
            }
        });

        let cols = [("PID", 70.0, Some(Sort::Pid), true), ("User", 100.0, Some(Sort::User), false), ("CPU", 80.0, Some(Sort::Cpu), true), ("Memory", 100.0, Some(Sort::Memory), true), ("Threads", 70.0, None, true)];
        Frame::new().inner_margin(Margin { left: 20, right: 20, top: 0, bottom: 2 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let name_w = ui.available_width() - cols.iter().map(|c| c.1).sum::<f32>();
                if w::sort_header(ui, "Name", name_w, self.sort == Sort::Name, self.descending, false) {
                    self.toggle(Sort::Name);
                }
                for (label, width, sort, right) in cols {
                    if w::sort_header(ui, label, width, sort == Some(self.sort), self.descending, right) {
                        if let Some(s) = sort {
                            self.toggle(s);
                        }
                    }
                }
            });
        });

        if self.list.is_empty() && self.error.is_none() {
            w::loading(ui, "Reading processes…");
            return;
        }
        let mut confirm = None;
        ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 30.0, list.len(), |ui, range| {
            for p in &list[range] {
                let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::click());
                let row = rect.shrink2(vec2(12.0, 1.0));
                w::row_bg(ui, row, &r, self.selected == Some(p.pid));
                let name_w = row.width() - cols.iter().map(|c| c.1).sum::<f32>() - 16.0;
                let mut x = row.left() + 8.0;
                let cell = |x: f32, width: f32| Rect::from_min_size(Pos2::new(x, row.top()), vec2(width - 6.0, row.height()));
                w::clipped_text(ui, cell(x, 150.0f32.min(name_w * 0.35)), &p.name, body(13.0), TEXT, false);
                let cmd_x = x + 150.0f32.min(name_w * 0.35);
                w::clipped_text(ui, cell(cmd_x, name_w - (cmd_x - x)), &p.command, mono(11.5), TEXT_3, false);
                x += name_w;
                w::clipped_text(ui, cell(x, 70.0), &p.pid.to_string(), mono(12.0), TEXT_3, true);
                x += 70.0;
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(x + 6.0, row.top()), vec2(88.0, row.height())), &p.user, body(12.5), if p.user == "root" { WARN } else { TEXT_2 }, false);
                x += 100.0;
                let cpu_color = if p.cpu >= 80.0 { DANGER } else if p.cpu >= 30.0 { WARN } else { TEXT };
                w::clipped_text(ui, cell(x, 80.0), &format!("{:.1}%", p.cpu), mono(12.5), cpu_color, true);
                x += 80.0;
                w::clipped_text(ui, cell(x, 100.0), &fmt::bytes(p.memory as f64), mono(12.5), TEXT, true);
                x += 100.0;
                w::clipped_text(ui, cell(x, 70.0), &p.threads.to_string(), mono(12.0), TEXT_3, true);
                if r.clicked() {
                    self.selected = Some(p.pid);
                }
                r.context_menu(|ui| {
                    ui.set_min_width(200.0);
                    ui.label(RichText::new(format!("{} ({})", p.name, p.pid)).color(TEXT_3));
                    ui.separator();
                    if ui.button("End (SIGTERM)").clicked() {
                        confirm = Some((p.clone(), "TERM"));
                    }
                    if ui.button("Reload config (SIGHUP)").clicked() {
                        confirm = Some((p.clone(), "HUP"));
                    }
                    if ui.button(RichText::new("Kill now (SIGKILL)").color(DANGER)).clicked() {
                        confirm = Some((p.clone(), "KILL"));
                    }
                    ui.separator();
                    if ui.button("Copy command").clicked() {
                        ui.ctx().copy_text(p.command.clone());
                    }
                });
            }
        });
        if confirm.is_some() {
            self.confirm = confirm;
        }
        self.confirm_dialog(&ctx, cx);
    }

    fn toggle(&mut self, s: Sort) {
        if self.sort == s {
            self.descending = !self.descending;
        } else {
            self.sort = s;
            self.descending = matches!(s, Sort::Cpu | Sort::Memory);
        }
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context, cx: &mut Ctx) {
        let Some((p, signal)) = self.confirm.clone() else { return };
        let mut close = false;
        egui::Modal::new(Id::unique("signal")).frame(Frame::popup(&ctx.global_style()).inner_margin(Margin::same(22))).show(ctx, |ui| {
            ui.set_width(380.0);
            let verb = match signal {
                "KILL" => "Kill",
                "HUP" => "Send HUP to",
                _ => "End",
            };
            w::title(ui, &format!("{verb} {}?", p.name));
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(format!("PID {} · {}", p.pid, p.command)).font(mono(12.0)).color(TEXT_3)).wrap());
            ui.add_space(16.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if w::button(ui, if signal == "KILL" { Kind::Danger } else { Kind::Primary }, None, verb).clicked() {
                    let session = cx.live.session.clone();
                    let name = cx.live.name().to_owned();
                    let sig = signal;
                    self.action = Some(Task::spawn(ctx, async move {
                        let privilege = session.privilege.lock().await;
                        let r = processes::signal(session.ssh.as_ref(), &privilege, p.pid, sig).await;
                        crate::store::audit(&name, "process.signal", &format!("{} {}", sig, p.pid), r.is_ok(), "");
                        r.map(|_| format!("Sent {sig} to {}", p.name))
                    }));
                    close = true;
                }
                if w::button(ui, Kind::Ghost, None, "Cancel").clicked() {
                    close = true;
                }
            });
        });
        if close {
            self.confirm = None;
        }
    }
}
