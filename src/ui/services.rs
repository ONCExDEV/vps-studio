//! Services for systemd, OpenRC, SysV init and runit.

use egui::{vec2, Align, Frame, Layout, Margin, Pos2, Rect, RichText, ScrollArea, Sense, Ui};

use super::theme::*;
use super::widgets::{self as w, Kind};
use super::{Action, Ctx};
use crate::error::AppResult;
use crate::rt::{take, Task};
use crate::system::services::{self, ServiceList};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Show {
    All,
    Running,
    Failed,
}

pub struct View {
    list: Option<ServiceList>,
    task: Option<Task<AppResult<ServiceList>>>,
    action: Option<Task<AppResult<String>>>,
    busy: Option<String>,
    error: Option<String>,
    filter: String,
    show: Show,
    started: bool,
}

impl Default for View {
    fn default() -> Self {
        View { list: None, task: None, action: None, busy: None, error: None, filter: String::new(), show: Show::All, started: false }
    }
}

fn state_color(state: &str) -> egui::Color32 {
    match state {
        "running" | "active" => OK,
        "failed" | "crashed" => DANGER,
        "activating" | "deactivating" | "reloading" => WARN,
        _ => TEXT_3,
    }
}

impl View {
    fn refresh(&mut self, ctx: &egui::Context, cx: &Ctx) {
        let session = cx.live.session.clone();
        self.task = Some(Task::spawn(ctx, async move {
            let privilege = session.privilege.lock().await;
            let profile = session.profile.read().await.clone();
            services::list(session.ssh.as_ref(), &privilege, &profile).await
        }));
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let ctx = ui.ctx().clone();
        if !self.started {
            self.started = true;
            self.refresh(&ctx, cx);
        }
        if let Some(r) = take(&mut self.task) {
            match r {
                Ok(l) => {
                    self.list = Some(l);
                    self.error = None;
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if let Some(r) = take(&mut self.action) {
            match r {
                Ok(m) => cx.success(if m.trim().is_empty() { "Done".to_owned() } else { m }),
                Err(e) => cx.error(e.to_string()),
            }
            self.busy = None;
            self.refresh(&ctx, cx);
        }

        Frame::new().inner_margin(Margin { left: 20, right: 20, top: 16, bottom: 8 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                w::title(ui, "Services");
                if let Some(l) = &self.list {
                    let failed = l.services.iter().filter(|s| s.state == "failed").count();
                    let running = l.services.iter().filter(|s| s.state == "running").count();
                    ui.label(RichText::new(format!("{running} running · {} total", l.services.len())).color(TEXT_3));
                    if failed > 0 {
                        w::tag(ui, &format!("{failed} failed"), DANGER);
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if w::icon_button(ui, super::icons::Icon::Refresh, "Refresh").clicked() {
                        self.refresh(&ctx, cx);
                    }
                    w::search(ui, &mut self.filter, "Filter", 220.0);
                    w::segmented(ui, &mut self.show, &[(Show::All, "All"), (Show::Running, "Running"), (Show::Failed, "Failed")]);
                });
            });
            if self.list.is_some() {
                let (admin, can_unlock) = cx.live.session.privilege.try_lock().map(|p| (p.available(), p.status().can_unlock)).unwrap_or((true, false));
                if !admin {
                    ui.add_space(8.0);
                    let status = can_unlock;
                    ui.horizontal(|ui| {
                        w::note_box(ui, WARN, super::icons::Icon::Lock, "Starting and stopping services needs admin rights.");
                        if status && w::button(ui, Kind::Secondary, Some(super::icons::Icon::Unlock), "Unlock").clicked() {
                            cx.actions.push(Action::UnlockPrivilege);
                        }
                    });
                }
            }
            if let Some(e) = &self.error {
                ui.add_space(6.0);
                w::error_box(ui, e);
            }
        });

        let Some(list) = &self.list else {
            if self.error.is_none() {
                w::loading(ui, "Reading services…");
            }
            return;
        };
        let needle = self.filter.to_lowercase();
        let items: Vec<_> = list
            .services
            .iter()
            .filter(|s| match self.show {
                Show::All => true,
                Show::Running => s.state == "running",
                Show::Failed => s.state == "failed",
            })
            .filter(|s| needle.is_empty() || s.name.to_lowercase().contains(&needle) || s.description.to_lowercase().contains(&needle))
            .cloned()
            .collect();
        let actions = list.actions.clone();
        let mut run: Option<(String, String)> = None;
        let mut logs: Option<String> = None;
        ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 44.0, items.len(), |ui, range| {
            for s in &items[range] {
                let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 44.0), Sense::click());
                let row = rect.shrink2(vec2(12.0, 2.0));
                w::row_bg(ui, row, &r, false);
                let color = state_color(&s.state);
                ui.painter().circle_filled(Pos2::new(row.left() + 16.0, row.center().y), 4.0, color);
                let text_w = row.width() - 380.0;
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(row.left() + 32.0, row.top() + 3.0), vec2(text_w, 20.0)), &s.name, body(13.0), TEXT, false);
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(row.left() + 32.0, row.top() + 21.0), vec2(text_w, 18.0)), &s.description, body(12.0), TEXT_3, false);
                let state_text = if s.detail.is_empty() || s.detail == s.state { s.state.clone() } else { format!("{} · {}", s.state, s.detail) };
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(row.right() - 340.0, row.top()), vec2(130.0, row.height())), &state_text, body(12.5), color, false);
                w::clipped_text(ui, Rect::from_min_size(Pos2::new(row.right() - 205.0, row.top()), vec2(80.0, row.height())), &s.startup, body(12.0), TEXT_3, false);
                let busy = self.busy.as_deref() == Some(s.name.as_str());
                // Inline buttons
                let mut bx = row.right() - 8.0;
                let button = |ui: &mut Ui, label: &str, x: &mut f32| -> bool {
                    let g = ui.painter().layout_no_wrap(label.to_owned(), body(12.0), TEXT);
                    let br = Rect::from_min_size(Pos2::new(*x - g.size().x - 16.0, row.center().y - 12.0), vec2(g.size().x + 16.0, 24.0));
                    *x = br.left() - 4.0;
                    let resp = ui.interact(br, ui.scope_id().with(("svc", &s.name, label)), Sense::click());
                    if r.hovered() || resp.hovered() {
                        ui.painter().rect(br, R_SM, if resp.hovered() { SURFACE_3 } else { SURFACE_2 }, egui::Stroke::new(1.0, BORDER), egui::StrokeKind::Inside);
                        ui.painter().galley(br.center() - g.size() / 2.0, g, if resp.hovered() { TEXT } else { TEXT_2 });
                    }
                    resp.clicked()
                };
                if busy {
                    ui.put(Rect::from_center_size(Pos2::new(row.right() - 30.0, row.center().y), vec2(16.0, 16.0)), egui::Spinner::new().size(14.0));
                } else {
                    let running = s.state == "running";
                    let primary = if running { "restart" } else { "start" };
                    if actions.contains(&primary) && button(ui, if running { "Restart" } else { "Start" }, &mut bx) {
                        run = Some((s.name.clone(), primary.to_owned()));
                    }
                    if running && actions.contains(&"stop") && button(ui, "Stop", &mut bx) {
                        run = Some((s.name.clone(), "stop".into()));
                    }
                }
                r.context_menu(|ui| {
                    ui.set_min_width(200.0);
                    for a in &actions {
                        let label = match *a {
                            "start" => "Start",
                            "stop" => "Stop",
                            "restart" => "Restart",
                            "reload" => "Reload",
                            "enable" => "Start at boot",
                            "disable" => "Don't start at boot",
                            other => other,
                        };
                        if ui.button(label).clicked() {
                            run = Some((s.name.clone(), (*a).to_owned()));
                        }
                    }
                    ui.separator();
                    if ui.button("Show logs").clicked() {
                        logs = Some(s.name.clone());
                    }
                });
            }
        });
        if let Some(name) = logs {
            cx.actions.push(Action::LogsFor(name));
        }
        if let Some((name, action)) = run {
            let session = cx.live.session.clone();
            let server = cx.live.name().to_owned();
            self.busy = Some(name.clone());
            self.action = Some(Task::spawn(&ctx, async move {
                let privilege = session.privilege.lock().await;
                let profile = session.profile.read().await.clone();
                let r = services::act(session.ssh.as_ref(), &privilege, &profile, &name, &action).await;
                crate::store::audit(&server, &format!("service.{action}"), &name, r.is_ok(), "");
                r.map(|out| if out.trim().is_empty() { format!("{name}: {action} done") } else { out })
            }));
        }
    }
}
