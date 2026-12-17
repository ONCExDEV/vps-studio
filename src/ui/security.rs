//! The security check: a score, findings with advice and copyable fixes,
//! the firewall and which ports are reachable from outside.

use egui::{vec2, Align, Color32, Frame, Layout, Margin, RichText, ScrollArea, Ui};

use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Kind};
use super::{Action, Ctx};
use crate::error::AppResult;
use crate::rt::{take, Task};
use crate::system::firewall::Exposure;
use crate::system::security::{self, SecurityReport, Status};

#[derive(Default)]
pub struct View {
    report: Option<SecurityReport>,
    task: Option<Task<AppResult<SecurityReport>>>,
    error: Option<String>,
    expanded: std::collections::HashSet<String>,
    show_ok: bool,
    started: bool,
}

fn status_color(s: Status) -> Color32 {
    match s {
        Status::Ok => OK,
        Status::Warn => WARN,
        Status::Risk => DANGER,
        Status::Info => INFO,
        Status::Unknown => TEXT_3,
    }
}

fn status_word(s: Status) -> &'static str {
    match s {
        Status::Ok => "Good",
        Status::Warn => "Warning",
        Status::Risk => "Risk",
        Status::Info => "Info",
        Status::Unknown => "Unknown",
    }
}

impl View {
    fn scan(&mut self, ctx: &egui::Context, cx: &Ctx) {
        let session = cx.live.session.clone();
        self.task = Some(Task::spawn(ctx, async move {
            let privilege = session.privilege.lock().await;
            let profile = session.profile.read().await.clone();
            security::scan(session.ssh.as_ref(), &privilege, &profile).await
        }));
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let ctx = ui.ctx().clone();
        if !self.started {
            self.started = true;
            self.scan(&ctx, cx);
        }
        if let Some(r) = take(&mut self.task) {
            match r {
                Ok(report) => {
                    self.report = Some(report);
                    self.error = None;
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }

        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(24, 18)).show(ui, |ui| {
                ui.set_max_width(1100.0);
                ui.horizontal(|ui| {
                    w::title(ui, "Security");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if w::button_enabled(ui, Kind::Secondary, Some(Icon::Refresh), "Scan again", self.task.is_none()).clicked() {
                            self.scan(&ctx, cx);
                        }
                    });
                });
                ui.add_space(4.0);
                w::muted(ui, "Read-only checks. Suggested fixes are shown for you to copy; nothing is changed on the server.");
                ui.add_space(14.0);
                if let Some(e) = &self.error {
                    w::error_box(ui, e);
                }
                let Some(report) = &self.report else {
                    if self.task.is_some() {
                        w::loading(ui, "Checking the server…");
                    }
                    return;
                };

                // Score card
                w::card_padded(ui, 20, |ui| {
                    ui.horizontal(|ui| {
                        let color = if report.score >= 85 {
                            OK
                        } else if report.score >= 65 {
                            WARN
                        } else {
                            DANGER
                        };
                        let (rect, _) = ui.allocate_exact_size(vec2(84.0, 84.0), egui::Sense::hover());
                        let center = rect.center();
                        ui.painter().circle_stroke(center, 36.0, egui::Stroke::new(6.0, SURFACE_3));
                        let frac = report.score as f32 / 100.0;
                        let points: Vec<egui::Pos2> = (0..=64)
                            .map(|i| {
                                let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::TAU * frac * i as f32 / 64.0;
                                center + vec2(a.cos(), a.sin()) * 36.0
                            })
                            .collect();
                        ui.painter().add(egui::Shape::line(points, egui::Stroke::new(6.0, color)));
                        ui.painter().text(center, egui::Align2::CENTER_CENTER, report.score.to_string(), strong(24.0), TEXT);
                        ui.add_space(16.0);
                        ui.vertical(|ui| {
                            let partial = !report.elevated && report.unknown_count > 0;
                            let grade = if partial { format!("{} so far", report.grade) } else { report.grade.clone() };
                            ui.label(RichText::new(grade).font(strong(20.0)).color(color));
                            ui.label(RichText::new(format!("Security score {} of 100", report.score)).size(12.5).color(TEXT_3));
                            let risks = report.checks.iter().filter(|c| c.status == Status::Risk).count();
                            let warns = report.checks.iter().filter(|c| c.status == Status::Warn).count();
                            ui.horizontal(|ui| {
                                if risks > 0 {
                                    w::tag(ui, &format!("{risks} risks"), DANGER);
                                }
                                if warns > 0 {
                                    w::tag(ui, &format!("{warns} warnings"), WARN);
                                }
                                if risks + warns == 0 && report.unknown_count == 0 {
                                    w::tag(ui, "No problems found", OK);
                                }
                                if report.unknown_count > 0 {
                                    w::tag(ui, &format!("{} unknown", report.unknown_count), TEXT_3);
                                }
                            });
                            if let Some(n) = report.failed_logins {
                                ui.label(RichText::new(format!("{n} failed SSH logins in the last 24 hours")).color(TEXT_3));
                            }
                            if !report.elevated && report.unknown_count > 0 {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(format!("{} checks need admin rights.", report.unknown_count)).color(TEXT_3));
                                    if ui.link("Unlock and scan again").clicked() {
                                        cx.actions.push(Action::UnlockPrivilege);
                                    }
                                });
                            }
                        });
                    });
                });
                ui.add_space(16.0);

                // Findings
                ui.horizontal(|ui| {
                    w::section(ui, "Findings");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.checkbox(&mut self.show_ok, "Show passed checks");
                    });
                });
                let mut checks: Vec<_> = report.checks.iter().filter(|c| self.show_ok || !matches!(c.status, Status::Ok)).collect();
                let rank = |s: Status| match s {
                    Status::Risk => 0,
                    Status::Warn => 1,
                    Status::Unknown => 2,
                    Status::Info => 3,
                    Status::Ok => 4,
                };
                checks.sort_by_key(|c| (rank(c.status), std::cmp::Reverse(c.weight)));
                for c in checks {
                    let open = self.expanded.contains(&c.id);
                    let color = status_color(c.status);
                    let resp = Frame::new().fill(SURFACE_1).stroke(egui::Stroke::new(1.0, BORDER)).corner_radius(R).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            w::dot(ui, color);
                            ui.label(RichText::new(&c.title).font(strong(13.5)).color(TEXT));
                            ui.label(RichText::new(&c.category).size(12.0).color(TEXT_4));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                icons::show(ui, if open { Icon::ChevronDown } else { Icon::ChevronRight }, 13.0, TEXT_3);
                                ui.label(RichText::new(status_word(c.status)).size(12.0).color(color));
                            });
                        });
                        if !c.detail.is_empty() {
                            ui.add(egui::Label::new(RichText::new(&c.detail).size(12.5).color(TEXT_2)).wrap());
                        }
                        if open {
                            ui.add_space(6.0);
                            if !c.advice.is_empty() {
                                ui.add(egui::Label::new(RichText::new(&c.advice).color(TEXT)).wrap());
                            }
                            if let Some(fix) = &c.fix {
                                ui.add_space(6.0);
                                Frame::new().fill(BG).corner_radius(R_SM).inner_margin(Margin::same(10)).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal_top(|ui| {
                                        let text_w = (ui.available_width() - 40.0).max(120.0);
                                        w::column(ui, text_w, |ui| {
                                            ui.add(egui::Label::new(RichText::new(fix).font(mono(12.0)).color(TEXT)).wrap());
                                        });
                                        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                            if w::icon_button(ui, Icon::Copy, "Copy command").clicked() {
                                                ui.ctx().copy_text(fix.clone());
                                                cx.success("Command copied");
                                            }
                                        });
                                    });
                                });
                            }
                        }
                    });
                    let click = ui.interact(resp.response.rect, ui.scope_id().with(("check", &c.id)), egui::Sense::click());
                    if click.clicked() {
                        if open {
                            self.expanded.remove(&c.id);
                        } else {
                            self.expanded.insert(c.id.clone());
                        }
                    }
                    ui.add_space(6.0);
                }

                // Firewall and ports
                ui.add_space(12.0);
                w::section(ui, "Firewall and open ports");
                let fw = &report.firewall;
                w::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (text, color) = match fw.active {
                            Some(true) => (format!("{} is active", fw.manager), OK),
                            Some(false) => (format!("{} is installed but not active", fw.manager), DANGER),
                            None if fw.manager == "none" => ("No firewall found".to_owned(), DANGER),
                            None => (format!("{} (state unknown, needs admin rights)", fw.manager), TEXT_3),
                        };
                        w::dot(ui, color);
                        ui.label(RichText::new(text).color(TEXT));
                        if let Some(d) = &fw.default_incoming {
                            ui.label(RichText::new(format!("· default incoming: {d}")).color(TEXT_3));
                        }
                    });
                    for n in &fw.notes {
                        ui.label(RichText::new(n).size(12.0).color(TEXT_3));
                    }
                    if !fw.docker_published.is_empty() {
                        ui.label(RichText::new(format!("Docker publishes ports past the firewall: {}", fw.docker_published.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "))).color(WARN));
                    }
                    ui.add_space(8.0);
                    egui::Grid::new("ports").num_columns(4).spacing(vec2(28.0, 6.0)).striped(false).show(ui, |ui| {
                        for h in ["Port", "Protocol", "Program", "Reachable from"] {
                            ui.label(RichText::new(h).size(12.0).color(TEXT_3));
                        }
                        ui.end_row();
                        for p in &fw.ports {
                            ui.label(RichText::new(p.port.to_string()).font(mono(12.5)).color(TEXT));
                            ui.label(RichText::new(&p.protocol).color(TEXT_2));
                            ui.label(RichText::new(&p.program).color(TEXT_2));
                            let (t, c) = match &p.exposure {
                                Exposure::Open => ("Anywhere".to_owned(), WARN),
                                Exposure::Restricted { sources } => (sources.join(", "), OK),
                                Exposure::Blocked => ("Blocked by firewall".to_owned(), OK),
                                Exposure::Unknown => ("Unknown".to_owned(), TEXT_3),
                            };
                            ui.label(RichText::new(t).color(c));
                            ui.end_row();
                        }
                    });
                    if fw.ports.is_empty() {
                        w::muted(ui, "No services listen on public addresses.");
                    }
                });
                if !report.shell_users.is_empty() {
                    ui.add_space(12.0);
                    w::section(ui, "Accounts that can log in");
                    w::card(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            for u in &report.shell_users {
                                w::tag(ui, u, if u == "root" { WARN } else { TEXT_2 });
                            }
                        });
                    });
                }
            });
        });
    }
}
