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
use crate::system::security::{self, Check, SecurityReport, Status};

#[derive(Default)]
pub struct View {
    report: Option<SecurityReport>,
    task: Option<Task<AppResult<SecurityReport>>>,
    error: Option<String>,
    /// Rows the user opened or closed; risks start open, the rest closed.
    toggled: std::collections::HashSet<String>,
    show_passed: bool,
    started: bool,
    /// Whether the last scan could use admin rights.
    scanned_as_admin: bool,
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

fn category_name(category: &str) -> &'static str {
    match category {
        "ssh" => "SSH",
        "firewall" => "Firewall",
        "access" => "Logging in",
        "updates" => "Updates",
        "accounts" => "Accounts",
        _ => "System",
    }
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

impl View {
    fn scan(&mut self, ctx: &egui::Context, cx: &Ctx) {
        let session = cx.live.session.clone();
        self.scanned_as_admin = is_admin(cx);
        self.task = Some(Task::spawn(ctx, async move {
            let privilege = session.privilege.lock().await.clone();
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
        // Admin rights were unlocked since: look again, now at everything.
        if self.task.is_none() && !self.scanned_as_admin && is_admin(cx) {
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
                w::muted(ui, "Looks only. Nothing on the server is changed; you decide which fixes to run.");
                ui.add_space(14.0);
                if let Some(e) = &self.error {
                    w::error_box(ui, e);
                }
                let Some(report) = self.report.take() else {
                    if self.task.is_some() {
                        w::loading(ui, "Checking the server…");
                    }
                    return;
                };
                let with = |status: Status| {
                    let mut list: Vec<&Check> = report.checks.iter().filter(|c| c.status == status).collect();
                    list.sort_by_key(|c| std::cmp::Reverse(c.weight));
                    list
                };
                let (risks, warnings, unknown, info, passed) = (with(Status::Risk), with(Status::Warn), with(Status::Unknown), with(Status::Info), with(Status::Ok));

                summary(ui, &report, risks.len(), warnings.len());

                for (heading, help, checks) in [("Fix first", "Someone could get in or do damage through these.", &risks), ("Worth improving", "Not urgent, but each one makes the server safer.", &warnings)] {
                    if checks.is_empty() {
                        continue;
                    }
                    ui.add_space(18.0);
                    group_title(ui, heading, help);
                    for c in checks {
                        self.finding(ui, cx, c);
                    }
                }

                if !unknown.is_empty() {
                    ui.add_space(18.0);
                    group_title(ui, "Not checked", if report.elevated { "This server gave no answer to these." } else { "Only an administrator may look at these settings." });
                    w::card(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let names: Vec<&str> = unknown.iter().map(|c| c.title.as_str()).collect();
                        ui.add(egui::Label::new(RichText::new(names.join("  ·  ")).color(TEXT_2)).wrap());
                        let can_unlock = cx.live.session.privilege.try_lock().map(|p| p.status().can_unlock).unwrap_or(false);
                        if can_unlock {
                            ui.add_space(8.0);
                            if w::button(ui, Kind::Primary, Some(Icon::Unlock), "Unlock admin and check these too").clicked() {
                                cx.actions.push(Action::UnlockPrivilege);
                            }
                        }
                    });
                }

                if !passed.is_empty() {
                    ui.add_space(12.0);
                    let label = format!("{} passed", count(passed.len(), "check", "checks"));
                    if w::button(ui, Kind::Ghost, Some(if self.show_passed { Icon::ChevronDown } else { Icon::ChevronRight }), &label).clicked() {
                        self.show_passed = !self.show_passed;
                    }
                    if self.show_passed {
                        w::card(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for c in passed.iter().chain(&info) {
                                ui.horizontal(|ui| {
                                    let ok = c.status == Status::Ok;
                                    icons::show(ui, if ok { Icon::Check } else { Icon::Info }, 14.0, if ok { OK } else { INFO });
                                    ui.label(RichText::new(&c.title).color(TEXT));
                                    ui.add(egui::Label::new(RichText::new(&c.detail).size(12.5).color(TEXT_3)).truncate()).on_hover_text(&c.detail);
                                });
                            }
                        });
                    }
                }

                // Firewall and ports
                ui.add_space(12.0);
                w::section(ui, "Firewall and open ports");
                let fw = &report.firewall;
                w::card(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (text, color) = match fw.active {
                            Some(true) => (format!("{} is active", fw.manager), OK),
                            Some(false) if matches!(fw.manager.as_str(), "" | "none" | "unknown") => ("No firewall is active".to_owned(), DANGER),
                            Some(false) => (format!("{} is installed but not active", fw.manager), DANGER),
                            None if fw.manager == "none" => ("No firewall found".to_owned(), DANGER),
                            None => (format!("{} (state unknown, needs admin rights)", fw.manager), TEXT_3),
                        };
                        w::dot(ui, color);
                        ui.label(RichText::new(text).color(TEXT));
                        if let Some(d) = &fw.default_incoming {
                            ui.label(RichText::new(match d.as_str() {
                                "allow" => "· lets everything in unless a rule stops it",
                                _ => "· keeps everything out unless a rule allows it",
                            }).color(TEXT_3));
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
                        for h in ["Port", "Protocol", "Program", "Who can reach it"] {
                            ui.label(RichText::new(h).size(12.0).color(TEXT_3));
                        }
                        ui.end_row();
                        for p in &fw.ports {
                            ui.label(RichText::new(p.port.to_string()).font(mono(12.5)).color(TEXT));
                            ui.label(RichText::new(&p.protocol).color(TEXT_2));
                            ui.label(RichText::new(&p.program).color(TEXT_2));
                            let (t, c) = match &p.exposure {
                                Exposure::Open if security::is_sensitive_port(p.port) => ("Anyone (should be private)".to_owned(), DANGER),
                                Exposure::Open if security::is_expected_port(p.port) => ("Anyone (normal for this service)".to_owned(), TEXT_2),
                                Exposure::Open => ("Anyone".to_owned(), WARN),
                                Exposure::Restricted { sources } => (sources.join(", "), OK),
                                Exposure::Blocked => ("Nobody, the firewall blocks it".to_owned(), OK),
                                Exposure::Unknown => ("Unknown without admin rights".to_owned(), TEXT_3),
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
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            for u in &report.shell_users {
                                w::tag(ui, u, if u == "root" { WARN } else { TEXT_2 });
                            }
                        });
                    });
                }
                self.report = Some(report);
            });
        });
    }

    /// One thing to look at: what was found, why it matters and how to fix it.
    fn finding(&mut self, ui: &mut Ui, cx: &mut Ctx, c: &Check) {
        let color = status_color(c.status);
        let open = (c.status == Status::Risk) != self.toggled.contains(&c.id);
        let mut toggle = false;
        Frame::new().fill(SURFACE_2).stroke(egui::Stroke::new(1.0, BORDER)).corner_radius(R).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let head = ui.scope(|ui| {
                ui.horizontal(|ui| {
                    w::dot(ui, color);
                    ui.label(RichText::new(&c.title).font(strong(13.5)).color(TEXT));
                    ui.label(RichText::new(category_name(&c.category)).size(12.0).color(TEXT_4));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        icons::show(ui, if open { Icon::ChevronDown } else { Icon::ChevronRight }, 13.0, TEXT_3);
                    });
                });
                ui.add(egui::Label::new(RichText::new(&c.detail).color(TEXT_2)).wrap());
            });
            let click = ui.interact(head.response.rect, ui.scope_id().with(("check", &c.id)), egui::Sense::click());
            if click.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            toggle = click.clicked();
            if !open {
                return;
            }
            for (label, text) in [("Why it matters", &c.why), ("What to do", &c.advice)] {
                if !text.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new(label).size(12.0).color(TEXT_3));
                    ui.add(egui::Label::new(RichText::new(text).color(TEXT)).wrap());
                }
            }
            if let Some(fix) = &c.fix {
                ui.add_space(6.0);
                ui.label(RichText::new("Command that does it (paste it in the terminal)").size(12.0).color(TEXT_3));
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
        });
        if toggle && !self.toggled.remove(&c.id) {
            self.toggled.insert(c.id.clone());
        }
        ui.add_space(6.0);
    }
}

fn is_admin(cx: &Ctx) -> bool {
    cx.live.session.privilege.try_lock().map(|p| p.available()).unwrap_or(false)
}

fn group_title(ui: &mut Ui, heading: &str, help: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(heading).font(strong(15.0)).color(TEXT));
        ui.label(RichText::new(help).size(12.5).color(TEXT_3));
    });
    ui.add_space(4.0);
}

/// The score with one sentence that says what it means.
fn summary(ui: &mut Ui, report: &SecurityReport, risks: usize, warnings: usize) {
    w::card_padded(ui, 20, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            // The same limits as the grades.
            let color = match report.score {
                75.. => OK,
                55..=74 => WARN,
                _ => DANGER,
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
                ui.add_space(8.0);
                let grade = if report.unknown_count > 0 { format!("{} so far", report.grade) } else { report.grade.clone() };
                ui.label(RichText::new(grade).font(strong(20.0)).color(color));
                let mut parts = Vec::new();
                if risks > 0 {
                    parts.push(format!("{} to fix first", count(risks, "thing", "things")));
                }
                if warnings > 0 {
                    parts.push(format!("{warnings} worth improving"));
                }
                if parts.is_empty() {
                    parts.push("No problems found".into());
                }
                if report.unknown_count > 0 {
                    parts.push(format!("{} not checked", report.unknown_count));
                }
                ui.label(RichText::new(parts.join("  ·  ")).color(TEXT));
                if let Some(c) = report.checks.iter().find(|c| c.id == "failed-logins") {
                    ui.label(RichText::new(format!("Failed SSH logins: {}", c.detail)).size(12.5).color(TEXT_3)).on_hover_text(&c.why);
                }
            });
        });
    });
}
