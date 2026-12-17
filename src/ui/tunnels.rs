//! SSH port forwards: reach a service on (or behind) the server through a
//! local port, e.g. a database that only listens on 127.0.0.1.

use egui::{Align, Frame, Layout, Margin, RichText, ScrollArea, Ui};

use super::icons::Icon;
use super::theme::*;
use super::widgets::{self as w, Kind};
use super::Ctx;
use crate::error::AppResult;
use crate::rt::{take, Task};
use crate::session::TunnelInfo;

pub struct View {
    list: Vec<TunnelInfo>,
    task: Option<Task<Vec<TunnelInfo>>>,
    open: Option<Task<AppResult<TunnelInfo>>>,
    local: String,
    host: String,
    remote: String,
    last: Option<std::time::Instant>,
}

impl Default for View {
    fn default() -> Self {
        View { list: Vec::new(), task: None, open: None, local: String::new(), host: "127.0.0.1".into(), remote: String::new(), last: None }
    }
}

const PRESETS: &[(&str, u16)] = &[("PostgreSQL", 5432), ("MySQL", 3306), ("Redis", 6379), ("MongoDB", 27017), ("Web 8080", 8080), ("Web 3000", 3000)];

impl View {
    fn refresh(&mut self, ctx: &egui::Context, cx: &Ctx) {
        let session = cx.live.session.clone();
        self.task = Some(Task::spawn(ctx, async move { session.tunnels().await }));
        self.last = Some(std::time::Instant::now());
    }

    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let ctx = ui.ctx().clone();
        if let Some(l) = take(&mut self.task) {
            self.list = l;
        }
        if let Some(r) = take(&mut self.open) {
            match r {
                Ok(t) => cx.success(format!("Forwarding localhost:{} → {}:{}", t.local_port, t.remote_host, t.remote_port)),
                Err(e) => cx.error(e.to_string()),
            }
            self.refresh(&ctx, cx);
        }
        if self.task.is_none() && self.last.map(|l| l.elapsed().as_secs() >= 2).unwrap_or(true) {
            self.refresh(&ctx, cx);
        }
        ctx.request_repaint_after(std::time::Duration::from_secs(2));

        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(24, 18)).show(ui, |ui| {
                ui.set_max_width(900.0);
                w::title(ui, "Tunnels");
                ui.add_space(4.0);
                w::muted(ui, "Forward a port on this computer to a port on the server, so local tools can reach services that are not public.");
                ui.add_space(16.0);
                w::card_padded(ui, 18, |ui| {
                    ui.horizontal(|ui| {
                        w::field(ui, "Local port", |ui| {
                            w::input(ui, &mut self.local, "same as remote", 120.0);
                        });
                        ui.add_space(8.0);
                        w::field(ui, "Remote host", |ui| {
                            w::input(ui, &mut self.host, "127.0.0.1", 180.0);
                        });
                        ui.add_space(8.0);
                        w::field(ui, "Remote port", |ui| {
                            w::input(ui, &mut self.remote, "5432", 100.0);
                        });
                        ui.add_space(8.0);
                        ui.vertical(|ui| {
                            ui.add_space(20.0);
                            let remote = self.remote.trim().parse::<u16>().ok();
                            let local = if self.local.trim().is_empty() { remote } else { self.local.trim().parse::<u16>().ok() };
                            let ready = remote.is_some() && local.is_some() && !self.host.trim().is_empty() && self.open.is_none();
                            if w::button_enabled(ui, Kind::Primary, Some(Icon::Link), "Start", ready).clicked() {
                                let session = cx.live.session.clone();
                                let host = self.host.trim().to_owned();
                                let (l, r) = (local.unwrap_or(0), remote.unwrap_or(0));
                                let name = cx.live.name().to_owned();
                                self.open = Some(Task::spawn(&ctx, async move {
                                    let res = session.open_tunnel(l, host.clone(), r).await;
                                    crate::store::audit(&name, "tunnel.open", &format!("{l} -> {host}:{r}"), res.is_ok(), "");
                                    res
                                }));
                            }
                        });
                    });
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Quick:").size(12.0).color(TEXT_3));
                        for (name, port) in PRESETS {
                            if w::tag(ui, name, TEXT_2).interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                                self.remote = port.to_string();
                                self.local.clear();
                                self.host = "127.0.0.1".into();
                            }
                        }
                    });
                });
                ui.add_space(18.0);
                w::section(ui, "Active");
                if self.list.is_empty() {
                    w::muted(ui, "No tunnels yet.");
                }
                let mut close = None;
                for t in &self.list {
                    w::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            w::dot(ui, if t.last_error.is_some() { WARN } else { OK });
                            ui.label(RichText::new(format!("localhost:{}", t.local_port)).font(mono(13.0)).color(TEXT));
                            ui.label(RichText::new("→").color(TEXT_3));
                            ui.label(RichText::new(format!("{}:{}", t.remote_host, t.remote_port)).font(mono(13.0)).color(TEXT));
                            ui.label(RichText::new(format!("{} open · {} total", t.active, t.connections)).size(12.0).color(TEXT_3));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if w::button(ui, Kind::Ghost, Some(Icon::X), "Stop").clicked() {
                                    close = Some(t.id.clone());
                                }
                                if w::icon_button(ui, Icon::Copy, "Copy address").clicked() {
                                    ui.ctx().copy_text(format!("127.0.0.1:{}", t.local_port));
                                }
                            });
                        });
                        if let Some(e) = &t.last_error {
                            ui.label(RichText::new(e).size(12.0).color(WARN));
                        }
                    });
                    ui.add_space(6.0);
                }
                if let Some(id) = close {
                    self.list.retain(|t| t.id != id);
                    let session = cx.live.session.clone();
                    crate::rt::rt().spawn(async move {
                        session.close_tunnel(&id).await;
                    });
                    self.last = None;
                }
            });
        });
    }
}
