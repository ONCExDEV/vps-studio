//! Live overview: per-second charts, health alerts and anomaly hints.

use egui::{vec2, Align, Color32, Frame, Layout, Margin, RichText, ScrollArea, Ui};

use super::fmt;
use super::icons::{self, Icon};
use super::theme::*;
use super::widgets::{self as w, Chart};
use super::Ctx;
use crate::monitor::{Level, Metric, MonitorState};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Range {
    M1,
    M5,
    M15,
    H1,
}

impl Range {
    fn seconds(self) -> usize {
        match self {
            Range::M1 => 60,
            Range::M5 => 300,
            Range::M15 => 900,
            Range::H1 => 3600,
        }
    }
}

pub struct View {
    range: Range,
}

impl Default for View {
    fn default() -> Self {
        View { range: Range::M5 }
    }
}

/// Bucket size so a range of `n` seconds becomes at most 600 points.
fn bucket(n: usize) -> usize {
    n.div_ceil(600).max(1)
}

/// The last `n` seconds of a metric, each point the max of its bucket so
/// short peaks stay visible.
fn collect(state: &MonitorState, metric: Metric, n: usize) -> Vec<f32> {
    let values: Vec<f32> = state.series(metric).map(|s| s.tail(n).collect()).unwrap_or_default();
    values.chunks(bucket(n)).map(|c| c.iter().copied().fold(f32::MIN, f32::max)).collect()
}

fn times(state: &MonitorState, n: usize) -> Vec<u64> {
    let skip = state.times.len().saturating_sub(n);
    let t: Vec<u64> = state.times.iter().skip(skip).copied().collect();
    t.chunks(bucket(n)).map(|c| c[c.len() - 1]).collect()
}

impl View {
    pub fn ui(&mut self, ui: &mut Ui, cx: &mut Ctx) {
        let live = cx.live.clone();
        let state = live.monitor.state.read();
        let profile = live.session.profile.blocking_read().clone();
        let settings = cx.settings();

        ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                // Header
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        let host = state.latest.as_ref().map(|o| o.hostname.clone()).filter(|h| !h.is_empty()).unwrap_or(profile.hostname.clone());
                        ui.label(RichText::new(if host.is_empty() { live.name().to_owned() } else { host }).font(strong(22.0)).color(TEXT));
                        let mut bits = vec![profile.pretty_name.clone(), format!("kernel {}", profile.kernel), profile.arch.clone()];
                        if !profile.virtualization.is_empty() && profile.virtualization != "none" {
                            bits.push(profile.virtualization.clone());
                        }
                        if let Some(o) = &state.latest {
                            bits.push(format!("up {}", fmt::duration(o.uptime_seconds)));
                        }
                        bits.retain(|b| !b.trim().is_empty() && b != "kernel ");
                        w::muted(ui, &bits.join("  ·  "));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        w::segmented(ui, &mut self.range, &[(Range::M1, "1m"), (Range::M5, "5m"), (Range::M15, "15m"), (Range::H1, "1h")]);
                        ui.add_space(8.0);
                        let worst = state.worst();
                        let (text, color) = match worst {
                            Level::Clear => ("Healthy", OK),
                            Level::Warning => ("Warning", WARN),
                            Level::Critical => ("Critical", DANGER),
                        };
                        w::tag(ui, text, color);
                    });
                });
                ui.add_space(18.0);

                if state.latest.is_none() {
                    if let Some(e) = &state.error {
                        w::error_box(ui, &format!("Could not read metrics: {e}"));
                    } else {
                        ui.set_min_height(300.0);
                        w::loading(ui, "Collecting the first samples…");
                    }
                    return;
                }
                let o = state.latest.as_ref().unwrap();
                let n = self.range.seconds();

                // Alerts and anomalies
                let raised: Vec<_> = state.raised().collect();
                if !raised.is_empty() || !state.anomalies.is_empty() {
                    for alert in &raised {
                        let color = if alert.level == Level::Critical { DANGER } else { WARN };
                        Frame::new().fill(soft(color)).corner_radius(R).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                icons::show(ui, Icon::Alert, 16.0, color);
                                ui.label(RichText::new(alert.title).font(strong(13.0)).color(TEXT));
                                ui.label(RichText::new(&alert.summary).color(TEXT_2));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(format!("since {}", fmt::clock(alert.since_ms))).size(11.5).color(TEXT_3));
                                });
                            });
                        });
                        ui.add_space(6.0);
                    }
                    if !state.anomalies.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            icons::show(ui, Icon::Sparkles, 14.0, INFO);
                            ui.label(RichText::new("Unusual right now:").size(12.0).color(TEXT_3));
                            for m in &state.anomalies {
                                w::tag(ui, m.label(), INFO);
                            }
                        });
                    }
                    ui.add_space(12.0);
                }

                // KPI row
                let gap = 12.0;
                let cols = if ui.available_width() > 900.0 { 4 } else { 2 };
                let card_w = (ui.available_width() - gap * (cols as f32 - 1.0)) / cols as f32;
                let disk = o.disks.iter().max_by(|a, b| a.percent.total_cmp(&b.percent));
                let kpis: Vec<(Icon, &str, String, String, Vec<f32>, Option<f32>, Color32)> = vec![
                    (
                        Icon::Cpu,
                        "CPU",
                        fmt::percent(o.cpu_percent),
                        format!("{} cores · load {:.2}", o.cores, o.load[0]),
                        collect(&state, Metric::Cpu, 120),
                        Some(100.0),
                        w::level_color(o.cpu_percent, settings.cpu_warn, settings.cpu_crit),
                    ),
                    (
                        Icon::Gauge,
                        "Memory",
                        fmt::percent(o.memory.percent),
                        format!("{} of {}", fmt::bytes(o.memory.used as f64), fmt::bytes(o.memory.total as f64)),
                        collect(&state, Metric::Memory, 120),
                        Some(100.0),
                        w::level_color(o.memory.percent, settings.mem_warn, settings.mem_crit),
                    ),
                    (
                        Icon::Disk,
                        "Disk",
                        disk.map(|d| fmt::percent(d.percent)).unwrap_or_else(|| "—".into()),
                        disk.map(|d| format!("{} free on {}", fmt::bytes(d.free as f64), d.mount)).unwrap_or_default(),
                        collect(&state, Metric::DiskWrite, 120),
                        None,
                        disk.map(|d| w::level_color(d.percent, settings.disk_warn, settings.disk_crit)).unwrap_or(ACCENT),
                    ),
                    (
                        Icon::Network,
                        "Network",
                        fmt::rate(o.rx_per_second + o.tx_per_second),
                        format!("↓ {}  ↑ {}", fmt::rate(o.rx_per_second), fmt::rate(o.tx_per_second)),
                        collect(&state, Metric::NetRx, 120),
                        None,
                        INFO,
                    ),
                ];
                for chunk in kpis.chunks(cols) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for (icon, label, value, sub, spark, max, color) in chunk {
                            w::column(ui, card_w, |ui| {
                                w::card(ui, |ui| {
                                    ui.set_width(card_w - 34.0);
                                    ui.horizontal(|ui| {
                                        icons::show(ui, *icon, 15.0, TEXT_3);
                                        ui.label(RichText::new(*label).color(TEXT_3));
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(value).font(strong(24.0)).color(TEXT));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            w::sparkline(ui, spark, *max, *color, vec2(90.0, 30.0));
                                        });
                                    });
                                    ui.add(egui::Label::new(RichText::new(sub).size(12.0).color(TEXT_3)).truncate());
                                });
                            });
                        }
                    });
                    ui.add_space(gap);
                }

                // Charts
                let t = times(&state, n);
                let chart_cols = if ui.available_width() > 900.0 { 2 } else { 1 };
                let chart_w = (ui.available_width() - gap * (chart_cols as f32 - 1.0)) / chart_cols as f32;
                let pct = |v: f32| format!("{v:.0}%");
                let rate = |v: f32| fmt::rate(v as f64);
                let charts: Vec<(&str, String, Vec<f32>, Option<Vec<f32>>, Option<f32>, Color32, &dyn Fn(f32) -> String)> = vec![
                    ("CPU", fmt::percent(o.cpu_percent), collect(&state, Metric::Cpu, n), None, Some(100.0), ACCENT, &pct),
                    ("Memory", fmt::percent(o.memory.percent), collect(&state, Metric::Memory, n), None, Some(100.0), OK, &pct),
                    (
                        "Network",
                        format!("↓ {}  ↑ {}", fmt::rate(o.rx_per_second), fmt::rate(o.tx_per_second)),
                        collect(&state, Metric::NetRx, n),
                        Some(collect(&state, Metric::NetTx, n)),
                        None,
                        INFO,
                        &rate,
                    ),
                    (
                        "Disk I/O",
                        format!("read {}  write {}", fmt::rate(o.disk_read_per_second), fmt::rate(o.disk_write_per_second)),
                        collect(&state, Metric::DiskRead, n),
                        Some(collect(&state, Metric::DiskWrite, n)),
                        None,
                        WARN,
                        &rate,
                    ),
                ];
                for chunk in charts.chunks(chart_cols) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for (title, value, a, b, max, color, format) in chunk {
                            w::column(ui, chart_w, |ui| {
                                w::card(ui, |ui| {
                                    ui.set_width(chart_w - 34.0);
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(*title).font(strong(13.0)).color(TEXT));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(RichText::new(value).size(12.0).color(TEXT_2));
                                        });
                                    });
                                    ui.add_space(8.0);
                                    Chart {
                                        values: a,
                                        second: b.as_deref(),
                                        max: *max,
                                        color: *color,
                                        second_color: if *title == "Network" { ACCENT_HOVER } else { DANGER },
                                        height: 150.0,
                                        format: *format,
                                        times: Some(&t),
                                        grid: true,
                                        span: n.div_ceil(bucket(n)),
                                    }
                                    .show(ui);
                                });
                            });
                        }
                    });
                    ui.add_space(gap);
                }

                // Details
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    let half = (ui.available_width() - gap) / 2.0;
                    w::column(ui, half, |ui| {
                        w::card(ui, |ui| {
                            ui.set_width(half - 34.0);
                            w::section(ui, "Disks");
                            for d in &o.disks {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&d.mount).font(mono(12.5)).color(TEXT));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(RichText::new(format!("{} / {}", fmt::bytes(d.used as f64), fmt::bytes(d.total as f64))).size(12.0).color(TEXT_3));
                                    });
                                });
                                w::meter(ui, (d.percent / 100.0) as f32, w::level_color(d.percent, settings.disk_warn, settings.disk_crit), ui.available_width());
                                ui.add_space(8.0);
                            }
                            if o.disks.is_empty() {
                                w::muted(ui, "No disks reported");
                            }
                            ui.add_space(6.0);
                            w::section(ui, "Memory");
                            w::kv(ui, "Used", &fmt::bytes(o.memory.used as f64));
                            w::kv(ui, "Cached", &fmt::bytes(o.memory.cached as f64));
                            w::kv(ui, "Available", &fmt::bytes(o.memory.available as f64));
                            if o.memory.swap_total > 0 {
                                w::kv(ui, "Swap", &format!("{} of {}", fmt::bytes(o.memory.swap_used as f64), fmt::bytes(o.memory.swap_total as f64)));
                            } else {
                                w::kv(ui, "Swap", "none");
                            }
                        });
                    });
                    w::column(ui, half, |ui| {
                        w::card(ui, |ui| {
                            ui.set_width(half - 34.0);
                            w::section(ui, "System");
                            w::kv(ui, "Processor", if o.cpu_model.is_empty() { "—" } else { &o.cpu_model });
                            w::kv(ui, "Load (1 · 5 · 15 min)", &format!("{:.2} · {:.2} · {:.2}", o.load[0], o.load[1], o.load[2]));
                            w::kv(ui, "Processes", &o.process_count.to_string());
                            w::kv(ui, "Uptime", &fmt::duration(o.uptime_seconds));
                            w::kv(ui, "Signed in as", &format!("{} ({})", profile.user, if profile.uid == 0 { "root" } else { "user" }));
                            if !o.per_core.is_empty() {
                                ui.add_space(8.0);
                                w::section(ui, "Cores");
                                let bar_w = ((ui.available_width() - 4.0 * (o.per_core.len().min(32) as f32 - 1.0)) / o.per_core.len().min(32) as f32).clamp(3.0, 26.0);
                                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), egui::Sense::hover());
                                for (i, v) in o.per_core.iter().take(32).enumerate() {
                                    let x = rect.left() + i as f32 * (bar_w + 4.0);
                                    let bg = egui::Rect::from_min_size(egui::pos2(x, rect.top()), vec2(bar_w, rect.height()));
                                    ui.painter().rect_filled(bg, 3.0, SURFACE_3);
                                    let h = rect.height() * (*v as f32 / 100.0).clamp(0.0, 1.0);
                                    let fill = egui::Rect::from_min_size(egui::pos2(x, rect.bottom() - h), vec2(bar_w, h));
                                    ui.painter().rect_filled(fill, 3.0, w::level_color(*v, settings.cpu_warn, settings.cpu_crit));
                                }
                            }
                            if !o.temperatures.is_empty() {
                                ui.add_space(8.0);
                                w::section(ui, "Temperatures");
                                for t in o.temperatures.iter().take(6) {
                                    let color = if t.celsius >= 90.0 { DANGER } else if t.celsius >= 80.0 { WARN } else { TEXT };
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&t.label).color(TEXT_3));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(RichText::new(format!("{:.0} °C", t.celsius)).color(color));
                                        });
                                    });
                                }
                            }
                            if !o.interfaces.is_empty() {
                                ui.add_space(8.0);
                                w::section(ui, "Interfaces");
                                for i in o.interfaces.iter().take(6) {
                                    w::kv(ui, &i.name, &format!("↓ {}  ↑ {}", fmt::rate(i.rx_per_second), fmt::rate(i.tx_per_second)));
                                }
                            }
                        });
                    });
                });

                // Alert history
                if !state.transitions.is_empty() {
                    ui.add_space(gap);
                    w::card(ui, |ui| {
                        ui.set_width(ui.available_width());
                        w::section(ui, "Alert history");
                        for t in state.transitions.iter().rev().take(8) {
                            let color = match t.to {
                                Level::Critical => DANGER,
                                Level::Warning => WARN,
                                Level::Clear => OK,
                            };
                            ui.horizontal(|ui| {
                                w::dot(ui, color);
                                ui.label(RichText::new(fmt::clock(t.time_ms)).font(mono(12.0)).color(TEXT_3));
                                ui.label(RichText::new(format!("{} → {}", t.title, crate::backend::level_word(t.to))).color(TEXT_2));
                            });
                        }
                    });
                }
            });
        });
    }
}
