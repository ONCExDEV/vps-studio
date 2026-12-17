//! Per-second metrics for one server, kept in memory for an hour, with health
//! alerts and simple anomaly detection: collect every second, keep the
//! history close, raise alerts from rules with a warning and a critical
//! level, and flag values that break from the recent baseline.
//!
//! Collection is one round trip per sample over the session's SSH connection,
//! reading /proc and /sys. Nothing is installed on the server.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use serde::Serialize;

use crate::session::Session;
use crate::settings::Settings;
use crate::system::overview::{self, Overview};

/// One hour of per-second history.
pub const CAPACITY: usize = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    Cpu,
    Memory,
    Swap,
    Load,
    NetRx,
    NetTx,
    DiskRead,
    DiskWrite,
    DiskUsage,
    Temperature,
}

impl Metric {
    pub const ALL: [Metric; 10] = [
        Metric::Cpu,
        Metric::Memory,
        Metric::Swap,
        Metric::Load,
        Metric::NetRx,
        Metric::NetTx,
        Metric::DiskRead,
        Metric::DiskWrite,
        Metric::DiskUsage,
        Metric::Temperature,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Metric::Cpu => "cpu",
            Metric::Memory => "memory",
            Metric::Swap => "swap",
            Metric::Load => "load",
            Metric::NetRx => "net_rx",
            Metric::NetTx => "net_tx",
            Metric::DiskRead => "disk_read",
            Metric::DiskWrite => "disk_write",
            Metric::DiskUsage => "disk_usage",
            Metric::Temperature => "temperature",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Metric::Cpu => "CPU",
            Metric::Memory => "Memory",
            Metric::Swap => "Swap",
            Metric::Load => "Load (1 min)",
            Metric::NetRx => "Network in",
            Metric::NetTx => "Network out",
            Metric::DiskRead => "Disk read",
            Metric::DiskWrite => "Disk write",
            Metric::DiskUsage => "Disk usage (fullest)",
            Metric::Temperature => "Temperature (hottest)",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Metric::Cpu | Metric::Memory | Metric::Swap | Metric::DiskUsage => "%",
            Metric::Load => "",
            Metric::NetRx | Metric::NetTx | Metric::DiskRead | Metric::DiskWrite => "B/s",
            Metric::Temperature => "°C",
        }
    }

    pub fn from_key(key: &str) -> Option<Metric> {
        Metric::ALL.into_iter().find(|m| m.key() == key)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Clear,
    Warning,
    Critical,
}

#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    pub id: &'static str,
    pub title: &'static str,
    pub level: Level,
    pub value: f64,
    pub unit: &'static str,
    pub warn: f64,
    pub crit: f64,
    pub since_ms: u64,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Transition {
    pub time_ms: u64,
    pub id: &'static str,
    pub title: &'static str,
    pub from: Level,
    pub to: Level,
    pub value: f64,
}

#[derive(Default)]
pub struct Series {
    pub values: VecDeque<f32>,
}

impl Series {
    fn push(&mut self, value: f32) {
        if self.values.len() == CAPACITY {
            self.values.pop_front();
        }
        self.values.push_back(value);
    }

    pub fn last(&self) -> f32 {
        self.values.back().copied().unwrap_or(0.0)
    }

    /// The most recent `n` values (fewer if the history is shorter).
    pub fn tail(&self, n: usize) -> impl Iterator<Item = f32> + '_ {
        let skip = self.values.len().saturating_sub(n);
        self.values.iter().skip(skip).copied()
    }

    pub fn mean(&self, n: usize) -> f32 {
        let count = n.min(self.values.len());
        if count == 0 {
            return 0.0;
        }
        self.tail(n).sum::<f32>() / count as f32
    }
}

#[derive(Default)]
pub struct MonitorState {
    pub latest: Option<Overview>,
    pub series: std::collections::HashMap<Metric, Series>,
    /// Unix time in ms of each sample, aligned with the series.
    pub times: VecDeque<u64>,
    pub alerts: Vec<Alert>,
    pub transitions: VecDeque<Transition>,
    pub anomalies: Vec<Metric>,
    pub error: Option<String>,
    pub samples: u64,
}

impl MonitorState {
    pub fn series(&self, metric: Metric) -> Option<&Series> {
        self.series.get(&metric)
    }

    pub fn raised(&self) -> impl Iterator<Item = &Alert> {
        self.alerts.iter().filter(|a| a.level != Level::Clear)
    }

    pub fn worst(&self) -> Level {
        self.alerts.iter().map(|a| a.level).max().unwrap_or(Level::Clear)
    }
}

pub struct Monitor {
    pub state: RwLock<MonitorState>,
    stop: AtomicBool,
}

struct Rule {
    id: &'static str,
    title: &'static str,
    unit: &'static str,
    warn: f64,
    crit: f64,
}

impl Monitor {
    pub fn new() -> Arc<Monitor> {
        Arc::new(Monitor { state: RwLock::new(MonitorState::default()), stop: AtomicBool::new(false) })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// Collects until the session closes or `stop` is called. New alerts are
    /// reported through `on_alert`.
    pub fn start(
        self: &Arc<Self>,
        session: Arc<Session>,
        settings: Arc<RwLock<Settings>>,
        repaint: egui::Context,
        on_alert: impl Fn(&Transition) + Send + Sync + 'static,
    ) {
        let monitor = self.clone();
        crate::rt::rt().spawn(async move {
            let mut previous: Option<overview::Sample> = None;
            let mut failures = 0u32;
            loop {
                if monitor.stop.load(Ordering::Relaxed) {
                    break;
                }
                let started = std::time::Instant::now();
                match overview::read(session.ssh.as_ref(), previous.as_ref()).await {
                    Ok((data, sample)) => {
                        failures = 0;
                        let had_previous = previous.is_some();
                        previous = Some(sample);
                        // The first reading has no rates yet; it only primes the baseline.
                        if had_previous {
                            let config = settings.read().clone();
                            let changes = monitor.record(data, &config);
                            for change in &changes {
                                on_alert(change);
                            }
                            repaint.request_repaint();
                        }
                    }
                    Err(error) => {
                        failures += 1;
                        monitor.state.write().error = Some(error.to_string());
                        if session.ssh.is_closed().await || failures > 30 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                }
                let every = Duration::from_secs(settings.read().sample_seconds.clamp(1, 10));
                if let Some(rest) = every.checked_sub(started.elapsed()) {
                    tokio::time::sleep(rest).await;
                }
            }
        });
    }

    fn record(&self, data: Overview, settings: &Settings) -> Vec<Transition> {
        let mut state = self.state.write();
        state.error = None;
        state.samples += 1;
        let now = crate::store::now_ms();
        if state.times.len() == CAPACITY {
            state.times.pop_front();
        }
        state.times.push_back(now);

        let swap = if data.memory.swap_total > 0 { data.memory.swap_used as f64 / data.memory.swap_total as f64 * 100.0 } else { 0.0 };
        let disk_usage = data.disks.iter().map(|d| d.percent).fold(0.0, f64::max);
        let temperature = data.temperatures.iter().map(|t| t.celsius).fold(0.0, f64::max);
        let values = [
            (Metric::Cpu, data.cpu_percent),
            (Metric::Memory, data.memory.percent),
            (Metric::Swap, swap),
            (Metric::Load, data.load[0]),
            (Metric::NetRx, data.rx_per_second),
            (Metric::NetTx, data.tx_per_second),
            (Metric::DiskRead, data.disk_read_per_second),
            (Metric::DiskWrite, data.disk_write_per_second),
            (Metric::DiskUsage, disk_usage),
            (Metric::Temperature, temperature),
        ];
        for (metric, value) in values {
            state.series.entry(metric).or_default().push(value as f32);
        }

        // Health rules. CPU and load use a one-minute average so a short spike
        // does not raise an alert; the rest use the current value.
        let cores = data.cores.max(1) as f64;
        let cpu_avg = state.series[&Metric::Cpu].mean(60) as f64;
        let load_per_core = state.series[&Metric::Load].mean(60) as f64 / cores;
        let mut checks: Vec<(Rule, f64, String)> = vec![
            (
                Rule { id: "cpu", title: "CPU usage", unit: "%", warn: settings.cpu_warn, crit: settings.cpu_crit },
                cpu_avg,
                format!("Average CPU use over the last minute is {cpu_avg:.0}%"),
            ),
            (
                Rule { id: "memory", title: "Memory usage", unit: "%", warn: settings.mem_warn, crit: settings.mem_crit },
                data.memory.percent,
                format!("{:.0}% of memory is in use", data.memory.percent),
            ),
            (
                Rule { id: "load", title: "System load", unit: "per core", warn: 1.5, crit: 3.0 },
                load_per_core,
                format!("Load is {load_per_core:.2} per core (one-minute average)"),
            ),
        ];
        if data.memory.swap_total > 0 {
            checks.push((Rule { id: "swap", title: "Swap usage", unit: "%", warn: 50.0, crit: 80.0 }, swap, format!("{swap:.0}% of swap is in use")));
        }
        if let Some(fullest) = data.disks.iter().max_by(|a, b| a.percent.total_cmp(&b.percent)) {
            checks.push((
                Rule { id: "disk", title: "Disk space", unit: "%", warn: settings.disk_warn, crit: settings.disk_crit },
                fullest.percent,
                format!("{} is {:.0}% full", fullest.mount, fullest.percent),
            ));
        }
        if temperature > 0.0 {
            checks.push((Rule { id: "temperature", title: "Temperature", unit: "°C", warn: 80.0, crit: 90.0 }, temperature, format!("Hottest sensor reads {temperature:.0} °C")));
        }

        let mut transitions = Vec::new();
        let mut next = Vec::new();
        for (rule, value, summary) in checks {
            let previous = state.alerts.iter().find(|a| a.id == rule.id);
            let old_level = previous.map(|a| a.level).unwrap_or(Level::Clear);
            // Hysteresis: a raised alert clears only a little below its threshold.
            let margin = 0.95;
            let level = if value >= rule.crit || (old_level == Level::Critical && value >= rule.crit * margin) {
                Level::Critical
            } else if value >= rule.warn || (old_level >= Level::Warning && value >= rule.warn * margin) {
                Level::Warning
            } else {
                Level::Clear
            };
            let since = match previous {
                Some(p) if p.level == level => p.since_ms,
                _ => now,
            };
            if level != old_level {
                transitions.push(Transition { time_ms: now, id: rule.id, title: rule.title, from: old_level, to: level, value });
            }
            next.push(Alert { id: rule.id, title: rule.title, level, value, unit: rule.unit, warn: rule.warn, crit: rule.crit, since_ms: since, summary });
        }
        state.alerts = next;
        for t in &transitions {
            if state.transitions.len() == 500 {
                state.transitions.pop_front();
            }
            state.transitions.push_back(t.clone());
        }

        // Anomalies: the last 10 seconds against the 5 minutes before them.
        let mut anomalies = Vec::new();
        for metric in [Metric::Cpu, Metric::NetRx, Metric::NetTx, Metric::DiskRead, Metric::DiskWrite, Metric::Memory] {
            if let Some(series) = state.series.get(&metric) {
                if is_anomalous(series, metric) {
                    anomalies.push(metric);
                }
            }
        }
        state.anomalies = anomalies;
        state.latest = Some(data);
        transitions
    }
}

/// True when the recent mean sits far outside the baseline's spread, and the
/// change is large enough to matter (idle servers are noisy at tiny values).
fn is_anomalous(series: &Series, metric: Metric) -> bool {
    let n = series.values.len();
    if n < 120 {
        return false;
    }
    let recent: Vec<f32> = series.values.iter().skip(n - 10).copied().collect();
    let base_start = n.saturating_sub(310);
    let baseline: Vec<f32> = series.values.iter().skip(base_start).take(n - 10 - base_start).copied().collect();
    let mean = baseline.iter().sum::<f32>() / baseline.len() as f32;
    let var = baseline.iter().map(|v| (v - mean).powi(2)).sum::<f32>() / baseline.len() as f32;
    let std = var.sqrt();
    let recent_mean = recent.iter().sum::<f32>() / recent.len() as f32;
    let floor = match metric {
        Metric::Cpu | Metric::Memory => 10.0,
        _ => 256.0 * 1024.0,
    };
    let delta = (recent_mean - mean).abs();
    delta > floor && delta > 4.0 * std.max(floor / 20.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_series_is_not_anomalous() {
        let mut s = Series::default();
        for _ in 0..400 {
            s.push(5.0);
        }
        assert!(!is_anomalous(&s, Metric::Cpu));
    }

    #[test]
    fn jump_is_anomalous() {
        let mut s = Series::default();
        for i in 0..400 {
            s.push(if i < 390 { 5.0 + (i % 3) as f32 } else { 90.0 });
        }
        assert!(is_anomalous(&s, Metric::Cpu));
    }
}
