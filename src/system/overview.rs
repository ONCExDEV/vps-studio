//! Live numbers for the overview: CPU, memory, disks, network, temperatures.
//! Everything comes from /proc and /sys, which every Linux has, so this works
//! the same on Ubuntu, Alpine (BusyBox) or a Raspberry Pi.
//!
//! CPU, network and disk activity are rates. The previous sample is kept per
//! session, so a refresh needs one round trip and no `sleep` on the server.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;

use super::{block, blocks, num, run, section, Remote};
use crate::error::AppResult;

#[derive(Clone, Debug, Default)]
pub struct Sample {
    cpus: Vec<(u64, u64)>,
    net: HashMap<String, (u64, u64)>,
    disk: (u64, u64),
    at: Option<Instant>,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Memory {
    pub total: u64,
    pub available: u64,
    pub used: u64,
    pub cached: u64,
    pub percent: f64,
    pub swap_total: u64,
    pub swap_used: u64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Disk {
    pub mount: String,
    pub device: String,
    pub fs_type: String,
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub percent: f64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NetInterface {
    pub name: String,
    pub rx_per_second: f64,
    pub tx_per_second: f64,
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Temperature {
    pub label: String,
    pub celsius: f64,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub hostname: String,
    pub uptime_seconds: u64,
    pub load: [f64; 3],
    pub cpu_model: String,
    pub cores: usize,
    pub cpu_percent: f64,
    pub per_core: Vec<f64>,
    pub memory: Memory,
    pub disks: Vec<Disk>,
    pub interfaces: Vec<NetInterface>,
    pub rx_per_second: f64,
    pub tx_per_second: f64,
    pub disk_read_per_second: f64,
    pub disk_write_per_second: f64,
    pub process_count: u64,
    pub temperatures: Vec<Temperature>,
}

const TEMPS: &str = "for z in /sys/class/thermal/thermal_zone*; do [ -r \"$z/temp\" ] && echo \"$(cat \"$z/type\" 2>/dev/null)|$(cat \"$z/temp\" 2>/dev/null)\"; done; \
[ -r /sys/class/thermal/thermal_zone0/temp ] || for t in /sys/class/hwmon/hwmon*/temp*_input; do [ -r \"$t\" ] && echo \"$(cat \"$(dirname \"$t\")/name\" 2>/dev/null)|$(cat \"$t\" 2>/dev/null)\"; done; true";

fn script(first: bool) -> String {
    let mut parts = vec![
        section("hostname", "cat /proc/sys/kernel/hostname 2>/dev/null"),
        section("uptime", "cat /proc/uptime"),
        section("load", "cat /proc/loadavg"),
        section(
            "cpuinfo",
            "grep -m1 -iE '^(model name|cpu model|hardware)[[:space:]]*:' /proc/cpuinfo 2>/dev/null; grep -m1 '^Model' /proc/cpuinfo 2>/dev/null; grep -m1 -iE '^processor[[:space:]]*:[[:space:]]*[^0-9[:space:]]' /proc/cpuinfo 2>/dev/null; true",
        ),
        section("stat", "grep '^cpu' /proc/stat"),
        section("net", "cat /proc/net/dev"),
        section("diskstats", "cat /proc/diskstats 2>/dev/null"),
    ];
    if first {
        parts.push("sleep 0.4\n".into());
        parts.push(section("stat2", "grep '^cpu' /proc/stat"));
        parts.push(section("net2", "cat /proc/net/dev"));
        parts.push(section("diskstats2", "cat /proc/diskstats 2>/dev/null"));
    }
    parts.extend([
        section("mem", "cat /proc/meminfo"),
        section("df", "df -P -k 2>/dev/null"),
        section("mounts", "cat /proc/mounts 2>/dev/null"),
        section("procs", "ls -d /proc/[0-9]* 2>/dev/null | wc -l"),
        section("temps", TEMPS),
    ]);
    parts.concat()
}

fn parse_cpus(text: &str) -> Vec<(u64, u64)> {
    text.lines()
        .filter(|l| l.starts_with("cpu"))
        .map(|line| {
            let values: Vec<u64> = line.split_whitespace().skip(1).map(|v| num(v, 0u64)).collect();
            // user nice system idle iowait irq softirq steal (guest is already in user)
            let total: u64 = values.iter().take(8).sum();
            let idle = values.get(3).copied().unwrap_or(0) + values.get(4).copied().unwrap_or(0);
            (total, idle)
        })
        .collect()
}

fn parse_net(text: &str) -> HashMap<String, (u64, u64)> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let name = name.trim();
        if name.is_empty() || name == "lo" || name.contains('|') {
            continue;
        }
        let fields: Vec<u64> = rest.split_whitespace().map(|v| num(v, 0u64)).collect();
        out.insert(name.to_owned(), (fields.first().copied().unwrap_or(0), fields.get(8).copied().unwrap_or(0)));
    }
    out
}

/// Bytes read and written on whole disks (partitions would count twice).
fn parse_diskstats(text: &str) -> (u64, u64) {
    let mut read = 0;
    let mut written = 0;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let name = fields[2];
        let whole = (name.starts_with("sd") || name.starts_with("vd") || name.starts_with("xvd") || name.starts_with("hd"))
            && !name.chars().last().is_some_and(|c| c.is_ascii_digit())
            || (name.starts_with("nvme") && !name.contains('p'))
            || (name.starts_with("mmcblk") && !name.contains('p'));
        if whole {
            read += num(fields[5], 0u64) * 512;
            written += num(fields[9], 0u64) * 512;
        }
    }
    (read, written)
}

fn parse_mem(text: &str) -> Memory {
    let mut values: HashMap<&str, u64> = HashMap::new();
    for line in text.lines() {
        if let Some((key, rest)) = line.split_once(':') {
            values.insert(key.trim(), num(rest.split_whitespace().next().unwrap_or("0"), 0u64) * 1024);
        }
    }
    let get = |k: &str| values.get(k).copied().unwrap_or(0);
    let total = get("MemTotal");
    let available = values.get("MemAvailable").copied().unwrap_or(get("MemFree") + get("Buffers") + get("Cached"));
    let swap_total = get("SwapTotal");
    Memory {
        total,
        available,
        used: total.saturating_sub(available),
        cached: get("Cached") + get("Buffers"),
        percent: if total > 0 { (total.saturating_sub(available)) as f64 / total as f64 * 100.0 } else { 0.0 },
        swap_total,
        swap_used: swap_total.saturating_sub(get("SwapFree")),
    }
}

const SKIP_FS: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "overlay",
    "squashfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "autofs",
    "hugetlbfs",
    "fusectl",
    "configfs",
    "efivarfs",
    "ramfs",
    "nsfs",
    "binfmt_misc",
    "rpc_pipefs",
];

fn parse_disks(df: &str, mounts: &str) -> Vec<Disk> {
    // /proc/mounts writes spaces in mount points as \040.
    let types: HashMap<String, &str> = mounts
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 3).then(|| (fields[1].replace("\\040", " "), fields[2]))
        })
        .collect();
    let mut seen_devices = std::collections::HashSet::new();
    let mut disks = Vec::new();
    for line in df.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let device = fields[0];
        let mount = fields[5..].join(" ");
        let fs_type = types.get(&mount).copied().unwrap_or("");
        let total = num(fields[1], 0u64) * 1024;
        if total == 0 || SKIP_FS.contains(&fs_type) || device == "none" || mount.starts_with("/snap/") || mount.starts_with("/boot/efi") && total < 1 << 30 {
            continue;
        }
        // A bind mount of the same device shows up more than once.
        if !seen_devices.insert(device.to_owned()) {
            continue;
        }
        let used = num(fields[2], 0u64) * 1024;
        let free = num(fields[3], 0u64) * 1024;
        disks.push(Disk {
            mount,
            device: device.to_owned(),
            fs_type: fs_type.to_owned(),
            total,
            used,
            free,
            percent: if used + free > 0 { used as f64 / (used + free) as f64 * 100.0 } else { 0.0 },
        });
    }
    disks.sort_by(|a, b| (a.mount != "/").cmp(&(b.mount != "/")).then(a.mount.cmp(&b.mount)));
    disks
}

pub fn parse_temps(text: &str) -> Vec<Temperature> {
    let mut out: Vec<Temperature> = Vec::new();
    for line in text.lines() {
        let (label, raw) = line.split_once('|').unwrap_or(("", line));
        let milli: f64 = num(raw, 0.0);
        let celsius = milli / 1000.0;
        if celsius <= 0.0 || celsius > 150.0 {
            continue;
        }
        let label = if label.trim().is_empty() { "sensor".to_owned() } else { label.trim().to_owned() };
        if out.iter().any(|t| t.label == label && (t.celsius - celsius).abs() < 0.05) {
            continue;
        }
        out.push(Temperature { label, celsius: (celsius * 10.0).round() / 10.0 });
    }
    out
}

fn percent_between(a: (u64, u64), b: (u64, u64)) -> f64 {
    let total = b.0.saturating_sub(a.0);
    let idle = b.1.saturating_sub(a.1);
    if total == 0 {
        return 0.0;
    }
    ((1.0 - idle as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
}

/// Builds the overview from script output and the previous sample.
pub fn build(output: &str, previous: Option<&Sample>, elapsed: f64) -> (Overview, Sample) {
    let data = blocks(output);
    let now_cpus = parse_cpus(block(&data, if data.contains_key("stat2") { "stat2" } else { "stat" }));
    let now_net = parse_net(block(&data, if data.contains_key("net2") { "net2" } else { "net" }));
    let now_disk = parse_diskstats(block(&data, if data.contains_key("diskstats2") { "diskstats2" } else { "diskstats" }));

    // The baseline: either the first half of this same run, or the last refresh.
    let (base, seconds) = if data.contains_key("stat2") {
        (Sample { cpus: parse_cpus(block(&data, "stat")), net: parse_net(block(&data, "net")), disk: parse_diskstats(block(&data, "diskstats")), at: None }, 0.4)
    } else {
        (previous.cloned().unwrap_or_default(), elapsed.max(0.05))
    };

    let cpu_percent = match (base.cpus.first(), now_cpus.first()) {
        (Some(a), Some(b)) => percent_between(*a, *b),
        _ => 0.0,
    };
    let per_core: Vec<f64> = now_cpus.iter().skip(1).enumerate().map(|(i, now)| base.cpus.get(i + 1).map(|then| percent_between(*then, *now)).unwrap_or(0.0)).collect();

    let mut interfaces: Vec<NetInterface> = now_net
        .iter()
        .map(|(name, &(rx, tx))| {
            let (prx, ptx) = base.net.get(name).copied().unwrap_or((rx, tx));
            NetInterface {
                name: name.clone(),
                rx_per_second: rx.saturating_sub(prx) as f64 / seconds,
                tx_per_second: tx.saturating_sub(ptx) as f64 / seconds,
                rx_total: rx,
                tx_total: tx,
            }
        })
        .collect();
    interfaces.sort_by_key(|i| std::cmp::Reverse(i.rx_total + i.tx_total));

    let mut uptime = block(&data, "uptime").split_whitespace();
    let mut load = block(&data, "load").split_whitespace().map(|v| num(v, 0.0));
    let cpu_model = block(&data, "cpuinfo").lines().filter_map(|l| l.split_once(':').map(|(_, v)| v.trim().to_owned())).find(|v| !v.is_empty() && !v.chars().all(|c| c.is_ascii_digit())).unwrap_or_default();

    let overview = Overview {
        hostname: block(&data, "hostname").trim().to_owned(),
        uptime_seconds: num::<f64>(uptime.next().unwrap_or("0"), 0.0) as u64,
        load: [load.next().unwrap_or(0.0), load.next().unwrap_or(0.0), load.next().unwrap_or(0.0)],
        cpu_model,
        cores: now_cpus.len().saturating_sub(1).max(1),
        cpu_percent,
        per_core,
        memory: parse_mem(block(&data, "mem")),
        disks: parse_disks(block(&data, "df"), block(&data, "mounts")),
        rx_per_second: interfaces.iter().map(|i| i.rx_per_second).sum(),
        tx_per_second: interfaces.iter().map(|i| i.tx_per_second).sum(),
        interfaces,
        disk_read_per_second: now_disk.0.saturating_sub(base.disk.0) as f64 / seconds,
        disk_write_per_second: now_disk.1.saturating_sub(base.disk.1) as f64 / seconds,
        process_count: num(block(&data, "procs"), 0),
        temperatures: parse_temps(block(&data, "temps")),
    };
    (overview, Sample { cpus: now_cpus, net: now_net, disk: now_disk, at: Some(Instant::now()) })
}

pub async fn read(remote: &dyn Remote, previous: Option<&Sample>) -> AppResult<(Overview, Sample)> {
    // Measure over at least half a second; a very quick refresh would be noisy.
    let usable = previous.and_then(|p| p.at.map(|at| (p, at.elapsed().as_secs_f64()))).filter(|(_, s)| *s >= 0.5);
    let output = run(remote, &script(usable.is_none()), Duration::from_secs(20)).await?;
    Ok(match usable {
        Some((sample, seconds)) => build(&output.stdout, Some(sample), seconds),
        None => build(&output.stdout, None, 0.4),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::MARKER;

    fn output(stat: &str, stat2: &str) -> String {
        format!(
            "{MARKER}hostname\nweb1\n{MARKER}uptime\n3600.5 100.0\n{MARKER}load\n0.50 0.25 0.10 1/200 999\n\
{MARKER}cpuinfo\nmodel name\t: AMD EPYC 7763 64-Core Processor\n\
{MARKER}stat\n{stat}\n{MARKER}net\nInter-|   Receive\n face |bytes\n    lo: 999 0 0 0 0 0 0 0 999 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n\
{MARKER}diskstats\n 8 0 sda 1 0 100 0 1 0 200 0 0 0 0\n 8 1 sda1 1 0 100 0 1 0 200 0 0 0 0\n\
{MARKER}stat2\n{stat2}\n{MARKER}net2\n  eth0: 5000 10 0 0 0 0 0 0 3000 20 0 0 0 0 0 0\n\
{MARKER}diskstats2\n 8 0 sda 1 0 1100 0 1 0 400 0 0 0 0\n\
{MARKER}mem\nMemTotal:       2000000 kB\nMemFree:  100000 kB\nMemAvailable:   500000 kB\nBuffers: 1000 kB\nCached: 300000 kB\nSwapTotal: 1000 kB\nSwapFree: 250 kB\n\
{MARKER}df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 600 400 60% /\ntmpfs 100 0 100 0% /run\n/dev/sda1 1000 600 400 60% /var/lib/docker/bind\n/dev/sdb1 2000 500 1500 25% /mnt/data disk\n\
{MARKER}mounts\n/dev/sda1 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sdb1 /mnt/data\\040disk xfs rw 0 0\n\
{MARKER}procs\n123\n{MARKER}temps\ncpu-thermal|54321\nx|0\nbad|999999\n"
        )
    }

    #[test]
    fn computes_rates_from_two_samples_in_one_run() {
        let text = output("cpu 100 0 100 800 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0", "cpu 150 0 150 900 0 0 0 0\ncpu0 100 0 100 400 0 0 0 0");
        let (o, sample) = build(&text, None, 0.4);
        assert_eq!(o.hostname, "web1");
        assert_eq!(o.uptime_seconds, 3600);
        assert!((o.cpu_percent - 50.0).abs() < 0.01, "{}", o.cpu_percent);
        assert_eq!(o.per_core, vec![100.0]);
        assert_eq!(o.cores, 1);
        assert_eq!(o.cpu_model, "AMD EPYC 7763 64-Core Processor");
        assert!((o.rx_per_second - 10000.0).abs() < 0.1, "only eth0 counts, lo is skipped");
        assert!((o.tx_per_second - 2500.0).abs() < 0.1);
        assert!((o.disk_read_per_second - 1000.0 * 512.0 / 0.4).abs() < 1.0, "partitions are not counted twice");
        assert_eq!(o.memory.total, 2_048_000_000);
        assert_eq!(o.memory.used, 2_048_000_000 - 512_000_000);
        assert_eq!(o.memory.swap_used, 750 * 1024);
        assert_eq!(o.disks.len(), 2, "tmpfs and the duplicate bind mount are skipped");
        assert_eq!(o.disks[0].mount, "/");
        assert_eq!(o.disks[1].mount, "/mnt/data disk");
        assert_eq!(o.process_count, 123);
        assert_eq!(o.temperatures.len(), 1);
        assert_eq!(o.temperatures[0].celsius, 54.3);
        assert_eq!(sample.cpus.len(), 2);
    }

    #[test]
    fn uses_the_previous_sample_when_there_is_one() {
        let first = output("cpu 100 0 100 800 0 0 0 0", "cpu 100 0 100 800 0 0 0 0");
        let (_, sample) = build(&first, None, 0.4);
        let second = format!("{MARKER}stat\ncpu 200 0 100 900 0 0 0 0\n{MARKER}net\n  eth0: 9000 0 0 0 0 0 0 0 3000 0\n");
        let (o, _) = build(&second, Some(&sample), 2.0);
        assert!((o.cpu_percent - 50.0).abs() < 0.01);
        assert!((o.rx_per_second - 2000.0).abs() < 0.1);
    }

    #[test]
    fn busybox_cpuinfo_and_empty_values_do_not_crash() {
        let (o, _) = build("", None, 0.4);
        assert_eq!(o.cpu_percent, 0.0);
        assert!(o.disks.is_empty());
        let pi = format!("{MARKER}cpuinfo\nHardware\t: BCM2835\nModel\t: Raspberry Pi 4 Model B Rev 1.4\n");
        assert_eq!(build(&pi, None, 0.4).0.cpu_model, "BCM2835");
        let numbered = format!("{MARKER}cpuinfo\nprocessor\t: 0\nmodel name\t: QEMU Virtual CPU\n");
        assert_eq!(build(&numbered, None, 0.4).0.cpu_model, "QEMU Virtual CPU");
    }
}
