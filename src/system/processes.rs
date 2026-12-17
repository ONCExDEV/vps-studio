//! The process list, read from /proc directly. `ps` differs between GNU and
//! BusyBox, and its %CPU is an average over the whole lifetime of a process;
//! comparing /proc samples gives the current usage, like `top` does.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;

use super::{block, blocks, check, num, run, run_elevated, section, Privilege, PrivilegeKind, Remote};
use crate::error::{AppError, AppResult};

#[derive(Clone, Debug, Default)]
pub struct Sample {
    ticks: HashMap<u32, u64>,
    at: Option<Instant>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub state: String,
    pub cpu: f64,
    pub memory: u64,
    pub memory_percent: f64,
    pub threads: u32,
    pub nice: i32,
    pub age_seconds: u64,
    pub name: String,
    pub command: String,
}

const SCRIPT_PARTS: [(&str, &str); 7] = [
    ("stat", "cat /proc/[0-9]*/stat 2>/dev/null"),
    ("uid", "grep -H '^Uid:' /proc/[0-9]*/status 2>/dev/null"),
    ("cmd", "grep -a -H '' /proc/[0-9]*/cmdline 2>/dev/null || grep -H '' /proc/[0-9]*/cmdline 2>/dev/null"),
    ("passwd", "cat /etc/passwd 2>/dev/null"),
    ("uptime", "cat /proc/uptime"),
    ("mem", "grep -E '^MemTotal:' /proc/meminfo"),
    ("hz", "getconf CLK_TCK 2>/dev/null || echo 100; getconf PAGESIZE 2>/dev/null || echo 4096"),
];

fn script() -> String {
    SCRIPT_PARTS.iter().map(|(name, cmd)| section(name, cmd)).collect()
}

struct StatLine {
    pid: u32,
    name: String,
    state: String,
    ppid: u32,
    ticks: u64,
    nice: i32,
    threads: u32,
    start: u64,
    rss_pages: u64,
}

/// `pid (comm) state ppid ...`; the name may contain spaces and parentheses.
fn parse_stat(line: &str) -> Option<StatLine> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    let pid = line[..open].trim().parse().ok()?;
    let name = line[open + 1..close].to_owned();
    let rest: Vec<&str> = line[close + 1..].split_whitespace().collect();
    // rest[0] is field 3 (state); field N is rest[N - 3].
    let field = |n: usize| rest.get(n - 3).copied().unwrap_or("0");
    Some(StatLine {
        pid,
        name,
        state: field(3).to_owned(),
        ppid: num(field(4), 0),
        ticks: num::<u64>(field(14), 0) + num::<u64>(field(15), 0),
        nice: num(field(19), 0),
        threads: num(field(20), 1),
        start: num(field(22), 0),
        rss_pages: num(field(24), 0),
    })
}

fn pid_from_path(path: &str) -> Option<u32> {
    path.strip_prefix("/proc/")?.split('/').next()?.parse().ok()
}

pub fn build(output: &str, previous: Option<&Sample>, elapsed: f64) -> (Vec<Process>, Sample) {
    let data = blocks(output);
    let mut hz_page = block(&data, "hz").lines();
    let hz: f64 = num::<f64>(hz_page.next().unwrap_or("100"), 100.0).max(1.0);
    let page: u64 = num(hz_page.next().unwrap_or("4096"), 4096);
    let uptime: f64 = num(block(&data, "uptime").split_whitespace().next().unwrap_or("0"), 0.0);
    let mem_total: u64 = num::<u64>(block(&data, "mem").split_whitespace().nth(1).unwrap_or("0"), 0) * 1024;

    let users: HashMap<u32, String> = block(&data, "passwd")
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            Some((fields.get(2)?.parse().ok()?, fields.first()?.to_string()))
        })
        .collect();
    let uids: HashMap<u32, u32> = block(&data, "uid")
        .lines()
        .filter_map(|line| {
            let (path, rest) = line.split_once(':')?;
            let uid = rest.trim_start_matches("Uid:").split_whitespace().next()?.parse().ok()?;
            Some((pid_from_path(path)?, uid))
        })
        .collect();
    let commands: HashMap<u32, String> = block(&data, "cmd")
        .lines()
        .filter_map(|line| {
            let (path, rest) = line.split_once(':')?;
            let text = rest.replace('\0', " ").trim().to_owned();
            Some((pid_from_path(path)?, text))
        })
        .collect();

    let mut ticks = HashMap::new();
    let mut list = Vec::new();
    for line in block(&data, "stat").lines() {
        let Some(stat) = parse_stat(line) else { continue };
        ticks.insert(stat.pid, stat.ticks);
        let cpu = match previous.and_then(|p| p.ticks.get(&stat.pid)) {
            Some(before) if elapsed > 0.0 => stat.ticks.saturating_sub(*before) as f64 / hz / elapsed * 100.0,
            // No earlier sample: the average since the process started.
            _ => {
                let alive = uptime - stat.start as f64 / hz;
                if alive > 1.0 {
                    stat.ticks as f64 / hz / alive * 100.0
                } else {
                    0.0
                }
            }
        };
        let memory = stat.rss_pages * page;
        let uid = uids.get(&stat.pid).copied();
        list.push(Process {
            pid: stat.pid,
            ppid: stat.ppid,
            user: uid.map(|u| users.get(&u).cloned().unwrap_or_else(|| u.to_string())).unwrap_or_else(|| "?".into()),
            state: stat.state,
            cpu: (cpu * 10.0).round() / 10.0,
            memory,
            memory_percent: if mem_total > 0 { memory as f64 / mem_total as f64 * 100.0 } else { 0.0 },
            threads: stat.threads,
            nice: stat.nice,
            age_seconds: (uptime - stat.start as f64 / hz).max(0.0) as u64,
            command: commands.get(&stat.pid).filter(|c| !c.is_empty()).cloned().unwrap_or_else(|| format!("[{}]", stat.name)),
            name: stat.name,
        });
    }
    list.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.memory.cmp(&a.memory)));
    (list, Sample { ticks, at: Some(Instant::now()) })
}

pub async fn read(remote: &dyn Remote, previous: Option<&Sample>) -> AppResult<(Vec<Process>, Sample)> {
    let output = run(remote, &script(), Duration::from_secs(20)).await?;
    let elapsed = previous.and_then(|p| p.at).map(|at| at.elapsed().as_secs_f64()).unwrap_or(0.0);
    Ok(build(&output.stdout, previous, elapsed))
}

pub const SIGNALS: &[&str] = &["TERM", "KILL", "HUP", "INT", "STOP", "CONT", "USR1", "USR2"];

/// Sends a signal. Tries as the user first; only escalates when that was refused.
pub async fn signal(remote: &dyn Remote, privilege: &Privilege, pid: u32, signal: &str) -> AppResult<()> {
    if pid <= 1 {
        return Err(AppError::msg("That process cannot be signalled"));
    }
    if !SIGNALS.contains(&signal) {
        return Err(AppError::msg("Unknown signal"));
    }
    let script = format!("kill -{signal} {pid}");
    let plain = run(remote, &script, Duration::from_secs(15)).await?;
    if plain.ok() {
        return Ok(());
    }
    let lower = plain.stderr.to_lowercase();
    if lower.contains("no such process") {
        return Err(AppError::NotFound("The process has already ended".into()));
    }
    escalate(remote, privilege, &script, "Sending the signal").await
}

/// Retries a refused command with root rights, or explains how to get them.
async fn escalate(remote: &dyn Remote, privilege: &Privilege, script: &str, what: &str) -> AppResult<()> {
    if privilege.available() {
        let output = run_elevated(remote, privilege, script, Duration::from_secs(15)).await?;
        return check(output, what).map(|_| ());
    }
    Err(AppError::PermissionDenied(match privilege.kind {
        PrivilegeKind::SudoPassword => "This process belongs to another user. Unlock admin access to change it.".into(),
        _ => "This process belongs to another user, and this account cannot use sudo.".into(),
    }))
}

pub async fn renice(remote: &dyn Remote, privilege: &Privilege, pid: u32, nice: i32) -> AppResult<()> {
    if !(-20..=19).contains(&nice) || pid == 0 {
        return Err(AppError::msg("Priority must be between -20 and 19"));
    }
    let script = format!("renice -n {nice} -p {pid} >/dev/null");
    let plain = run(remote, &script, Duration::from_secs(15)).await?;
    if plain.ok() {
        return Ok(());
    }
    escalate(remote, privilege, &script, "Changing the priority").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::fake::FakeRemote;
    use crate::system::MARKER;

    fn fixture(ticks_nginx: u64) -> String {
        format!(
            "{MARKER}stat\n1 (systemd) S 0 1 1 0 -1 4194560 0 0 0 0 100 50 0 0 20 0 1 0 10 0 300 0\n\
1234 (my (weird) app) R 1 1234 1234 0 -1 0 0 0 0 0 {ticks_nginx} 0 0 0 0 5 4 0 1000 0 2560 0\n\
77 (kworker/0:1) I 2 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 50 0 0 0\n\
{MARKER}uid\n/proc/1/status:Uid:\t0\t0\t0\t0\n/proc/1234/status:Uid:\t33\t33\t33\t33\n\
{MARKER}cmd\n/proc/1/cmdline:/sbin/init\0splash\0\n/proc/1234/cmdline:nginx: worker process\0\n\
{MARKER}passwd\nroot:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n\
{MARKER}uptime\n1000.00 500.00\n{MARKER}mem\nMemTotal:  1000000 kB\n{MARKER}hz\n100\n4096\n"
        )
    }

    #[test]
    fn parses_proc_including_odd_names() {
        let (list, sample) = build(&fixture(500), None, 0.0);
        assert_eq!(list.len(), 3);
        let app = list.iter().find(|p| p.pid == 1234).unwrap();
        assert_eq!(app.name, "my (weird) app");
        assert_eq!(app.user, "www-data");
        assert_eq!(app.command, "nginx: worker process");
        assert_eq!(app.threads, 4);
        assert_eq!(app.nice, 5);
        assert_eq!(app.memory, 2560 * 4096);
        assert_eq!(app.age_seconds, 990);
        assert!((app.cpu - 500.0 / 100.0 / 990.0 * 100.0).abs() < 0.11);
        let kernel = list.iter().find(|p| p.pid == 77).unwrap();
        assert_eq!(kernel.command, "[kworker/0:1]");
        assert_eq!(kernel.user, "?");
        assert_eq!(list.iter().find(|p| p.pid == 1).unwrap().command, "/sbin/init splash");
        assert_eq!(sample.ticks[&1234], 500);
    }

    #[test]
    fn current_cpu_comes_from_the_difference() {
        let (_, first) = build(&fixture(500), None, 0.0);
        let (list, _) = build(&fixture(700), Some(&first), 2.0);
        assert_eq!(list[0].pid, 1234, "busiest first");
        assert_eq!(list[0].cpu, 100.0, "200 ticks at 100 Hz over 2 s is one full core");
    }

    #[tokio::test]
    async fn signals_are_validated_and_escalate_only_when_refused() {
        let privilege = Privilege { kind: PrivilegeKind::SudoNoPassword, password: None };
        let remote = FakeRemote::new().answer("kill -TERM 5", "");
        signal(&remote, &privilege, 5, "TERM").await.unwrap();
        assert_eq!(remote.calls.lock().unwrap().len(), 1, "no sudo needed");
        assert!(signal(&remote, &privilege, 1, "TERM").await.is_err());
        assert!(signal(&remote, &privilege, 5, "TERM; rm -rf /").await.is_err());
        assert!(renice(&remote, &privilege, 5, 40).await.is_err());
    }
}
