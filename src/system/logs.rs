//! Logs from wherever the server keeps them: the systemd journal (as JSON, so
//! the real priority is known), plain files in /var/log, or BusyBox `logread`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::profile::SystemProfile;
use super::{block, blocks, run, run_best, section, Privilege, Remote};
use crate::error::{AppError, AppResult};
use crate::ssh::shell_quote;

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LogSource {
    /// "journal", "logread" or "file"
    pub kind: String,
    /// Unit name (journal) or path (file).
    pub id: String,
    pub label: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    /// Milliseconds since the epoch when known.
    pub timestamp: Option<u64>,
    /// The time as the server wrote it, when it could not be parsed.
    pub time_text: String,
    pub source: String,
    pub pid: Option<u32>,
    /// syslog priority: 0 emergency ... 3 error, 4 warning, 6 info, 7 debug
    pub priority: u8,
    pub message: String,
    /// The message in plain words, for lines that are hard to read as they are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct LogQuery {
    pub kind: String,
    pub id: String,
    pub lines: u32,
    /// Only entries at this priority or more severe (journal only).
    pub max_priority: Option<u8>,
    /// "15m", "1h", "6h", "24h", "7d" or empty.
    pub since: String,
    pub boot: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LogResult {
    pub entries: Vec<LogEntry>,
    /// Shown when the result is incomplete, e.g. no permission for the journal.
    pub notice: Option<String>,
}

fn valid_unit(unit: &str) -> bool {
    super::services::valid_name(unit)
}

fn valid_path(path: &str) -> bool {
    path.starts_with("/var/log/") && !path.contains("..") && !path.contains('\n')
}

/// Sources for the picker: the journal (with units), logread, and log files.
pub async fn sources(remote: &dyn Remote, privilege: &Privilege, profile: &SystemProfile) -> AppResult<Vec<LogSource>> {
    let script = [
        section(
            "files",
            "find /var/log -maxdepth 2 -type f \\( -name '*.log' -o -name syslog -o -name messages -o -name secure -o -name kern -o -name daemon -o -name auth \\) 2>/dev/null | head -150",
        ),
        if profile.has_journal {
            section("units", "systemctl list-units --type=service --all --no-pager --no-legend --plain 2>/dev/null | awk '{print $1}'")
        } else {
            String::new()
        },
    ]
    .concat();
    let (output, _) = run_best(remote, privilege, &script, Duration::from_secs(30)).await?;
    let data = blocks(&output.stdout);
    let mut out = Vec::new();
    if profile.has_journal {
        out.push(LogSource { kind: "journal".into(), id: String::new(), label: "System journal (everything)".into() });
        for unit in block(&data, "units").lines().map(str::trim).filter(|u| u.ends_with(".service")) {
            let name = unit.trim_end_matches(".service");
            out.push(LogSource { kind: "journal".into(), id: name.into(), label: name.into() });
        }
    }
    if profile.has("logread") && !profile.has_journal {
        out.push(LogSource { kind: "logread".into(), id: String::new(), label: "System log (logread)".into() });
    }
    let mut files: Vec<&str> = block(&data, "files").lines().map(str::trim).filter(|f| valid_path(f)).collect();
    files.sort();
    for file in files {
        out.push(LogSource { kind: "file".into(), id: file.into(), label: file.trim_start_matches("/var/log/").into() });
    }
    Ok(out)
}

fn since_flag(since: &str) -> Option<&'static str> {
    Some(match since {
        "15m" => "--since '-15min'",
        "1h" => "--since '-1h'",
        "6h" => "--since '-6h'",
        "24h" => "--since '-24h'",
        "7d" => "--since '-7d'",
        _ => return None,
    })
}

fn command(query: &LogQuery, follow: bool) -> AppResult<String> {
    let lines = query.lines.clamp(10, 5000);
    match query.kind.as_str() {
        "journal" => {
            let mut parts = vec!["journalctl --no-pager -o json".to_owned()];
            let severe_only = query.max_priority.is_some_and(|p| p <= 4) && !follow;
            if follow {
                parts.push("-f -n 0".into());
            } else if severe_only {
                // Newest first, so reading can stop as soon as there is enough.
                parts.push("-r".into());
            } else {
                parts.push(format!("-n {lines}"));
            }
            if !query.id.is_empty() {
                if !valid_unit(&query.id) {
                    return Err(AppError::msg("That is not a valid unit name"));
                }
                parts.push(format!("-u {}", shell_quote(&query.id)));
            }
            if let Some(p) = query.max_priority.filter(|p| *p <= 7) {
                parts.push(format!("-p 0..{p}"));
            }
            if !follow {
                if let Some(flag) = since_flag(&query.since) {
                    parts.push(flag.into());
                }
            }
            if query.boot {
                parts.push("-b".into());
            }
            let command = parts.join(" ") + " 2>&1";
            // Lines about stopped packets would push out every real warning.
            Ok(if severe_only { format!("{command} | grep -vF '[UFW ' | head -n {lines}") } else { command })
        }
        "logread" => Ok(if follow { "logread -f 2>&1".into() } else { format!("logread 2>&1 | tail -n {lines}") }),
        "file" => {
            if !valid_path(&query.id) {
                return Err(AppError::msg("Only files under /var/log can be shown"));
            }
            Ok(if follow { format!("tail -n 0 -F {} 2>&1", shell_quote(&query.id)) } else { format!("tail -n {lines} {} 2>&1", shell_quote(&query.id)) })
        }
        _ => Err(AppError::msg("Unknown log source")),
    }
}

pub fn follow_command(query: &LogQuery) -> AppResult<String> {
    command(query, true)
}

pub async fn read(remote: &dyn Remote, privilege: &Privilege, query: &LogQuery) -> AppResult<LogResult> {
    let script = command(query, false)?;
    let (output, elevated) = run_best(remote, privilege, &script, Duration::from_secs(60)).await?;
    let mut entries = Vec::new();
    let mut notice = None;
    for line in output.stdout.lines() {
        if line.contains("insufficient permissions") || line.starts_with("Hint: You are currently not seeing messages") {
            notice = Some(if elevated {
                "Some messages could not be read.".into()
            } else {
                "You only see part of the log. Unlock admin access, or add this user to the systemd-journal or adm group, to see everything.".into()
            });
            continue;
        }
        if line.starts_with("Users in groups") || line.starts_with("Pass -q to") || line.starts_with("-- No entries --") {
            continue;
        }
        if line.contains("Permission denied") && query.kind == "file" {
            notice = Some("This file can only be read with administrator rights. Unlock admin access to see it.".into());
            continue;
        }
        if let Some(entry) = parse_line(&query.kind, line) {
            entries.push(entry);
        }
    }
    if query.kind == "journal" {
        // "Warnings and worse" is read newest first.
        if query.max_priority.is_some_and(|p| p <= 4) {
            entries.reverse();
        }
        if let Some(max) = query.max_priority {
            entries.retain(|e| e.priority <= max);
        }
    }
    Ok(LogResult { entries, notice })
}

pub fn parse_line(kind: &str, line: &str) -> Option<LogEntry> {
    if line.trim().is_empty() {
        return None;
    }
    let mut entry = match kind {
        "journal" => parse_journal(line)?,
        "logread" => parse_syslog(line, true),
        _ => parse_syslog(line, false),
    };
    if let Some((summary, priority)) = firewall_line(&entry.message) {
        entry.summary = Some(summary);
        entry.priority = priority;
    } else if entry.message.contains("a password is required ;") && entry.message.trim_end().ends_with("COMMAND=/usr/bin/true") {
        // This app does that itself on every connection, to know whether admin
        // tasks need a password. Not a failed login.
        entry.summary = Some("A program such as VPS Studio checked whether sudo needs a password (normal, harmless)".into());
        entry.priority = 6;
    } else {
        entry.summary = known_message(&entry.message).map(|meaning| format!("{meaning}: {}", entry.message));
    }
    Some(entry)
}

/// Linux logs every packet the firewall stops as a kernel "warning", though it
/// only means the firewall works. Says what happened and gives it a fitting
/// priority: 6 for the chatter of a home or office network, 5 for the rest.
fn firewall_line(message: &str) -> Option<(String, u8)> {
    let start = if message.starts_with("IN=") { 0 } else { message.find(" IN=").map(|i| i + 1).or_else(|| message.find(":IN=").map(|i| i + 1))? };
    let (prefix, packet) = message.split_at(start);
    let field = |key: &str| packet.split_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('=')).filter(|v| !v.is_empty());
    let (from, to) = (field("SRC")?, field("DST")?);
    let protocol = match field("PROTO")? {
        "2" => "IGMP",
        "ICMPv6" | "58" => "ICMP",
        other => other,
    };
    let prefix = prefix.to_uppercase();
    let has = |words: &[&str]| words.iter().any(|w| prefix.contains(w));
    let action = if has(&["BLOCK", "DROP", "REJECT", "DENY", "DENIED"]) {
        "blocked"
    } else if has(&["ALLOW", "ACCEPT"]) {
        "allowed"
    } else {
        "logged"
    };
    let port = field("DPT").map(|p| format!(" port {p}")).unwrap_or_default();
    let (from, to) = (short_address(from), short_address(to));
    let to_everyone = to == "255.255.255.255"
        || to.starts_with("ff0")
        || field("MAC").is_some_and(|m| m.starts_with("ff:ff:ff:ff:ff:ff"))
        || to.split('.').next().and_then(|n| n.parse::<u8>().ok()).is_some_and(|n| (224..=239).contains(&n));
    if to_everyone {
        return Some((format!("Firewall: {action} {protocol}{port} from {from} to every device on the network (normal, harmless)"), 6));
    }
    let text = match (field("IN"), field("OUT")) {
        (None, Some(_)) => format!("Firewall: {action} outgoing {protocol} to {to}{port}"),
        (Some(_), Some(_)) => format!("Firewall: {action} {protocol} from {from} through this server to {to}{port}"),
        _ => format!("Firewall: {action} {protocol} from {from} to this server{}", if port.is_empty() { String::new() } else { format!(",{port}") }),
    };
    Some((text, 5))
}

/// "fe80:0000:0000:0000:0a00:27ff:fe4e:66a1" as "fe80::a00:27ff:fe4e:66a1".
fn short_address(address: &str) -> String {
    address.parse::<std::net::IpAddr>().map(|a| a.to_string()).unwrap_or_else(|_| address.to_owned())
}

/// Kernel messages that sound worse than they are, or that hide a real hint.
fn known_message(message: &str) -> Option<&'static str> {
    const KNOWN: &[(&str, &str)] = &[
        ("ACPI BIOS Error", "Mistake in the computer's firmware, usually harmless"),
        ("ACPI Error", "Mistake in the computer's firmware, usually harmless"),
        ("taints kernel", "A driver from outside Linux itself is in use, not a fault"),
        ("Volume was not properly unmounted", "Not shut down cleanly, let fsck check this disk once"),
        ("corrupted or uncleanly shut down", "Not shut down cleanly, the log continues in a new file"),
        ("Out of memory: Killed process", "The memory was full, so Linux stopped a program"),
    ];
    KNOWN.iter().find(|(text, _)| message.contains(text)).map(|(_, meaning)| *meaning)
}

fn json_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        // Binary or non-UTF-8 messages come as an array of bytes.
        serde_json::Value::Array(bytes) => String::from_utf8_lossy(&bytes.iter().filter_map(|b| b.as_u64().map(|n| n as u8)).collect::<Vec<u8>>()).into_owned(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn parse_journal(line: &str) -> Option<LogEntry> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let field = |k: &str| value.get(k).map(json_text).unwrap_or_default();
    let micros: u64 = field("__REALTIME_TIMESTAMP").parse().unwrap_or(0);
    let source = [field("SYSLOG_IDENTIFIER"), field("_COMM"), field("_SYSTEMD_UNIT")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
    Some(LogEntry {
        timestamp: (micros > 0).then_some(micros / 1000),
        time_text: String::new(),
        source,
        pid: field("_PID").parse().ok().or_else(|| field("SYSLOG_PID").parse().ok()),
        priority: field("PRIORITY").parse().unwrap_or(6),
        message: field("MESSAGE"),
        summary: None,
    })
}

/// Guesses severity from words, for logs that do not record it.
pub fn guess_priority(message: &str) -> u8 {
    let lower = message.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| lower.split(|c: char| !c.is_ascii_alphanumeric()).any(|token| token == *w));
    if has(&["emerg", "panic", "fatal", "critical", "crit"]) {
        2
    } else if has(&["error", "err", "failed", "failure", "denied", "refused", "exception", "traceback"]) {
        3
    } else if has(&["warn", "warning", "deprecated", "timeout", "retrying", "invalid"]) {
        4
    } else if has(&["notice"]) {
        5
    } else if has(&["debug"]) {
        7
    } else {
        6
    }
}

fn level_from_name(level: &str) -> Option<u8> {
    Some(match level {
        "emerg" | "panic" => 0,
        "alert" => 1,
        "crit" => 2,
        "err" | "error" => 3,
        "warn" | "warning" => 4,
        "notice" => 5,
        "info" => 6,
        "debug" => 7,
        _ => return None,
    })
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Classic `Mon DD HH:MM:SS host prog[pid]: message` and the ISO 8601 variant
/// rsyslog uses on newer systems. Anything else is kept as a plain message.
fn parse_syslog(line: &str, has_level: bool) -> LogEntry {
    let words: Vec<&str> = line.split_whitespace().collect();
    let mut rest_index;
    let time_text;
    if words.len() >= 4 && MONTHS.contains(&words[0]) && words[2].contains(':') {
        time_text = format!("{} {} {}", words[0], words[1], words[2]);
        rest_index = 3;
    } else if words.first().is_some_and(|w| w.len() >= 19 && w.as_bytes()[4] == b'-' && w.as_bytes()[10] == b'T') {
        time_text = words[0].to_owned();
        rest_index = 1;
    } else {
        return LogEntry { timestamp: None, time_text: String::new(), source: String::new(), pid: None, priority: guess_priority(line), message: line.to_owned(), summary: None };
    }
    // Host name.
    rest_index += 1;
    let mut priority = None;
    if has_level {
        if let Some(level) = words.get(rest_index).and_then(|w| w.split_once('.')).and_then(|(_, l)| level_from_name(l)) {
            priority = Some(level);
            rest_index += 1;
        }
    }
    let remainder = words.get(rest_index..).map(|w| w.join(" ")).unwrap_or_default();
    let (tag, message) = match remainder.split_once(": ") {
        Some((tag, message)) if !tag.contains(' ') => (tag.to_owned(), message.to_owned()),
        _ => (String::new(), remainder.clone()),
    };
    let (source, pid) = match tag.split_once('[') {
        Some((name, pid)) => (name.to_owned(), pid.trim_end_matches(']').parse().ok()),
        None => (tag, None),
    };
    LogEntry { timestamp: iso_to_ms(&time_text), priority: priority.unwrap_or_else(|| guess_priority(&message)), time_text, source, pid, message, summary: None }
}

/// "2026-10-22T10:00:01.123456+02:00" to epoch milliseconds.
fn iso_to_ms(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| text.get(r)?.parse::<i64>().ok();
    let (year, month, day, hour, minute, second) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    let mut rest = &text[19..];
    let mut millis = 0i64;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits: String = fraction.chars().take_while(|c| c.is_ascii_digit()).collect();
        millis = format!("{digits:0<3}")[..3].parse().unwrap_or(0);
        rest = &fraction[digits.len()..];
    }
    let offset_minutes = if rest.starts_with('Z') || rest.is_empty() {
        0
    } else {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let digits: String = rest[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        let h: i64 = digits.get(0..2)?.parse().ok()?;
        let m: i64 = digits.get(2..4).and_then(|m| m.parse().ok()).unwrap_or(0);
        sign * (h * 60 + m)
    };
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset_minutes * 60;
    u64::try_from(seconds * 1000 + millis).ok()
}

/// Lines from `run` that tell us the journal is missing.
pub async fn journal_works(remote: &dyn Remote) -> bool {
    run(remote, "journalctl -n 1 --no-pager >/dev/null 2>&1 && echo ok", Duration::from_secs(10)).await.map(|o| o.stdout.contains("ok")).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_json_has_real_priority() {
        let line = r#"{"__REALTIME_TIMESTAMP":"1761120000123456","PRIORITY":"3","SYSLOG_IDENTIFIER":"nginx","_PID":"812","MESSAGE":"bind() failed"}"#;
        let entry = parse_line("journal", line).unwrap();
        assert_eq!(entry.timestamp, Some(1_761_120_000_123));
        assert_eq!(entry.priority, 3);
        assert_eq!(entry.source, "nginx");
        assert_eq!(entry.pid, Some(812));
        let binary = r#"{"PRIORITY":"6","_COMM":"app","MESSAGE":[104,105]}"#;
        assert_eq!(parse_line("journal", binary).unwrap().message, "hi");
        assert!(parse_line("journal", "not json").is_none());
    }

    #[test]
    fn classic_syslog_lines() {
        let entry = parse_line("file", "Oct 22 10:15:01 web1 CRON[1234]: (root) CMD (run-parts /etc/cron.hourly)").unwrap();
        assert_eq!(entry.time_text, "Oct 22 10:15:01");
        assert_eq!(entry.source, "CRON");
        assert_eq!(entry.pid, Some(1234));
        assert_eq!(entry.message, "(root) CMD (run-parts /etc/cron.hourly)");
        assert_eq!(entry.priority, 6);
        let failed = parse_line("file", "Oct  2 10:15:01 web1 sshd[99]: Failed password for root from 1.2.3.4").unwrap();
        assert_eq!(failed.priority, 3);
        assert_eq!(failed.time_text, "Oct 2 10:15:01");
    }

    #[test]
    fn iso_syslog_and_logread() {
        let entry = parse_line("file", "2026-10-22T10:00:01.500000+02:00 web1 kernel: [UFW BLOCK] IN=eth0").unwrap();
        assert_eq!(entry.timestamp, Some(1_792_656_001_500), "08:00:01.5 UTC");
        assert_eq!(entry.source, "kernel");
        let busybox = parse_line("logread", "Oct 22 10:00:01 alpine authpriv.warn sshd[5]: Invalid user bob").unwrap();
        assert_eq!(busybox.priority, 4);
        assert_eq!(busybox.source, "sshd");
        let plain = parse_line("file", "127.0.0.1 - - [22/Oct/2026] \"GET / HTTP/1.1\" 200").unwrap();
        assert_eq!(plain.source, "");
        assert!(plain.message.starts_with("127.0.0.1"));
    }

    #[test]
    fn commands_are_built_safely() {
        let q = |kind: &str, id: &str| LogQuery { kind: kind.into(), id: id.into(), lines: 100, ..Default::default() };
        assert_eq!(command(&q("journal", "nginx"), false).unwrap(), "journalctl --no-pager -o json -n 100 -u 'nginx' 2>&1");
        assert!(command(&q("journal", "x; reboot"), false).is_err());
        assert!(command(&q("file", "/etc/shadow"), false).is_err());
        assert!(command(&q("file", "/var/log/../../etc/shadow"), false).is_err());
        assert_eq!(command(&q("file", "/var/log/syslog"), true).unwrap(), "tail -n 0 -F '/var/log/syslog' 2>&1");
        let mut filtered = q("journal", "");
        filtered.max_priority = Some(4);
        filtered.since = "1h".into();
        assert_eq!(command(&filtered, false).unwrap(), "journalctl --no-pager -o json -r -p 0..4 --since '-1h' 2>&1 | grep -vF '[UFW ' | head -n 100");
    }

    #[test]
    fn firewall_lines_are_readable_and_not_warnings() {
        let read = |message: &str| {
            let line = serde_json::json!({"PRIORITY": "4", "SYSLOG_IDENTIFIER": "kernel", "MESSAGE": message}).to_string();
            let entry = parse_line("journal", &line).unwrap();
            assert_eq!(entry.message, message, "the original stays available");
            (entry.summary.unwrap_or_default(), entry.priority)
        };
        let (text, priority) = read("[UFW BLOCK] IN=eth0 OUT= MAC=01:00:5e:00:00:01:aa:bb:cc:dd:ee:ff:08:00 SRC=192.0.2.1 DST=224.0.0.1 LEN=36 TOS=0x00 TTL=1 ID=0 DF PROTO=2 ");
        assert_eq!(text, "Firewall: blocked IGMP from 192.0.2.1 to every device on the network (normal, harmless)");
        assert_eq!(priority, 6);
        let (text, priority) = read("[ 12.345678] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=203.0.113.9 DST=192.0.2.5 LEN=40 PROTO=TCP SPT=4321 DPT=23 WINDOW=1024 SYN URGP=0");
        assert_eq!(text, "Firewall: blocked TCP from 203.0.113.9 to this server, port 23");
        assert_eq!(priority, 5);
        assert_eq!(read("filter_IN_public_REJECT: IN= OUT=eth0 SRC=192.0.2.5 DST=203.0.113.9 PROTO=UDP DPT=53").0, "Firewall: blocked outgoing UDP to 203.0.113.9 port 53");
        assert_eq!(read("[UFW BLOCK] IN=eth0 OUT= SRC=fe80:0000:0000:0000:0a00:27ff:fe4e:66a1 DST=ff02:0000:0000:0000:0000:0000:0000:0001 PROTO=ICMPv6").1, 6);
        assert_eq!(read("usb 1-1: device IN=broken").1, 4, "only real packet lines change");
    }

    #[test]
    fn known_kernel_messages_get_a_meaning() {
        let entry = parse_line("journal", r#"{"PRIORITY":"3","MESSAGE":"ACPI BIOS Error (bug): Could not resolve symbol"}"#).unwrap();
        assert_eq!(entry.priority, 3, "still an error, but explained");
        assert!(entry.summary.unwrap().starts_with("Mistake in the computer's firmware"));
        let own = parse_line("journal", r#"{"PRIORITY":"1","MESSAGE":"    me : a password is required ; PWD=/home/me ; USER=root ; COMMAND=/usr/bin/true"}"#).unwrap();
        assert_eq!(own.priority, 6);
        let other = parse_line("journal", r#"{"PRIORITY":"1","MESSAGE":"    me : a password is required ; PWD=/home/me ; USER=root ; COMMAND=/usr/bin/id"}"#).unwrap();
        assert_eq!(other.priority, 1, "any other sudo attempt stays visible");
    }

    #[tokio::test]
    async fn warnings_come_back_oldest_first() {
        use crate::system::fake::FakeRemote;
        let lines = r#"{"PRIORITY":"4","MESSAGE":"new"}
{"PRIORITY":"3","MESSAGE":"old"}"#;
        let query = LogQuery { kind: "journal".into(), lines: 100, max_priority: Some(4), ..Default::default() };
        let result = read(&FakeRemote::new().answer("journalctl", lines), &Privilege::default(), &query).await.unwrap();
        assert_eq!(result.entries.iter().map(|e| e.message.as_str()).collect::<Vec<_>>(), ["old", "new"]);
    }

    #[test]
    fn words_decide_guessed_priority() {
        assert_eq!(guess_priority("Connection refused"), 3);
        assert_eq!(guess_priority("all good, no errors here"), 6, "\"errors\" is not the word \"error\"");
        assert_eq!(guess_priority("WARNING: low disk"), 4);
    }
}
