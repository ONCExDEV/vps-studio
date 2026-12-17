//! Services for every common init system: systemd, OpenRC (Alpine, Gentoo),
//! SysV init (Devuan, MX Linux, older Debian) and runit (Void).

use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;

use super::profile::{InitSystem, SystemProfile};
use super::{block, blocks, check, run, run_best, run_elevated, section, Privilege, Remote};
use crate::error::{AppError, AppResult};

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    pub name: String,
    pub description: String,
    /// running, stopped, failed, unknown
    pub state: String,
    /// The init system's own word for it (e.g. "exited", "dead", "crashed").
    pub detail: String,
    /// enabled, disabled, static, masked, unknown
    pub startup: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ServiceList {
    pub init: InitSystem,
    pub services: Vec<Service>,
    pub actions: Vec<&'static str>,
    pub elevated: bool,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-+\\".contains(c))
}

fn rank(service: &Service) -> u8 {
    match service.state.as_str() {
        "failed" => 0,
        "running" => 1,
        _ => 2,
    }
}

fn sorted(mut services: Vec<Service>) -> Vec<Service> {
    services.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.name.cmp(&b.name)));
    services
}

// ---------------------------------------------------------------- systemd

fn systemd_script() -> String {
    [
        section("units", "systemctl list-units --type=service --all --no-pager --no-legend --plain 2>/dev/null"),
        section("files", "systemctl list-unit-files --type=service --no-pager --no-legend --plain 2>/dev/null"),
    ]
    .concat()
}

pub fn parse_systemd(output: &str) -> Vec<Service> {
    let data = blocks(output);
    let startup: HashMap<&str, &str> = block(&data, "files")
        .lines()
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            Some((parts.next()?, parts.next()?))
        })
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut services = Vec::new();
    for line in block(&data, "units").lines() {
        let line = line.trim_start_matches(['●', '*', ' ']);
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].ends_with(".service") {
            continue;
        }
        let name = parts[0].trim_end_matches(".service").to_owned();
        let (load, active, sub) = (parts[1], parts[2], parts[3]);
        let state = if active == "failed" {
            "failed"
        } else if sub == "running" || active == "active" {
            "running"
        } else if load == "not-found" {
            continue;
        } else {
            "stopped"
        };
        seen.insert(name.clone());
        services.push(Service {
            startup: startup.get(parts[0]).copied().unwrap_or(if load == "masked" { "masked" } else { "unknown" }).to_owned(),
            name,
            description: parts[4..].join(" "),
            state: state.into(),
            detail: sub.into(),
        });
    }
    // Installed but never loaded (disabled, not started since boot).
    for (file, state) in &startup {
        let name = file.trim_end_matches(".service");
        if name.ends_with('@') || seen.contains(name) {
            continue;
        }
        services.push(Service { name: name.into(), description: String::new(), state: "stopped".into(), detail: "inactive".into(), startup: (*state).into() });
    }
    sorted(services)
}

// ----------------------------------------------------------------- OpenRC

fn openrc_script() -> String {
    [section("status", "rc-status --all --nocolor 2>/dev/null || rc-status -a 2>/dev/null"), section("boot", "rc-update show -v 2>/dev/null")].concat()
}

pub fn parse_openrc(output: &str) -> Vec<Service> {
    let data = blocks(output);
    let startup: HashMap<String, bool> = block(&data, "boot")
        .lines()
        .filter_map(|l| {
            let (name, levels) = l.split_once('|')?;
            Some((name.trim().to_owned(), !levels.trim().is_empty()))
        })
        .collect();
    let mut services: HashMap<String, Service> = HashMap::new();
    for line in block(&data, "status").lines() {
        let Some(open) = line.rfind('[') else { continue };
        let Some(close) = line.rfind(']') else { continue };
        if close < open {
            continue;
        }
        let name = line[..open].trim().to_owned();
        let status = line[open + 1..close].trim().to_lowercase();
        if name.is_empty() || name.starts_with("Runlevel") || name.contains(' ') {
            continue;
        }
        let state = match status.as_str() {
            "started" => "running",
            "crashed" => "failed",
            _ => "stopped",
        };
        services.insert(
            name.clone(),
            Service {
                startup: if startup.get(&name).copied().unwrap_or(false) { "enabled" } else { "disabled" }.into(),
                name,
                description: String::new(),
                state: state.into(),
                detail: status,
            },
        );
    }
    for (name, enabled) in startup {
        services.entry(name.clone()).or_insert(Service {
            name,
            description: String::new(),
            state: "stopped".into(),
            detail: "stopped".into(),
            startup: if enabled { "enabled" } else { "disabled" }.into(),
        });
    }
    sorted(services.into_values().collect())
}

// ------------------------------------------------------------------ SysV

fn sysv_script() -> String {
    [section("status", "service --status-all 2>&1"), section("scripts", "ls /etc/init.d/ 2>/dev/null"), section("links", "ls /etc/rc2.d/ /etc/rc3.d/ /etc/rc5.d/ 2>/dev/null")]
        .concat()
}

pub fn parse_sysv(output: &str) -> Vec<Service> {
    let data = blocks(output);
    let enabled: std::collections::HashSet<String> =
        block(&data, "links").lines().filter_map(|l| l.trim().strip_prefix('S')).map(|rest| rest.trim_start_matches(|c: char| c.is_ascii_digit()).to_owned()).collect();
    let mut services: HashMap<String, Service> = HashMap::new();
    for line in block(&data, "status").lines() {
        // " [ + ]  ssh" / " [ - ]  nginx" / " [ ? ]  hwclock.sh"
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('[') else { continue };
        let Some((mark, name)) = rest.split_once(']') else { continue };
        let name = name.trim().to_owned();
        let (state, detail) = match mark.trim() {
            "+" => ("running", "running"),
            "-" => ("stopped", "stopped"),
            _ => ("unknown", "no status"),
        };
        services.insert(
            name.clone(),
            Service { startup: if enabled.contains(&name) { "enabled" } else { "disabled" }.into(), name, description: String::new(), state: state.into(), detail: detail.into() },
        );
    }
    for name in block(&data, "scripts").lines().map(str::trim) {
        if name.is_empty() || name == "README" || name.starts_with("rc") || name == "skeleton" || name.ends_with(".dpkg-old") {
            continue;
        }
        services.entry(name.to_owned()).or_insert(Service {
            name: name.to_owned(),
            description: String::new(),
            state: "unknown".into(),
            detail: "no status".into(),
            startup: if enabled.contains(name) { "enabled" } else { "disabled" }.into(),
        });
    }
    sorted(services.into_values().collect())
}

// ----------------------------------------------------------------- runit

fn runit_script() -> String {
    [
        section("status", "for d in /var/service/* /etc/service/* /run/runit/service/*; do [ -d \"$d\" ] && sv status \"$d\" 2>/dev/null; done; true"),
        section("available", "ls /etc/sv/ 2>/dev/null"),
    ]
    .concat()
}

pub fn parse_runit(output: &str) -> Vec<Service> {
    let data = blocks(output);
    let mut services: HashMap<String, Service> = HashMap::new();
    for line in block(&data, "status").lines() {
        // "run: /var/service/sshd: (pid 123) 456s; run: log: (pid 120) 456s"
        let Some((state_word, rest)) = line.split_once(':') else { continue };
        let Some(path) = rest.trim().split(':').next() else { continue };
        let name = path.rsplit('/').next().unwrap_or(path).trim().to_owned();
        let state = match state_word.trim() {
            "run" => "running",
            "down" => "stopped",
            "fail" => "failed",
            _ => "unknown",
        };
        services.insert(name.clone(), Service { name, description: String::new(), state: state.into(), detail: state_word.trim().into(), startup: "enabled".into() });
    }
    for name in block(&data, "available").lines().map(str::trim).filter(|n| !n.is_empty()) {
        services.entry(name.to_owned()).or_insert(Service {
            name: name.to_owned(),
            description: String::new(),
            state: "stopped".into(),
            detail: "not linked".into(),
            startup: "disabled".into(),
        });
    }
    sorted(services.into_values().collect())
}

// ---------------------------------------------------------------- public

pub fn supported_actions(init: InitSystem) -> Vec<&'static str> {
    match init {
        InitSystem::Systemd => vec!["start", "stop", "restart", "reload", "enable", "disable"],
        InitSystem::Openrc | InitSystem::Sysvinit | InitSystem::Runit => vec!["start", "stop", "restart", "enable", "disable"],
        InitSystem::Unknown => vec![],
    }
}

pub async fn list(remote: &dyn Remote, privilege: &Privilege, profile: &SystemProfile) -> AppResult<ServiceList> {
    let (script, parse): (String, fn(&str) -> Vec<Service>) = match profile.init {
        InitSystem::Systemd => (systemd_script(), parse_systemd),
        InitSystem::Openrc => (openrc_script(), parse_openrc),
        InitSystem::Sysvinit => (sysv_script(), parse_sysv),
        InitSystem::Runit => (runit_script(), parse_runit),
        InitSystem::Unknown => {
            return Err(AppError::msg("No supported service manager was found on this server (systemd, OpenRC, SysV init or runit)"));
        }
    };
    // SysV status scripts often need root to see the pid file; the others work as a user.
    let (output, elevated) = if profile.init == InitSystem::Sysvinit {
        run_best(remote, privilege, &script, Duration::from_secs(40)).await?
    } else {
        (run(remote, &script, Duration::from_secs(30)).await?, false)
    };
    Ok(ServiceList { init: profile.init, services: parse(&output.stdout), actions: supported_actions(profile.init), elevated })
}

fn action_script(init: InitSystem, name: &str, action: &str) -> Option<String> {
    let quoted = crate::ssh::shell_quote(name);
    Some(match (init, action) {
        (InitSystem::Systemd, "start" | "stop" | "restart" | "reload" | "enable" | "disable") => format!("systemctl {action} -- {quoted} 2>&1"),
        (InitSystem::Openrc, "start" | "stop" | "restart") => format!("rc-service {quoted} {action} 2>&1"),
        (InitSystem::Openrc, "enable") => format!("rc-update add {quoted} default 2>&1"),
        (InitSystem::Openrc, "disable") => format!("rc-update del {quoted} default 2>&1"),
        (InitSystem::Sysvinit, "start" | "stop" | "restart") => format!("service {quoted} {action} 2>&1"),
        (InitSystem::Sysvinit, "enable" | "disable") => format!(
            "if command -v update-rc.d >/dev/null 2>&1; then update-rc.d {quoted} {action} 2>&1; \
             elif command -v chkconfig >/dev/null 2>&1; then chkconfig {quoted} {} 2>&1; else echo 'No update-rc.d or chkconfig' >&2; exit 1; fi",
            if action == "enable" { "on" } else { "off" }
        ),
        (InitSystem::Runit, "start") => format!("sv up {quoted} 2>&1"),
        (InitSystem::Runit, "stop") => format!("sv down {quoted} 2>&1"),
        (InitSystem::Runit, "restart") => format!("sv restart {quoted} 2>&1"),
        (InitSystem::Runit, "enable") => format!("d=/var/service; [ -d /etc/runit/runsvdir/default ] && d=/etc/runit/runsvdir/default; ln -s /etc/sv/{quoted} \"$d/\" 2>&1"),
        (InitSystem::Runit, "disable") => format!("rm -f /var/service/{quoted} /etc/runit/runsvdir/default/{quoted} 2>&1"),
        _ => return None,
    })
}

/// Starts, stops, restarts, reloads, enables or disables a service.
pub async fn act(remote: &dyn Remote, privilege: &Privilege, profile: &SystemProfile, name: &str, action: &str) -> AppResult<String> {
    if !valid_name(name) {
        return Err(AppError::msg("That is not a valid service name"));
    }
    let script = action_script(profile.init, name, action).ok_or_else(|| AppError::msg(format!("“{action}” is not supported here")))?;
    let output = if privilege.available() {
        run_elevated(remote, privilege, &script, Duration::from_secs(90)).await?
    } else {
        // systemd may still allow it through polkit rules; let the server decide.
        run(remote, &script, Duration::from_secs(90)).await?
    };
    let output = check(output, &format!("{} {name}", capitalise(action)))?;
    Ok(output.stdout.trim().to_owned())
}

fn capitalise(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::MARKER;

    #[test]
    fn systemd_lists_loaded_and_installed_units() {
        let out = format!(
            "{MARKER}units\nnginx.service loaded active running A high performance web server\n\
● php-fpm.service loaded failed failed PHP FastCGI\n\
cron.service loaded active exited Regular background program processing daemon\n\
ghost.service not-found inactive dead ghost.service\n\
{MARKER}files\nnginx.service enabled enabled\nphp-fpm.service enabled enabled\ncron.service enabled enabled\nbackup.service disabled enabled\ngetty@.service enabled enabled\n"
        );
        let list = parse_systemd(&out);
        assert_eq!(list.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["php-fpm", "cron", "nginx", "backup"]);
        assert_eq!(list[0].state, "failed");
        assert_eq!(list[1].state, "running", "active but exited counts as running");
        assert_eq!(list[2].description, "A high performance web server");
        assert_eq!(list[3].startup, "disabled");
    }

    #[test]
    fn openrc_status_and_runlevels() {
        let out = format!(
            "{MARKER}status\nRunlevel: default\n sshd        [  started  ]\n nginx       [  stopped  ]\n crond   [  crashed  ]\nDynamic Runlevel: hotplugged\n\
{MARKER}boot\n               sshd | default\n              nginx |\n              crond | default\n           networking | boot\n"
        );
        let list = parse_openrc(&out);
        let get = |n: &str| list.iter().find(|s| s.name == n).unwrap();
        assert_eq!(get("crond").state, "failed");
        assert_eq!(get("sshd").state, "running");
        assert_eq!(get("nginx").startup, "disabled");
        assert_eq!(get("networking").state, "stopped");
        assert_eq!(get("networking").startup, "enabled");
    }

    #[test]
    fn sysv_status_all_and_rc_links() {
        let out = format!(
            "{MARKER}status\n [ + ]  ssh\n [ - ]  nginx\n [ ? ]  hwclock.sh\n{MARKER}scripts\nssh\nnginx\nhwclock.sh\nrc\nREADME\ncron\n{MARKER}links\nS01ssh\nS02cron\nK01nginx\n"
        );
        let list = parse_sysv(&out);
        let get = |n: &str| list.iter().find(|s| s.name == n).unwrap();
        assert_eq!(get("ssh").state, "running");
        assert_eq!(get("ssh").startup, "enabled");
        assert_eq!(get("nginx").startup, "disabled");
        assert_eq!(get("cron").state, "unknown");
        assert!(list.iter().all(|s| s.name != "rc" && s.name != "README"));
    }

    #[test]
    fn runit_status() {
        let out = format!(
            "{MARKER}status\nrun: /var/service/sshd: (pid 123) 456s; run: log: (pid 120) 456s\ndown: /var/service/nginx: 3s, normally up\n{MARKER}available\nsshd\nnginx\ncronie\n"
        );
        let list = parse_runit(&out);
        let get = |n: &str| list.iter().find(|s| s.name == n).unwrap();
        assert_eq!(get("sshd").state, "running");
        assert_eq!(get("nginx").state, "stopped");
        assert_eq!(get("cronie").startup, "disabled");
    }

    #[test]
    fn names_and_actions_are_checked() {
        assert!(valid_name("nginx"));
        assert!(valid_name("getty@tty1"));
        assert!(!valid_name("nginx; reboot"));
        assert!(!valid_name("--now"));
        assert!(action_script(InitSystem::Systemd, "nginx", "rm").is_none());
        assert_eq!(action_script(InitSystem::Openrc, "sshd", "enable").unwrap(), "rc-update add 'sshd' default 2>&1");
    }
}
