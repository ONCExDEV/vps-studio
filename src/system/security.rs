//! The security check: SSH settings, firewall, brute-force protection,
//! updates, accounts and a few system basics. Everything here only reads.
//! Each finding comes with advice and, where there is one, the exact command
//! that fixes it for this distribution; the app never runs those by itself.

use std::collections::HashSet;
use std::time::Duration;

use serde::Serialize;

use super::firewall::{self, Exposure, FirewallReport};
use super::ports::{self, Listener};
use super::profile::{InitSystem, PackageManager, SystemProfile};
use super::{block, blocks, num, run_best, section, Privilege, Remote};
use crate::error::AppResult;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Risk,
    Unknown,
    Info,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: Status,
    pub detail: String,
    /// Why this matters, in one plain sentence.
    pub why: String,
    /// What to do about it.
    pub advice: String,
    pub fix: Option<String>,
    pub weight: u32,
    pub needs_root: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SecurityReport {
    pub score: u32,
    pub grade: String,
    pub checks: Vec<Check>,
    pub firewall: FirewallReport,
    pub listeners: Vec<Listener>,
    pub elevated: bool,
    pub unknown_count: usize,
    pub failed_logins: Option<u64>,
    pub shell_users: Vec<String>,
}

/// Why a check matters, for someone who does not do this every day.
fn why(id: &str) -> &'static str {
    match id {
        "ssh-password" => "Bots try passwords on every server all day long. A key cannot be guessed.",
        "ssh-root" => "Everyone knows the name \"root\", and getting in as root gives full control at once.",
        "ssh-empty" => "An account without a password is an open door.",
        "ssh-tries" => "The more guesses one connection gets, the faster passwords can be tried.",
        "ssh-x11" => "It lets the server reach into your own screen, and servers rarely need it.",
        "ssh-crypto" => "Old encryption has known weaknesses that modern ones do not.",
        "firewall" => "A firewall makes sure only the services you chose can be reached.",
        "firewall-default" => "With \"allow\" as the default, every new service is public until you notice.",
        "exposed-sensitive" => "Databases and admin services are often taken over within hours when anyone can reach them.",
        "exposed-other" => "Every port that is open is one more program that has to be kept safe.",
        "docker-bypass" => "Docker writes its own firewall rules, so these ports are open even if ufw says they are not.",
        "bruteforce" => "Without it, someone can keep guessing passwords forever.",
        "updates" => "Most break-ins use holes for which an update already exists.",
        "auto-updates" => "Security holes are used within days; an automatic update closes them while you sleep.",
        "reboot" => "Until the restart, the old version with its known problems keeps running.",
        "uid0" => "Such an account has the same total control as root, under a less obvious name.",
        "empty-passwords" => "Anyone who reaches a login prompt can use such an account.",
        "sudo-nopasswd" => "Anyone who gets into such an account is root right away.",
        "mac" => "AppArmor and SELinux limit what a service can do after it has been broken into.",
        "time" => "Logs, certificates and two-factor codes only work when the clock is right.",
        "world-writable" => "Any program on the server could change these settings.",
        "suid" => "These programs run with their owner's rights, often root. Attackers leave them behind as a back door.",
        "root-web" => "A hole in the website would give away the whole server instead of just the website.",
        "failed-logins" => "Guessing goes on everywhere; it is only a problem when passwords are allowed.",
        _ => "",
    }
}

fn updates_script(profile: &SystemProfile) -> String {
    match profile.package_manager {
        PackageManager::Apt => "if [ -x /usr/lib/update-notifier/apt-check ]; then /usr/lib/update-notifier/apt-check 2>&1; echo; \
            else apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | awk '/^Inst/ {t++; if ($0 ~ /-security/) s++} END {print t+0\";\"s+0}'; fi"
            .into(),
        PackageManager::Dnf => {
            "t=$(dnf -q -C check-update 2>/dev/null | grep -cE '^[[:alnum:]]'); s=$(dnf -q -C updateinfo list --security 2>/dev/null | grep -c .); echo \"$t;$s\"".into()
        }
        PackageManager::Yum => {
            "t=$(yum -q -C check-update 2>/dev/null | grep -cE '^[[:alnum:]]'); s=$(yum -q -C updateinfo list security 2>/dev/null | grep -c .); echo \"$t;$s\"".into()
        }
        PackageManager::Pacman => "if command -v checkupdates >/dev/null 2>&1; then echo \"$(checkupdates 2>/dev/null | grep -c .);-1\"; else echo unknown; fi".into(),
        PackageManager::Apk => "echo \"$(apk version -l '<' 2>/dev/null | tail -n +2 | grep -c .);-1\"".into(),
        PackageManager::Zypper => {
            "t=$(zypper -q --no-refresh lu 2>/dev/null | grep -c '^v '); s=$(zypper -q --no-refresh lp -g security 2>/dev/null | grep -c '| security'); echo \"$t;$s\"".into()
        }
        PackageManager::Unknown => "echo unknown".into(),
    }
}

fn script(profile: &SystemProfile) -> String {
    let failed = if profile.has_journal {
        "journalctl -u ssh -u sshd --since -24h --no-pager -q 2>/dev/null | grep -cE 'Failed password|Invalid user|authentication failure'"
    } else {
        "cat /var/log/auth.log /var/log/secure /var/log/messages 2>/dev/null | grep -cE 'sshd.*(Failed password|Invalid user|authentication failure)'"
    };
    [
        section("sshd", "sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null"),
        section("sshdfiles", "cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | grep -vE '^[[:space:]]*(#|$)'"),
        section("sshdreadable", "test -r /etc/ssh/sshd_config && echo yes"),
        section("sshdinclude", "grep -iqE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config 2>/dev/null && echo yes"),
        section("sshversion", "ssh -V 2>&1"),
        section("guards", "cat /proc/[0-9]*/comm 2>/dev/null | grep -xE 'fail2ban-server|sshguard|crowdsec|f2b/server' | sort -u"),
        section("f2b", "fail2ban-client status 2>/dev/null | grep -i 'jail list'"),
        section("updates", &updates_script(profile)),
        section(
            "autoupdate",
            // The settings apt really uses. That the unattended-upgrades service is
            // enabled says nothing: it only finishes work at shutdown.
            "command -v unattended-upgrade >/dev/null 2>&1 && echo uu-installed; apt-config dump 2>/dev/null | grep '^APT::Periodic::'; \
             echo \"apt-timer $(systemctl is-enabled apt-daily-upgrade.timer 2>/dev/null)\"; \
             for t in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron; do systemctl is-enabled $t 2>/dev/null | sed \"s/^/$t /\"; done; true",
        ),
        section(
            "reboot",
            "[ -f /var/run/reboot-required ] && echo required; command -v needs-restarting >/dev/null 2>&1 && { needs-restarting -r >/dev/null 2>&1; [ $? -eq 1 ] && echo required; }; \
             r=$(uname -r); if ls -d /lib/modules/*/ >/dev/null 2>&1 && ! systemd-detect-virt -c -q 2>/dev/null; then \
             [ -d \"/lib/modules/$r\" ] || echo kernel-missing; \
             flavour() { printf '%s' \"$1\" | sed -E 's/^[0-9.]+(\\+[a-z0-9]+)?(-[0-9]+)?-?//'; }; f=$(flavour \"$r\"); \
             [ -n \"$f\" ] && n=$(for v in /boot/vmlinuz-*; do v=${v#/boot/vmlinuz-}; [ \"$(flavour \"$v\")\" = \"$f\" ] && echo \"$v\"; done | sort -V 2>/dev/null | tail -1) && \
             [ -n \"$n\" ] && [ \"$n\" != \"$r\" ] && [ \"$(printf '%s\\n' \"$r\" \"$n\" | sort -V | tail -1)\" = \"$n\" ] && echo \"kernel-newer $n\"; fi; true",
        ),
        // When the list of available updates was last fetched, and the time now.
        section("listage", "stat -c %Y /var/lib/apt/lists /var/lib/apt/lists/partial /var/lib/apt/periodic/update-success-stamp 2>/dev/null | sort -n | tail -1; date +%s"),
        section("uid0", "awk -F: '$3==0 {print $1}' /etc/passwd"),
        section("shells", "awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1}' /etc/passwd"),
        section("shadowreadable", "test -r /etc/shadow && echo yes"),
        section("emptypw", "awk -F: '$2==\"\" {print $1}' /etc/shadow 2>/dev/null"),
        section("sudoersreadable", "test -r /etc/sudoers && echo yes"),
        section("nopasswd", "grep -rhsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | head -10"),
        section("apparmor", "cat /sys/module/apparmor/parameters/enabled 2>/dev/null"),
        section("selinux", "getenforce 2>/dev/null"),
        section(
            "timesync",
            "timedatectl show -p NTPSynchronized --value 2>/dev/null; cat /proc/[0-9]*/comm 2>/dev/null | grep -xE 'chronyd|ntpd|systemd-timesyn|openntpd|ntpdate|busybox' | sort -u",
        ),
        section("worldwritable", "find /etc -xdev -type f -perm -0002 2>/dev/null | head -20"),
        section("suid", "find /usr/local /opt /home /tmp /var/tmp /srv -xdev -type f -perm -4000 2>/dev/null | head -20"),
        section("rootweb", "(ps -eo user=,args= 2>/dev/null || ps -o user,args 2>/dev/null) | awk '$1==\"root\" && $2 ~ \"^/(var/www|srv|home)/\"' | head -10"),
        section("failed", failed),
        section("rootkeys", "grep -cE '^(ssh|ecdsa|sk-)' /root/.ssh/authorized_keys 2>/dev/null"),
        firewall::SCRIPT.to_owned(),
        ports::SCRIPT.to_owned(),
    ]
    .concat()
}

fn sshd_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        let k = parts.next()?;
        if k.eq_ignore_ascii_case(key) {
            Some(parts.next()?.to_lowercase())
        } else {
            None
        }
    })
}

/// Does a login always need a key, even when passwords count as a second step?
/// `AuthenticationMethods` lists alternatives; each one must include a key.
fn key_always_required(text: &str) -> bool {
    let line = text.lines().map(str::trim).find(|l| l.split_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case("authenticationmethods")));
    let mut methods = line.unwrap_or("").split_whitespace().skip(1).peekable();
    methods.peek().is_some() && methods.all(|m| m.to_lowercase().split(',').any(|step| step.starts_with("publickey")))
}

fn ssh_service(profile: &SystemProfile) -> &'static str {
    if profile.is_like("debian") || profile.is_like("ubuntu") {
        "ssh"
    } else {
        "sshd"
    }
}

fn reload_ssh(profile: &SystemProfile) -> String {
    let service = ssh_service(profile);
    match profile.init {
        InitSystem::Systemd => format!("sudo systemctl reload {service}"),
        InitSystem::Openrc => "sudo rc-service sshd reload".into(),
        InitSystem::Runit => "sudo sv reload sshd".into(),
        _ => format!("sudo service {service} reload"),
    }
}

/// A drop-in file is the safest way to change sshd: it survives package
/// updates and is applied before the main file ("first value wins").
fn sshd_fix(profile: &SystemProfile, include: bool, line: &str) -> String {
    sshd_fix_lines(profile, include, &[line])
}

/// Changes one or more sshd settings as a single root shell. The file is backed
/// up first and restored when `sshd -t` rejects the result: a broken config
/// that only shows on the next restart could lock the user out of the server.
fn sshd_fix_lines(profile: &SystemProfile, include: bool, lines: &[&str]) -> String {
    let reload = reload_ssh(profile).trim_start_matches("sudo ").to_owned();
    let quoted: Vec<String> = lines.iter().map(|l| format!("\"{l}\"")).collect();
    let quoted = quoted.join(" ");
    let (file, change) = if include {
        ("/etc/ssh/sshd_config.d/00-hardening.conf", format!("printf \"%s\\\\n\" {quoted} >> \"$F\""))
    } else {
        (
            "/etc/ssh/sshd_config",
            format!(
                "for L in {quoted}; do K=${{L%% *}}; if grep -qE \"^#?[[:space:]]*$K[[:space:]]\" \"$F\"; then sed -i -E \"s|^#?[[:space:]]*$K[[:space:]].*|$L|\" \"$F\"; else echo \"$L\" >> \"$F\"; fi; done"
            ),
        )
    };
    format!(
        "sudo sh -c 'F={file}; touch \"$F\" && cp -a \"$F\" \"$F.bak\" && {change} && if sshd -t; then rm -f \"$F.bak\"; {reload}; else mv \"$F.bak\" \"$F\"; echo \"sshd did not accept this change, so it was undone.\"; fi'"
    )
}

/// One sudoers line with NOPASSWD, e.g. `deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app`.
struct NopasswdRule {
    who: String,
    commands: Vec<String>,
    /// True when the rule hands out a root shell in practice: ALL, wildcards,
    /// or a program that can start a shell or write any file.
    broad: bool,
}

impl NopasswdRule {
    fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        let (head, rest) = line.split_once("NOPASSWD:")?;
        let who = head.split_whitespace().next()?.to_owned();
        // Further tags may follow ("NOPASSWD: SETENV: /bin/x").
        let mut rest = rest.trim();
        while let Some((tag, after)) = rest.split_once(':') {
            if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                break;
            }
            rest = after.trim();
        }
        let commands: Vec<String> = rest.split(',').map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()).collect();
        let broad = commands.is_empty() || commands.iter().any(|c| command_is_broad(c)) || head.contains("SETENV");
        Some(Self { who, commands, broad })
    }

    fn describe(&self) -> String {
        let commands = self.commands.join(", ");
        if self.commands.iter().any(|c| c == "ALL") {
            format!("{} can run anything as root", self.who)
        } else {
            format!("{} can run {commands}", self.who)
        }
    }
}

fn command_is_broad(command: &str) -> bool {
    const SHELL_CAPABLE: &[&str] = &[
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "ksh",
        "su",
        "sudo",
        "doas",
        "env",
        "nice",
        "timeout",
        "xargs",
        "vi",
        "vim",
        "nvim",
        "nano",
        "ed",
        "emacs",
        "less",
        "more",
        "man",
        "find",
        "awk",
        "gawk",
        "sed",
        "perl",
        "python",
        "python3",
        "ruby",
        "node",
        "lua",
        "php",
        "tee",
        "cp",
        "mv",
        "dd",
        "chmod",
        "chown",
        "ln",
        "rsync",
        "tar",
        "zip",
        "git",
        "docker",
        "podman",
        "apt",
        "apt-get",
        "dpkg",
        "yum",
        "dnf",
        "pacman",
        "apk",
        "pip",
        "pip3",
        "npm",
        "make",
        "journalctl",
        "crontab",
        "mount",
        "visudo",
        "passwd",
    ];
    let mut parts = command.split_whitespace();
    let program = parts.next().unwrap_or("");
    let args: Vec<&str> = parts.collect();
    if program == "ALL" || command.contains('*') || !program.starts_with('/') {
        return true;
    }
    let name = program.rsplit('/').next().unwrap_or(program);
    if SHELL_CAPABLE.contains(&name) {
        return true;
    }
    // systemctl and service are fine for a fixed action on a fixed unit;
    // without arguments they allow "systemctl edit", which opens an editor as root.
    if name == "systemctl" || name == "service" {
        let action = if name == "service" { args.get(1) } else { args.first() };
        return !matches!(action.copied(), Some("start" | "stop" | "restart" | "reload" | "status" | "is-active")) || args.len() < 2;
    }
    false
}

fn install(profile: &SystemProfile, package: &str) -> String {
    match profile.package_manager {
        PackageManager::Apt => format!("sudo apt-get install -y {package}"),
        PackageManager::Dnf => format!("sudo dnf install -y {package}"),
        PackageManager::Yum => format!("sudo yum install -y {package}"),
        PackageManager::Pacman => format!("sudo pacman -S --noconfirm {package}"),
        PackageManager::Apk => format!("doas apk add {package}"),
        PackageManager::Zypper => format!("sudo zypper install -y {package}"),
        PackageManager::Unknown => format!("Install {package} with your package manager"),
    }
}

fn upgrade(profile: &SystemProfile) -> Option<String> {
    Some(match profile.package_manager {
        PackageManager::Apt => "sudo apt-get update && sudo apt-get upgrade".into(),
        PackageManager::Dnf => "sudo dnf upgrade --refresh".into(),
        PackageManager::Yum => "sudo yum update".into(),
        PackageManager::Pacman => "sudo pacman -Syu".into(),
        PackageManager::Apk => "doas apk upgrade --update-cache".into(),
        PackageManager::Zypper => "sudo zypper update".into(),
        PackageManager::Unknown => return None,
    })
}

fn enable_firewall(profile: &SystemProfile) -> String {
    if profile.has("firewall-cmd") {
        return "sudo systemctl enable --now firewalld && sudo firewall-cmd --permanent --add-service=ssh && sudo firewall-cmd --reload".into();
    }
    match profile.package_manager {
        PackageManager::Apt => "sudo apt-get install -y ufw && sudo ufw allow OpenSSH && sudo ufw enable".into(),
        PackageManager::Dnf | PackageManager::Yum => {
            format!("{} && sudo systemctl enable --now firewalld && sudo firewall-cmd --permanent --add-service=ssh && sudo firewall-cmd --reload", install(profile, "firewalld"))
        }
        PackageManager::Pacman => "sudo pacman -S --noconfirm ufw && sudo ufw allow ssh && sudo ufw enable && sudo systemctl enable --now ufw".into(),
        PackageManager::Apk => "doas apk add ufw && doas ufw allow ssh && doas ufw enable && doas rc-update add ufw default".into(),
        _ => "Install and enable a firewall (ufw, firewalld or nftables), allowing SSH first".into(),
    }
}

const SENSITIVE_PORTS: &[(u16, &str)] = &[
    (2375, "Docker API (unencrypted)"),
    (2376, "Docker API"),
    (3306, "MySQL / MariaDB"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (27017, "MongoDB"),
    (9200, "Elasticsearch"),
    (11211, "Memcached"),
    (5984, "CouchDB"),
    (8086, "InfluxDB"),
    (9000, "PHP-FPM / admin panel"),
    (5900, "VNC"),
    (3389, "Remote Desktop"),
    (23, "Telnet"),
    (21, "FTP"),
];

const EXPECTED_PUBLIC: &[u16] = &[22, 80, 443];

/// Databases and admin services that should not be open to everyone.
pub fn is_sensitive_port(port: u16) -> bool {
    SENSITIVE_PORTS.iter().any(|(n, _)| *n == port)
}

/// SSH and websites: meant to be reachable.
pub fn is_expected_port(port: u16) -> bool {
    EXPECTED_PUBLIC.contains(&port)
}

pub fn analyse(output: &str, profile: &SystemProfile, elevated: bool) -> SecurityReport {
    let data = blocks(output);
    let listeners = ports::parse(&data);
    let public = ports::unique_public(&listeners);
    let fw = firewall::analyse(output, &public, elevated);
    let root_view = elevated || profile.uid == 0;
    let mut checks: Vec<Check> = Vec::new();
    let mut add = |id: &str, category: &str, title: &str, status: Status, detail: String, advice: &str, fix: Option<String>, weight: u32, needs_root: bool| {
        let why = why(id).to_owned();
        // A fix only makes sense for something that needs fixing.
        let fix = fix.filter(|_| matches!(status, Status::Warn | Status::Risk));
        checks.push(Check { id: id.into(), category: category.into(), title: title.into(), status, detail, why, advice: advice.into(), fix, weight, needs_root });
    };

    // ---------------------------------------------------------------- SSH
    let effective = block(&data, "sshd");
    let files = block(&data, "sshdfiles");
    let readable = block(&data, "sshdreadable").trim() == "yes";
    let include = block(&data, "sshdinclude").trim() == "yes";
    let have_effective = !effective.trim().is_empty();
    // `sshd -T` gives the real values; the files only show what was changed.
    let setting = |key: &str, default: &str| -> Option<String> {
        if have_effective {
            sshd_value(effective, key)
        } else if readable {
            Some(sshd_value(files, key).unwrap_or_else(|| default.to_owned()))
        } else {
            None
        }
    };
    let unknown_ssh = "The SSH configuration could not be read".to_owned();

    let password_auth = setting("passwordauthentication", "yes");
    // PAM can ask for the same password through "keyboard-interactive".
    let on = |value: Option<String>| value.as_deref() == Some("yes");
    let keyboard = on(setting("kbdinteractiveauthentication", "yes")) && on(setting("usepam", "no"));
    let key_required = key_always_required(if have_effective { effective } else { files });
    let keys_only = password_auth.is_some() && (key_required || (password_auth.as_deref() == Some("no") && !keyboard));
    add(
        "ssh-password",
        "ssh",
        "Password login over SSH",
        match password_auth.as_deref() {
            None => Status::Unknown,
            Some(_) if keys_only => Status::Ok,
            Some("no") => Status::Warn,
            Some(_) => Status::Risk,
        },
        match password_auth.as_deref() {
            None => unknown_ssh.clone(),
            Some(_) if key_required => "A key is always needed to log in".into(),
            Some("no") if keys_only => "Turned off: only keys can log in".into(),
            Some("no") => "Turned off, but \"keyboard-interactive\" login is still on and usually accepts the same password".into(),
            Some(_) => "Turned on: anyone can try to guess a password".into(),
        },
        "Log in with an SSH key and turn password login off. Make sure your key works before you do this.",
        Some(sshd_fix_lines(profile, include, &["PasswordAuthentication no", "KbdInteractiveAuthentication no"])),
        20,
        !readable,
    );

    let root_login = setting("permitrootlogin", "prohibit-password");
    add(
        "ssh-root",
        "ssh",
        "Root login over SSH",
        match root_login.as_deref() {
            Some("no") => Status::Ok,
            Some("prohibit-password") | Some("without-password") | Some("forced-commands-only") => Status::Warn,
            Some(_) => Status::Risk,
            None => Status::Unknown,
        },
        match root_login.as_deref() {
            Some("no") => "Root cannot log in directly".into(),
            Some("prohibit-password") | Some("without-password") => "Root can log in with a key".into(),
            Some(v) => format!("PermitRootLogin is {v}"),
            None => unknown_ssh.clone(),
        },
        "Log in as a normal user and use sudo; then set PermitRootLogin to no.",
        Some(sshd_fix(profile, include, "PermitRootLogin no")),
        10,
        !readable,
    );

    let empty = setting("permitemptypasswords", "no");
    add(
        "ssh-empty",
        "ssh",
        "Empty passwords over SSH",
        match empty.as_deref() {
            Some("no") => Status::Ok,
            Some(_) => Status::Risk,
            None => Status::Unknown,
        },
        match empty.as_deref() {
            Some("no") => "Not allowed".into(),
            Some(v) => format!("PermitEmptyPasswords is {v}"),
            None => unknown_ssh.clone(),
        },
        "Never allow accounts without a password to log in.",
        Some(sshd_fix(profile, include, "PermitEmptyPasswords no")),
        10,
        !readable,
    );

    let tries: Option<u32> = setting("maxauthtries", "6").map(|v| num(&v, 6));
    add(
        "ssh-tries",
        "ssh",
        "Login attempts per connection",
        match tries {
            Some(n) if n <= 4 => Status::Ok,
            Some(_) => Status::Warn,
            None => Status::Unknown,
        },
        tries.map(|n| format!("MaxAuthTries is {n}")).unwrap_or_else(|| unknown_ssh.clone()),
        "A low limit (3 or 4) slows down password guessing.",
        Some(sshd_fix(profile, include, "MaxAuthTries 3")),
        3,
        !readable,
    );

    let x11 = setting("x11forwarding", "no");
    add(
        "ssh-x11",
        "ssh",
        "X11 forwarding",
        match x11.as_deref() {
            Some("no") => Status::Ok,
            Some(_) => Status::Warn,
            None => Status::Unknown,
        },
        match x11.as_deref() {
            Some("no") => "Off".into(),
            Some(_) => "On; rarely needed on a server".into(),
            None => unknown_ssh.clone(),
        },
        "Turn X11 forwarding off unless you run graphical programs over SSH.",
        Some(sshd_fix(profile, include, "X11Forwarding no")),
        2,
        !readable,
    );

    if have_effective {
        let mut weak = Vec::new();
        // "Ciphers -a,b" removes from OpenSSH's defaults (7.5 and later);
        // sshd -t in the fix refuses it on anything older.
        let mut removals = Vec::new();
        for (key, option, bad) in [
            ("ciphers", "Ciphers", &["cbc", "arcfour", "3des", "blowfish"][..]),
            ("macs", "MACs", &["hmac-md5", "umac-64@", "hmac-sha1-96", "hmac-ripemd160"][..]),
            ("kexalgorithms", "KexAlgorithms", &["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"][..]),
        ] {
            let line = effective.lines().find(|l| l.split_whitespace().next() == Some(key)).unwrap_or("");
            let found: Vec<&str> = line.split_whitespace().nth(1).unwrap_or("").split(',').filter(|a| bad.iter().any(|b| a.contains(b))).collect();
            if !found.is_empty() {
                removals.push(format!("{option} -{}", found.join(",")));
                weak.extend(found.iter().map(|a| a.to_string()));
            }
        }
        let removal_lines: Vec<&str> = removals.iter().map(String::as_str).collect();
        add(
            "ssh-crypto",
            "ssh",
            "SSH encryption algorithms",
            if weak.is_empty() { Status::Ok } else { Status::Warn },
            if weak.is_empty() { "Only modern algorithms are offered".into() } else { format!("Outdated algorithms offered: {}", weak.join(", ")) },
            "Remove old ciphers, MACs and key exchanges from the sshd configuration. Clients from before about 2015 may no longer connect.",
            (!removal_lines.is_empty()).then(|| sshd_fix_lines(profile, include, &removal_lines)),
            5,
            false,
        );
    } else {
        add("ssh-crypto", "ssh", "SSH encryption algorithms", Status::Unknown, "Needs administrator rights (sshd -T)".into(), "", None, 5, true);
    }

    // ----------------------------------------------------------- firewall
    let fw_needs_root = fw.needs_root;
    add(
        "firewall",
        "firewall",
        "Firewall",
        match fw.active {
            Some(true) => Status::Ok,
            Some(false) => Status::Risk,
            None => Status::Unknown,
        },
        match (fw.active, fw.manager.as_str()) {
            (Some(true), manager) if fw.rules_known => format!("{manager} is active"),
            (Some(true), manager) => format!("{manager} is active; its rules need administrator rights to read"),
            (Some(false), _) => {
                let installed: Vec<String> = fw.detected.iter().map(|d| format!("{} ({})", d.name, d.state)).collect();
                if installed.is_empty() {
                    "No firewall is active, so every listening port can be reached".into()
                } else {
                    format!("No firewall is active ({}), so every listening port can be reached", installed.join(", "))
                }
            }
            (None, _) => "Could not be checked without administrator rights".into(),
        },
        "Turn on a firewall that only lets in what you need. Allow SSH before enabling it, or you lock yourself out.",
        (fw.active == Some(false)).then(|| enable_firewall(profile)),
        20,
        fw_needs_root,
    );

    if fw.active == Some(true) && fw.rules_known {
        let allow_all = fw.default_incoming.as_deref() == Some("allow");
        add(
            "firewall-default",
            "firewall",
            "Default for incoming traffic",
            if allow_all { Status::Risk } else { Status::Ok },
            match fw.default_incoming.as_deref() {
                Some("allow") => "Everything is allowed unless a rule blocks it".into(),
                Some(policy) => format!("New connections are refused ({policy}) unless a rule allows them"),
                None => "Not reported".into(),
            },
            "Deny incoming traffic by default and allow only specific ports.",
            (allow_all && fw.manager == "ufw").then(|| "sudo ufw default deny incoming".to_owned()),
            10,
            false,
        );
    }

    let open: Vec<&firewall::PortExposure> = fw.ports.iter().filter(|p| p.exposure == Exposure::Open).collect();
    let sensitive: Vec<String> = open.iter().filter_map(|p| SENSITIVE_PORTS.iter().find(|(n, _)| *n == p.port).map(|(n, name)| format!("{n} ({name})"))).collect();
    let unexpected: Vec<u16> =
        open.iter().map(|p| p.port).filter(|p| !EXPECTED_PUBLIC.contains(p) && !SENSITIVE_PORTS.iter().any(|(n, _)| n == p)).collect::<HashSet<_>>().into_iter().collect();
    let unknown_ports = fw.ports.iter().any(|p| p.exposure == Exposure::Unknown);
    add(
        "exposed-sensitive",
        "firewall",
        "Databases and admin ports open to everyone",
        if !sensitive.is_empty() {
            Status::Risk
        } else if unknown_ports {
            Status::Unknown
        } else {
            Status::Ok
        },
        if !sensitive.is_empty() {
            format!("Reachable from anywhere: {}", sensitive.join(", "))
        } else if unknown_ports {
            "Not known until the firewall rules can be read".into()
        } else {
            "None of the usual database or admin ports are open to everyone".into()
        },
        "Bind these services to 127.0.0.1, or allow only the addresses that need them.",
        None,
        15,
        unknown_ports && fw_needs_root,
    );
    let mut unexpected_sorted = unexpected.clone();
    unexpected_sorted.sort();
    add(
        "exposed-other",
        "firewall",
        "Other open ports",
        if unknown_ports {
            Status::Unknown
        } else if unexpected_sorted.len() > 3 {
            Status::Warn
        } else {
            Status::Ok
        },
        if unknown_ports {
            "Not known until the firewall rules can be read".into()
        } else if unexpected_sorted.is_empty() {
            "Only SSH and web ports are open to everyone".into()
        } else {
            format!("Also open to everyone: {}", unexpected_sorted.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
        },
        "Check that every open port really needs to be public.",
        None,
        5,
        unknown_ports && fw_needs_root,
    );
    if !fw.docker_published.is_empty() && fw.manager == "ufw" {
        add(
            "docker-bypass",
            "firewall",
            "Docker and the firewall",
            Status::Warn,
            format!("Docker publishes {} past ufw", fw.docker_published.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")),
            "Publish container ports on 127.0.0.1 (\"127.0.0.1:8080:80\") or add rules to the DOCKER-USER chain.",
            None,
            5,
            false,
        );
    }

    // -------------------------------------------------- brute force guard
    let guards: Vec<&str> = block(&data, "guards").lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let jails = block(&data, "f2b").split(':').nth(1).map(|j| j.trim().to_owned()).unwrap_or_default();
    add(
        "bruteforce",
        "access",
        "Protection against password guessing",
        if !guards.is_empty() || keys_only { Status::Ok } else { Status::Warn },
        if !guards.is_empty() {
            let names = guards
                .iter()
                .map(|g| if g.starts_with("fail2ban") || g.starts_with("f2b") { "fail2ban" } else { g })
                .collect::<HashSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ");
            if jails.is_empty() {
                format!("{names} is running")
            } else {
                format!("{names} is running (jails: {jails})")
            }
        } else if keys_only {
            "No fail2ban or similar, but only keys can log in, which matters most".into()
        } else {
            "No fail2ban, sshguard or CrowdSec is running".into()
        },
        "Install fail2ban: it blocks addresses that keep failing to log in.",
        (guards.is_empty()).then(|| {
            let mut command = install(profile, "fail2ban");
            if profile.init == InitSystem::Systemd {
                command.push_str(" && sudo systemctl enable --now fail2ban");
            }
            command
        }),
        if keys_only { 3 } else { 10 },
        false,
    );

    // ------------------------------------------------------------ updates
    let updates_text = block(&data, "updates").trim();
    let numbers: Vec<i64> = updates_text.lines().last().unwrap_or("").split(';').map(|v| num(v, -1i64)).collect();
    let (total, security) = (numbers.first().copied().unwrap_or(-1), numbers.get(1).copied().unwrap_or(-1));
    // "0 updates" means little when the list itself is old.
    let ages: Vec<i64> = block(&data, "listage").lines().map(|l| num(l, 0i64)).collect();
    let stale = match ages[..] {
        [fetched, now] if fetched > 0 => Some((now - fetched) / 86_400).filter(|days| *days > 7),
        _ => None,
    };
    add(
        "updates",
        "updates",
        "Pending updates",
        if total < 0 {
            Status::Unknown
        } else if security > 0 {
            Status::Risk
        } else if total > 0 || stale.is_some() {
            Status::Warn
        } else {
            Status::Ok
        },
        if total < 0 {
            "Could not be checked on this system".into()
        } else if security > 0 {
            format!("{security} security update{} and {total} in total", if security == 1 { "" } else { "s" })
        } else if total > 0 {
            format!("{total} update{} waiting", if total == 1 { "" } else { "s" })
        } else if let Some(days) = stale {
            format!("None known, but this server last looked for updates {days} days ago")
        } else {
            "Everything is up to date".into()
        },
        "Install updates regularly, security updates as soon as possible.",
        if total > 0 || stale.is_some() { upgrade(profile) } else { None },
        15,
        false,
    );

    let auto = block(&data, "autoupdate");
    let periodic = |key: &str| auto.lines().find_map(|l| l.trim().strip_prefix("APT::Periodic::")?.strip_prefix(key)?.trim().strip_prefix('"')?.strip_suffix("\";").map(str::to_owned));
    let apt_installed = auto.lines().any(|l| l.trim() == "uu-installed");
    let apt_switched_on = periodic("Unattended-Upgrade").is_some_and(|v| v != "0") && periodic("Enable").is_none_or(|v| v != "0");
    let apt_timer_off = auto.lines().any(|l| matches!(l.trim(), "apt-timer disabled" | "apt-timer masked"));
    let auto_on = match profile.package_manager {
        PackageManager::Apt => apt_installed && apt_switched_on && !apt_timer_off,
        _ => auto.lines().any(|l| matches!(l.split_whitespace().collect::<Vec<_>>()[..], [_, "enabled"])),
    };
    let auto_supported = matches!(profile.package_manager, PackageManager::Apt | PackageManager::Dnf | PackageManager::Yum);
    add(
        "auto-updates",
        "updates",
        "Automatic security updates",
        if !auto_supported {
            Status::Info
        } else if auto_on {
            Status::Ok
        } else {
            Status::Warn
        },
        if !auto_supported {
            "Not checked on this distribution".into()
        } else if auto_on {
            "Turned on".into()
        } else if apt_installed && !apt_switched_on {
            "The program is installed, but it is not switched on, so nothing is updated by itself".into()
        } else if apt_installed && apt_timer_off {
            "Set up, but the daily timer that starts it is off".into()
        } else {
            "Not turned on".into()
        },
        "Let the server install security updates by itself.",
        match profile.package_manager {
            PackageManager::Apt if !auto_on => Some(
                "sudo apt-get install -y unattended-upgrades && printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' | sudo tee /etc/apt/apt.conf.d/20auto-upgrades && sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer".into(),
            ),
            PackageManager::Dnf if !auto_on => Some("sudo dnf install -y dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer".into()),
            _ => None,
        },
        5,
        false,
    );

    let reboot = block(&data, "reboot");
    let newer = reboot.lines().find_map(|l| l.strip_prefix("kernel-newer "));
    let needs_reboot = reboot.contains("required") || reboot.contains("kernel-missing") || newer.is_some();
    add(
        "reboot",
        "updates",
        "Restart after updates",
        if needs_reboot { Status::Warn } else { Status::Ok },
        if let Some(kernel) = newer {
            format!("Kernel {} is installed, but the older one is still running", kernel.trim())
        } else if reboot.contains("kernel-missing") {
            "The kernel was replaced by an update; the old one is still running".into()
        } else if needs_reboot {
            "Installed updates need a restart to take effect".into()
        } else {
            "Not needed".into()
        },
        "Restart the server at a quiet moment.",
        needs_reboot.then(|| "sudo reboot".to_owned()),
        5,
        false,
    );

    // ----------------------------------------------------------- accounts
    let uid0: Vec<&str> = block(&data, "uid0").lines().map(str::trim).filter(|u| !u.is_empty()).collect();
    let extra_root: Vec<&&str> = uid0.iter().filter(|u| **u != "root").collect();
    add(
        "uid0",
        "accounts",
        "Accounts with root rights",
        if extra_root.is_empty() { Status::Ok } else { Status::Risk },
        if extra_root.is_empty() {
            "Only root has user id 0".into()
        } else {
            format!("Also user id 0: {}", extra_root.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(", "))
        },
        "No account other than root should have user id 0.",
        None,
        10,
        false,
    );

    let shadow_readable = block(&data, "shadowreadable").trim() == "yes";
    let empty_pw: Vec<&str> = block(&data, "emptypw").lines().map(str::trim).filter(|u| !u.is_empty()).collect();
    add(
        "empty-passwords",
        "accounts",
        "Accounts without a password",
        if !shadow_readable {
            Status::Unknown
        } else if empty_pw.is_empty() {
            Status::Ok
        } else {
            Status::Risk
        },
        if !shadow_readable {
            "Needs administrator rights to check".into()
        } else if empty_pw.is_empty() {
            "Every account has a password or is locked".into()
        } else {
            format!("No password: {}", empty_pw.join(", "))
        },
        "Lock or set a password for every account.",
        empty_pw.first().map(|u| format!("sudo passwd -l {u}")),
        10,
        !shadow_readable,
    );

    let sudoers_readable = block(&data, "sudoersreadable").trim() == "yes";
    // A rule for root itself gives nothing away: root already has every right.
    let nopasswd: Vec<NopasswdRule> = block(&data, "nopasswd").lines().filter_map(NopasswdRule::parse).filter(|r| r.who != "root").collect();
    let broad: Vec<&NopasswdRule> = nopasswd.iter().filter(|r| r.broad).collect();
    add(
        "sudo-nopasswd",
        "accounts",
        "sudo without a password",
        if !sudoers_readable {
            Status::Unknown
        } else if broad.is_empty() {
            Status::Ok
        } else {
            Status::Warn
        },
        if !sudoers_readable {
            "Needs administrator rights to check".into()
        } else if nopasswd.is_empty() {
            "sudo always asks for a password".into()
        } else if broad.is_empty() {
            format!("Only fixed commands: {}", nopasswd.iter().map(NopasswdRule::describe).collect::<Vec<_>>().join(" · "))
        } else {
            broad.iter().map(|r| r.describe()).collect::<Vec<_>>().join(" · ")
        },
        "Keep NOPASSWD to accounts that really need it, and to fixed commands such as one systemctl restart.",
        None,
        3,
        !sudoers_readable,
    );

    // ------------------------------------------------------------- system
    let apparmor = block(&data, "apparmor").trim().eq_ignore_ascii_case("y");
    let selinux = block(&data, "selinux").trim().to_lowercase();
    add(
        "mac",
        "system",
        "Limits on what services can do",
        if apparmor || selinux == "enforcing" { Status::Ok } else { Status::Warn },
        if apparmor {
            "AppArmor is enabled".into()
        } else if !selinux.is_empty() {
            format!("SELinux is {selinux}")
        } else {
            "Neither AppArmor nor SELinux is active".into()
        },
        "Turn on AppArmor (Debian, Ubuntu) or SELinux (Fedora, RHEL).",
        (selinux == "permissive").then(|| "sudo setenforce 1  # and set SELINUX=enforcing in /etc/selinux/config".to_owned()),
        5,
        false,
    );

    let time = block(&data, "timesync");
    let synced = time.lines().any(|l| l.trim() == "yes");
    let has_daemon = time.lines().any(|l| matches!(l.trim(), "chronyd" | "ntpd" | "systemd-timesyn" | "openntpd"));
    add(
        "time",
        "system",
        "Clock synchronisation",
        if synced || has_daemon {
            Status::Ok
        } else if time.lines().any(|l| l.trim() == "no") {
            Status::Warn
        } else {
            Status::Info
        },
        if synced {
            "The clock is synchronised".into()
        } else if has_daemon {
            "A time service is running".into()
        } else if time.lines().any(|l| l.trim() == "no") {
            "The clock is not synchronised".into()
        } else {
            "Could not tell whether the clock is synchronised".into()
        },
        "Turn on time synchronisation.",
        (profile.init == InitSystem::Systemd && !synced && !has_daemon).then(|| "sudo timedatectl set-ntp true".to_owned()),
        3,
        false,
    );

    let world: Vec<&str> = block(&data, "worldwritable").lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    add(
        "world-writable",
        "system",
        "Files in /etc anyone can change",
        if world.is_empty() { Status::Ok } else { Status::Risk },
        if world.is_empty() { "None found".into() } else { world.join(", ") },
        "Configuration files must not be writable by every user.",
        world.first().map(|_| format!("sudo chmod o-w {}", world.join(" "))),
        10,
        false,
    );

    let suid: Vec<&str> = block(&data, "suid").lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    add(
        "suid",
        "system",
        "Programs with extra rights in unusual places",
        if suid.is_empty() { Status::Ok } else { Status::Warn },
        if suid.is_empty() { "None in /usr/local, /opt, /home, /tmp or /srv".into() } else { suid.join(", ") },
        "Programs that run as their owner (often root) belong in system folders only. Check where these came from.",
        None,
        5,
        false,
    );

    let root_web: Vec<&str> = block(&data, "rootweb").lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    add(
        "root-web",
        "system",
        "Web applications running as root",
        if root_web.is_empty() { Status::Ok } else { Status::Risk },
        if root_web.is_empty() {
            "None found".into()
        } else {
            format!("{} process(es): {}", root_web.len(), root_web.iter().map(|l| l.split_whitespace().nth(1).unwrap_or("")).collect::<Vec<_>>().join(", "))
        },
        "Run each application as its own unprivileged user (User= in a systemd unit).",
        None,
        10,
        false,
    );

    let failed_logins = block(&data, "failed").lines().last().and_then(|v| v.trim().parse::<u64>().ok());
    add(
        "failed-logins",
        "access",
        "Failed SSH logins",
        Status::Info,
        match failed_logins {
            Some(0) if !root_view => "None seen, but without admin rights only part of the log can be read".into(),
            Some(n) if profile.has_journal => format!("{n} in the last 24 hours"),
            Some(n) => format!("{n} in the current log files"),
            None => "Could not be counted".into(),
        },
        "Nothing to do when only keys can log in. Otherwise turn password login off.",
        None,
        0,
        false,
    );

    // ---------------------------------------------------------------- score
    let scored: Vec<&Check> = checks.iter().filter(|c| matches!(c.status, Status::Ok | Status::Warn | Status::Risk) && c.weight > 0).collect();
    let max: u32 = scored.iter().map(|c| c.weight).sum::<u32>().max(1);
    let points: f64 = scored
        .iter()
        .map(|c| match c.status {
            Status::Ok => c.weight as f64,
            Status::Warn => c.weight as f64 * 0.5,
            _ => 0.0,
        })
        .sum();
    let score = ((points / max as f64) * 100.0).round() as u32;
    // One open door is enough: with a risk left, the result is never "good".
    let score = if checks.iter().any(|c| c.status == Status::Risk) { score.min(74) } else { score };
    let unknown_count = checks.iter().filter(|c| c.status == Status::Unknown).count();

    SecurityReport {
        score,
        grade: match score {
            90..=100 => "Excellent",
            75..=89 => "Good",
            55..=74 => "Fair",
            _ => "Needs attention",
        }
        .into(),
        unknown_count,
        failed_logins,
        shell_users: block(&data, "shells").lines().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()).collect(),
        listeners,
        firewall: fw,
        elevated: root_view,
        checks,
    }
}

pub async fn scan(remote: &dyn Remote, privilege: &Privilege, profile: &SystemProfile) -> AppResult<SecurityReport> {
    let (output, elevated) = run_best(remote, privilege, &script(profile), Duration::from_secs(120)).await?;
    Ok(analyse(&output.stdout, profile, elevated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::profile;
    use crate::system::MARKER;

    fn ubuntu() -> SystemProfile {
        let os = "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nID=ubuntu\nID_LIKE=debian";
        profile::parse(&profile::tests::fixture(os, "systemd", "systemctl journalctl apt-get ufw sudo", "sudo-password", true))
    }

    fn out(sections: &[(&str, &str)]) -> String {
        sections.iter().map(|(n, b)| format!("{MARKER}{n}\n{b}\n")).collect()
    }

    fn find<'a>(report: &'a SecurityReport, id: &str) -> &'a Check {
        report.checks.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("no check {id}"))
    }

    #[test]
    fn hardened_server_scores_high() {
        let output = out(&[
            ("sshd", "permitrootlogin no\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 3\nx11forwarding no\nciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\nmacs hmac-sha2-256-etm@openssh.com\nkexalgorithms curve25519-sha256"),
            ("sshdreadable", "yes"),
            ("guards", "fail2ban-server"),
            ("f2b", "`- Jail list:\tsshd"),
            ("updates", "0;0"),
            ("autoupdate", "uu-installed\nAPT::Periodic::Unattended-Upgrade \"1\";\napt-timer enabled"),
            ("uid0", "root"),
            ("shadowreadable", "yes"),
            ("sudoersreadable", "yes"),
            ("apparmor", "Y"),
            ("timesync", "yes"),
            ("failed", "12"),
            ("ufw", "Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo  Action  From\n--  ------  ----\n22/tcp                     ALLOW IN    Anywhere\n"),
            ("installed", "ufw"),
            ("tcp", "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0\n1: 0100007F:0CEA 00000000:0000 0A 0 0 0 0 0 0 0"),
        ]);
        let report = analyse(&output, &ubuntu(), true);
        assert!(report.checks.iter().filter(|c| c.status == Status::Ok).all(|c| c.fix.is_none()), "no fix offered for what is already fine");
        assert_eq!(report.score, 100, "{:#?}", report.checks.iter().filter(|c| c.status != Status::Ok).collect::<Vec<_>>());
        assert_eq!(report.grade, "Excellent");
        assert_eq!(find(&report, "bruteforce").detail, "fail2ban is running (jails: sshd)");
        assert_eq!(report.failed_logins, Some(12));
        assert_eq!(report.unknown_count, 0);
    }

    #[test]
    fn open_server_gets_risks_with_fixes() {
        let output = out(&[
            ("sshdfiles", "PermitRootLogin yes"),
            ("sshdreadable", "yes"),
            ("sshdinclude", "yes"),
            ("updates", "12;3"),
            ("uid0", "root\ntoor"),
            ("ufw", "Status: inactive"),
            ("installed", "ufw\niptables"),
            ("iptables", "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT"),
            ("tcp", "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0\n1: 00000000:18EB 00000000:0000 0A 0 0 0 0 0 0 0"),
            ("reboot", "required"),
        ]);
        let report = analyse(&output, &ubuntu(), false);
        assert_eq!(find(&report, "ssh-password").status, Status::Risk, "OpenSSH default is yes when not set");
        assert!(find(&report, "ssh-password").fix.as_ref().unwrap().contains("sshd_config.d/00-hardening.conf"));
        assert!(find(&report, "ssh-password").fix.as_ref().unwrap().contains("systemctl reload ssh"));
        assert_eq!(find(&report, "ssh-root").status, Status::Risk);
        assert_eq!(find(&report, "firewall").status, Status::Risk);
        assert!(find(&report, "firewall").fix.as_ref().unwrap().contains("ufw allow OpenSSH"));
        assert_eq!(find(&report, "exposed-sensitive").status, Status::Risk);
        assert!(find(&report, "exposed-sensitive").detail.contains("6379 (Redis)"));
        assert_eq!(find(&report, "updates").status, Status::Risk);
        assert_eq!(find(&report, "updates").detail, "3 security updates and 12 in total");
        assert_eq!(find(&report, "uid0").status, Status::Risk);
        assert_eq!(find(&report, "empty-passwords").status, Status::Unknown);
        assert_eq!(find(&report, "reboot").status, Status::Warn);
        assert!(report.score < 55, "score {}", report.score);
        assert_eq!(report.grade, "Needs attention");
    }

    #[test]
    fn unreadable_items_are_unknown_not_bad() {
        let output = out(&[
            ("ufw", "ERROR: You need to be root to run this script"),
            ("ufwconf", "ENABLED=yes"),
            ("installed", "ufw\nnft"),
            ("nft", "Operation not permitted"),
            ("tcp", "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0"),
        ]);
        let report = analyse(&output, &ubuntu(), false);
        assert_eq!(find(&report, "firewall").status, Status::Ok, "ufw.conf says it is on");
        assert!(find(&report, "firewall").detail.contains("need administrator rights"));
        assert_eq!(find(&report, "exposed-sensitive").status, Status::Unknown);
        assert!(find(&report, "exposed-sensitive").needs_root);
        assert_eq!(find(&report, "ssh-password").status, Status::Unknown);
        assert!(report.unknown_count >= 3);
    }

    #[test]
    fn fixes_follow_the_distribution() {
        let alpine = profile::parse(&profile::tests::fixture("ID=alpine", "init", "rc-service rc-status apk doas", "doas", false));
        assert_eq!(install(&alpine, "fail2ban"), "doas apk add fail2ban");
        assert_eq!(reload_ssh(&alpine), "sudo rc-service sshd reload");
        let fedora = profile::parse(&profile::tests::fixture("ID=fedora\nID_LIKE=\"rhel centos\"", "systemd", "systemctl dnf firewall-cmd", "none", true));
        assert_eq!(reload_ssh(&fedora), "sudo systemctl reload sshd");
        assert!(enable_firewall(&fedora).contains("firewall-cmd --permanent --add-service=ssh"));
    }
    #[test]
    fn nopasswd_for_fixed_commands_is_fine() {
        let narrow = NopasswdRule::parse("once ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp").unwrap();
        assert!(!narrow.broad);
        assert_eq!(narrow.describe(), "once can run /usr/bin/systemctl restart myapp");
        assert!(!NopasswdRule::parse("deploy ALL=(root) NOPASSWD: /usr/sbin/service app reload, /usr/bin/systemctl status nginx").unwrap().broad);

        for broad in [
            "deploy ALL=(ALL:ALL) NOPASSWD: ALL",
            "%sudo ALL=(ALL) NOPASSWD:ALL",
            "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl",
            "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl edit app",
            "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart *",
            "deploy ALL=(root) NOPASSWD: /usr/bin/vim /etc/hosts",
            "deploy ALL=(root) NOPASSWD: SETENV: /usr/bin/python3 /opt/x.py",
            "deploy ALL=(root) NOPASSWD: /usr/bin/journalctl -u app",
        ] {
            assert!(NopasswdRule::parse(broad).unwrap().broad, "{broad}");
        }
        assert_eq!(NopasswdRule::parse("deploy ALL=(ALL) NOPASSWD: ALL").unwrap().describe(), "deploy can run anything as root");
    }

    #[test]
    fn nopasswd_check_only_warns_about_broad_rules() {
        let check = |rules: &str| {
            let report = analyse(&out(&[("sudoersreadable", "yes"), ("nopasswd", rules)]), &ubuntu(), true);
            let check = find(&report, "sudo-nopasswd");
            (check.status, check.detail.clone())
        };
        let (status, detail) = check("once ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp");
        assert_eq!(status, Status::Ok);
        assert_eq!(check("root ALL=(ALL:ALL) NOPASSWD: ALL").0, Status::Ok, "a rule for root itself is harmless");
        assert_eq!(detail, "Only fixed commands: once can run /usr/bin/systemctl restart myapp");
        let (status, detail) = check("once ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp\nci ALL=(ALL) NOPASSWD: ALL");
        assert_eq!(status, Status::Warn);
        assert_eq!(detail, "ci can run anything as root");
    }

    #[test]
    fn weak_ssh_algorithms_get_a_fix() {
        let output = out(&[
            ("sshd", "permitrootlogin no\npasswordauthentication no\nciphers aes256-gcm@openssh.com,aes128-cbc\nmacs umac-64-etm@openssh.com,umac-64@openssh.com,hmac-sha2-256\nkexalgorithms curve25519-sha256"),
            ("sshdreadable", "yes"),
            ("sshdinclude", "yes"),
        ]);
        let report = analyse(&output, &ubuntu(), true);
        let check = find(&report, "ssh-crypto");
        assert_eq!(check.status, Status::Warn);
        assert_eq!(check.detail, "Outdated algorithms offered: aes128-cbc, umac-64@openssh.com");
        let fix = check.fix.as_ref().unwrap();
        assert!(fix.contains(r#""Ciphers -aes128-cbc" "MACs -umac-64@openssh.com""#), "{fix}");
        assert!(fix.contains("mv \"$F.bak\" \"$F\""), "the change is undone when sshd rejects it: {fix}");
    }

    #[test]
    fn automatic_updates_must_really_be_switched_on() {
        let detail = |auto: &str| {
            let report = analyse(&out(&[("autoupdate", auto)]), &ubuntu(), true);
            let check = find(&report, "auto-updates");
            (check.status, check.detail.clone(), check.fix.clone())
        };
        let (status, text, fix) = detail("uu-installed\napt-timer enabled");
        assert_eq!(status, Status::Warn, "installed is not the same as on");
        assert!(text.contains("not switched on"));
        assert!(fix.unwrap().contains(r#"'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'"#));
        assert_eq!(detail("uu-installed\nAPT::Periodic::Unattended-Upgrade \"0\";\napt-timer enabled").0, Status::Warn);
        assert_eq!(detail("uu-installed\nAPT::Periodic::Unattended-Upgrade \"1\";\napt-timer masked").0, Status::Warn);
        assert_eq!(detail("uu-installed\nAPT::Periodic::Enable \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\napt-timer enabled").0, Status::Ok);
        let fedora = profile::parse(&profile::tests::fixture("ID=fedora", "systemd", "systemctl dnf", "none", true));
        let status = |auto: &str| find(&analyse(&out(&[("autoupdate", auto)]), &fedora, true), "auto-updates").status;
        assert_eq!(status("apt-timer \ndnf-automatic.timer disabled"), Status::Warn);
        assert_eq!(status("apt-timer \ndnf-automatic-install.timer enabled"), Status::Ok);
    }

    #[test]
    fn an_old_package_list_is_not_up_to_date() {
        let now = 1_800_000_000i64;
        let check = |days: i64| {
            let report = analyse(&out(&[("updates", "0;0"), ("listage", &format!("{}\n{now}", now - days * 86_400))]), &ubuntu(), true);
            let c = find(&report, "updates");
            (c.status, c.detail.clone(), c.fix.is_some())
        };
        assert_eq!(check(1), (Status::Ok, "Everything is up to date".into(), false));
        assert_eq!(check(30), (Status::Warn, "None known, but this server last looked for updates 30 days ago".into(), true));
    }

    #[test]
    fn passwords_through_pam_are_noticed() {
        let status = |sshd: &str| find(&analyse(&out(&[("sshd", sshd), ("sshdreadable", "yes")]), &ubuntu(), true), "ssh-password").status;
        assert_eq!(status("passwordauthentication no\nkbdinteractiveauthentication no\nusepam yes"), Status::Ok);
        assert_eq!(status("passwordauthentication no\nkbdinteractiveauthentication yes\nusepam yes"), Status::Warn);
        assert_eq!(status("passwordauthentication yes\nkbdinteractiveauthentication no"), Status::Risk);
        let two_factor = "passwordauthentication no\nkbdinteractiveauthentication yes\nusepam yes\nauthenticationmethods ";
        assert_eq!(status(&format!("{two_factor}publickey,keyboard-interactive")), Status::Ok, "a key plus a code is stronger, not weaker");
        assert_eq!(status(&format!("{two_factor}publickey keyboard-interactive")), Status::Warn, "either one is enough here");
        assert_eq!(status(&format!("{two_factor}any")), Status::Warn);
    }

    #[test]
    fn a_waiting_kernel_asks_for_a_restart() {
        let check = |reboot: &str| find(&analyse(&out(&[("reboot", reboot)]), &ubuntu(), true), "reboot").clone();
        assert_eq!(check("").status, Status::Ok);
        let newer = check("kernel-newer 6.12.118+deb13-amd64");
        assert_eq!(newer.status, Status::Warn);
        assert_eq!(newer.detail, "Kernel 6.12.118+deb13-amd64 is installed, but the older one is still running");
    }

    #[test]
    fn one_risk_keeps_the_grade_down_and_every_check_says_why() {
        let report = analyse(
            &out(&[
                ("sshd", "permitrootlogin no\npasswordauthentication no\nmaxauthtries 3"),
                ("sshdreadable", "yes"),
                ("worldwritable", "/etc/passwd"),
                ("apparmor", "Y"),
            ]),
            &ubuntu(),
            true,
        );
        assert!(report.score <= 74, "{}", report.score);
        for c in &report.checks {
            assert!(!c.why.is_empty(), "{} has no reason", c.id);
        }
    }
}
