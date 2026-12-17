//! What kind of machine is on the other end. Probed once per connection; every
//! panel picks its commands from this instead of assuming Ubuntu.

use std::time::Duration;

use serde::Serialize;

use super::{block, blocks, run, section, PrivilegeKind, Remote};
use crate::error::AppResult;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InitSystem {
    Systemd,
    Openrc,
    Sysvinit,
    Runit,
    Unknown,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PackageManager {
    Apt,
    Dnf,
    Yum,
    Pacman,
    Apk,
    Zypper,
    Unknown,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SystemProfile {
    pub hostname: String,
    /// `ID` from os-release, e.g. "ubuntu", "debian", "devuan", "alpine".
    pub id: String,
    /// `ID_LIKE` plus `id`, e.g. ["linuxmint", "ubuntu", "debian"].
    pub family: Vec<String>,
    pub pretty_name: String,
    pub version: String,
    pub kernel: String,
    pub arch: String,
    pub init: InitSystem,
    pub package_manager: PackageManager,
    pub has_journal: bool,
    pub busybox: bool,
    pub virtualization: String,
    pub user: String,
    pub uid: u32,
    pub home: String,
    pub privilege: PrivilegeKind,
    pub tools: Vec<String>,
}

impl SystemProfile {
    pub fn has(&self, tool: &str) -> bool {
        self.tools.iter().any(|t| t == tool)
    }

    pub fn is_like(&self, name: &str) -> bool {
        self.family.iter().any(|f| f == name)
    }
}

const TOOLS: &str = "systemctl journalctl rc-service rc-update rc-status service update-rc.d chkconfig sv apt-get dnf yum pacman apk zypper ufw firewall-cmd nft iptables iptables-save ss netstat sudo doas fail2ban-client sshguard crowdsec sshd getenforce aa-status docker timedatectl chronyc ntpq needs-restarting checkupdates logread loginctl who unattended-upgrade dnf-automatic du stat";

pub fn script() -> String {
    [
        section("osrelease", "cat /etc/os-release 2>/dev/null || cat /usr/lib/os-release 2>/dev/null"),
        section("uname", "uname -r 2>/dev/null; uname -m 2>/dev/null"),
        section("id", "id -u 2>/dev/null; id -un 2>/dev/null || whoami"),
        section("home", "echo \"$HOME\""),
        section("hostname", "hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null"),
        section("init", "cat /proc/1/comm 2>/dev/null"),
        section("systemd", "[ -d /run/systemd/system ] && echo yes"),
        section("openrc", "[ -d /run/openrc ] || [ -f /sbin/openrc ] && echo yes"),
        section("journal", "[ -d /run/log/journal ] || [ -d /var/log/journal ] && echo yes"),
        section("tools", &format!("for c in {TOOLS}; do command -v \"$c\" >/dev/null 2>&1 && echo \"$c\"; done")),
        section("busybox", "p=$(command -v ps 2>/dev/null); [ -n \"$p\" ] && ls -l \"$p\" 2>/dev/null | grep -q busybox && echo yes"),
        section(
            "privilege",
            "if [ \"$(id -u)\" = 0 ]; then echo root; \
             elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then echo sudo-nopasswd; \
             elif command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then echo doas; \
             elif command -v sudo >/dev/null 2>&1 && id -nG 2>/dev/null | grep -qwE 'sudo|wheel|admin'; then echo sudo-password; \
             else echo none; fi",
        ),
        section("virt", "systemd-detect-virt 2>/dev/null || { [ -f /.dockerenv ] && echo docker; } || true"),
    ]
    .concat()
}

fn os_release_value(text: &str, key: &str) -> String {
    text.lines().find_map(|line| line.strip_prefix(&format!("{key}="))).map(|v| v.trim().trim_matches('"').trim_matches('\'').to_owned()).unwrap_or_default()
}

pub fn parse(output: &str) -> SystemProfile {
    let data = blocks(output);
    let os = block(&data, "osrelease");
    let id = os_release_value(os, "ID").to_lowercase();
    let mut family = vec![id.clone()];
    family.extend(os_release_value(os, "ID_LIKE").to_lowercase().split_whitespace().map(str::to_owned));
    family.retain(|f| !f.is_empty());
    let tools: Vec<String> = block(&data, "tools").lines().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()).collect();
    let has = |t: &str| tools.iter().any(|x| x == t);

    let pid1 = block(&data, "init").trim().to_lowercase();
    let init = if block(&data, "systemd").trim() == "yes" || pid1 == "systemd" {
        InitSystem::Systemd
    } else if pid1.contains("runit") {
        InitSystem::Runit
    } else if block(&data, "openrc").trim() == "yes" || pid1 == "openrc-init" || (has("rc-service") && has("rc-status")) {
        InitSystem::Openrc
    } else if pid1 == "init" || has("service") || has("update-rc.d") {
        InitSystem::Sysvinit
    } else {
        InitSystem::Unknown
    };

    let package_manager = if has("apt-get") {
        PackageManager::Apt
    } else if has("dnf") {
        PackageManager::Dnf
    } else if has("yum") {
        PackageManager::Yum
    } else if has("pacman") {
        PackageManager::Pacman
    } else if has("apk") {
        PackageManager::Apk
    } else if has("zypper") {
        PackageManager::Zypper
    } else {
        PackageManager::Unknown
    };

    let mut ids = block(&data, "id").lines();
    let uid = ids.next().map(|v| super::num(v, u32::MAX)).unwrap_or(u32::MAX);
    let user = ids.next().unwrap_or_default().trim().to_owned();
    let mut uname = block(&data, "uname").lines();
    let privilege = match block(&data, "privilege").trim() {
        "root" => PrivilegeKind::Root,
        "sudo-nopasswd" => PrivilegeKind::SudoNoPassword,
        "doas" => PrivilegeKind::Doas,
        "sudo-password" => PrivilegeKind::SudoPassword,
        _ => PrivilegeKind::None,
    };
    let pretty = os_release_value(os, "PRETTY_NAME");

    SystemProfile {
        hostname: block(&data, "hostname").trim().to_owned(),
        pretty_name: if pretty.is_empty() { "Linux".into() } else { pretty },
        version: os_release_value(os, "VERSION_ID"),
        id,
        family,
        kernel: uname.next().unwrap_or_default().trim().to_owned(),
        arch: uname.next().unwrap_or_default().trim().to_owned(),
        init,
        package_manager,
        has_journal: has("journalctl") && (init == InitSystem::Systemd || block(&data, "journal").trim() == "yes"),
        busybox: block(&data, "busybox").trim() == "yes",
        virtualization: block(&data, "virt").lines().next().unwrap_or("").trim().to_owned(),
        user,
        uid,
        home: block(&data, "home").trim().to_owned(),
        privilege,
        tools,
    }
}

pub async fn probe(remote: &dyn Remote) -> AppResult<SystemProfile> {
    let output = run(remote, &script(), Duration::from_secs(30)).await?;
    Ok(parse(&output.stdout))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::system::MARKER;

    pub fn fixture(os: &str, init: &str, tools: &str, privilege: &str, systemd: bool) -> String {
        format!(
            "{MARKER}osrelease\n{os}\n{MARKER}uname\n6.8.0-45-generic\nx86_64\n{MARKER}id\n1000\nadmin\n{MARKER}home\n/home/admin\n{MARKER}hostname\nweb1\n{MARKER}init\n{init}\n{MARKER}systemd\n{}\n{MARKER}openrc\n\n{MARKER}journal\n{}\n{MARKER}tools\n{}\n{MARKER}busybox\n\n{MARKER}privilege\n{privilege}\n{MARKER}virt\nkvm\n",
            if systemd { "yes" } else { "" },
            if systemd { "yes" } else { "" },
            tools.split(' ').collect::<Vec<_>>().join("\n")
        )
    }

    #[test]
    fn ubuntu_with_systemd() {
        let os = "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"";
        let profile = parse(&fixture(os, "systemd", "systemctl journalctl apt-get ufw sudo ss", "sudo-password", true));
        assert_eq!(profile.id, "ubuntu");
        assert!(profile.is_like("debian"));
        assert_eq!(profile.init, InitSystem::Systemd);
        assert_eq!(profile.package_manager, PackageManager::Apt);
        assert!(profile.has_journal);
        assert_eq!(profile.privilege, PrivilegeKind::SudoPassword);
        assert_eq!((profile.uid, profile.user.as_str()), (1000, "admin"));
    }

    #[test]
    fn devuan_without_systemd() {
        let os = "PRETTY_NAME=\"Devuan GNU/Linux 5 (daedalus)\"\nID=devuan\nID_LIKE=debian";
        let profile = parse(&fixture(os, "init", "service update-rc.d apt-get iptables sudo", "root", false));
        assert_eq!(profile.init, InitSystem::Sysvinit);
        assert!(!profile.has_journal);
        assert_eq!(profile.privilege, PrivilegeKind::Root);
    }

    #[test]
    fn alpine_with_openrc() {
        let os = "NAME=\"Alpine Linux\"\nID=alpine\nPRETTY_NAME=\"Alpine Linux v3.20\"";
        let profile = parse(&fixture(os, "init", "rc-service rc-status rc-update apk nft doas logread", "doas", false));
        assert_eq!(profile.init, InitSystem::Openrc);
        assert_eq!(profile.package_manager, PackageManager::Apk);
        assert_eq!(profile.privilege, PrivilegeKind::Doas);
    }

    #[test]
    fn fedora_and_arch() {
        let fedora = parse(&fixture("ID=fedora\nPRETTY_NAME=\"Fedora Linux 40\"", "systemd", "systemctl journalctl dnf firewall-cmd", "none", true));
        assert_eq!(fedora.package_manager, PackageManager::Dnf);
        assert_eq!(fedora.privilege, PrivilegeKind::None);
        let arch = parse(&fixture("ID=arch\nPRETTY_NAME=\"Arch Linux\"", "systemd", "systemctl journalctl pacman nft", "sudo-nopasswd", true));
        assert_eq!(arch.package_manager, PackageManager::Pacman);
        assert_eq!(arch.privilege, PrivilegeKind::SudoNoPassword);
    }
}
